{
  description = "NixOS per-interface LAN isolation with L2 MAC and L3 port exceptions";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs nixpkgs.lib.systems.flakeExposed;
    in
    {
      # NixOS module. Use lan-isolation.nixosModules.default.
      nixosModules.default = import ./module.nix;
      nixosModules.lan-isolation = self.nixosModules.default;
      nixosModules.lanIsolation = self.nixosModules.default;

      # The module is the product; this is only a small evaluation check.
      checks = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          evaluated = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                networking.firewall.backend = "iptables";
                services.lanIsolation = {
                  enable = true;
                  interfaces = {
                    "enp12s0" = [
                      {
                        mac = "02:00:00:00:00:01";
                        ip = "192.0.2.10";
                        protocol = "tcp";
                        sourcePort = 12345;
                        destinationPort = 22;
                      }
                      {
                        mac = "02:00:00:00:00:02";
                        ip = "2001:db8::10";
                        protocol = "udp";
                        destinationPort = 5353;
                      }
                    ];
                    "enp12s1" = [ ];
                  };
                };
                system.stateVersion = "24.05";
              }
            ];
          };
        in
        {
          module-eval = pkgs.writeText
            "lan-isolation-firewall-extra-commands"
            evaluated.config.networking.firewall.extraCommands;

          lan-isolation = pkgs.testers.runNixOSTest {
            name = "lan-isolation";
            nodes = {
              gateway = { config, pkgs, ... }: {
                networking.hostName = "gateway";
                networking.firewall.enable = false;
                virtualisation.interfaces.enp12s0 = { vlan = 1; assignIP = false; };
                networking.interfaces.enp12s0 = {
                  ipv4.addresses = [ { address = "10.10.0.1"; prefixLength = 24; } ];
                  ipv6.addresses = [ { address = "fd00:10::1"; prefixLength = 64; } ];
                };
                environment.systemPackages = [ pkgs.iputils ];
              };

              laptop = { config, pkgs, ... }: {
                imports = [ self.nixosModules.default ];
                networking.hostName = "laptop";
                networking.firewall.enable = true;
                networking.firewall.backend = "iptables";
                networking.defaultGateway = "10.10.0.1";
                networking.defaultGateway6 = "fd00:10::1";
                virtualisation.interfaces.enp12s0 = { vlan = 1; assignIP = false; };
                networking.interfaces.enp12s0 = {
                  ipv4.addresses = [ { address = "10.10.0.2"; prefixLength = 24; } ];
                  ipv6.addresses = [ { address = "fd00:10::2"; prefixLength = 64; } ];
                };
                services.lanIsolation = {
                  enable = true;
                  interfaces = { "enp12s0" = [ ]; };
                };
                environment.systemPackages = [ pkgs.nftables pkgs.iputils ];
              };

              peer = { config, pkgs, ... }: {
                networking.hostName = "peer";
                networking.firewall.enable = false;
                networking.defaultGateway = "10.10.0.1";
                networking.defaultGateway6 = "fd00:10::1";
                virtualisation.interfaces.enp12s0 = { vlan = 1; assignIP = false; };
                networking.interfaces.enp12s0 = {
                  ipv4.addresses = [ { address = "10.10.0.3"; prefixLength = 24; } ];
                  ipv6.addresses = [ { address = "fd00:10::3"; prefixLength = 64; } ];
                };
                environment.systemPackages = [ pkgs.iputils ];
              };
            };

            testScript = ''
              start_all()

              # networking-address runs after boot; wait for enp12s0 and the
              # static routes before reloading the firewall.
              laptop.wait_until_succeeds("ip -4 addr show dev enp12s0 | grep -q '10.10.0.2/24'")
              laptop.wait_until_succeeds("ip -6 addr show dev enp12s0 | grep -q 'fd00:10::2/64'")
              laptop.wait_until_succeeds("ip -4 route show default dev enp12s0 | grep -q 10.10.0.1")
              laptop.wait_until_succeeds("ip -6 route show default dev enp12s0 | grep -q fd00:10::1")
              gateway.wait_until_succeeds("ip -4 addr show dev enp12s0 | grep -q '10.10.0.1/24'")
              gateway.wait_until_succeeds("ip -6 addr show dev enp12s0 | grep -q 'fd00:10::1/64'")
              peer.wait_until_succeeds("ip -4 addr show dev enp12s0 | grep -q '10.10.0.3/24'")
              peer.wait_until_succeeds("ip -6 addr show dev enp12s0 | grep -q 'fd00:10::3/64'")

              # The firewall starts before the gateway is known; reload so the
              # module can discover the gateway MAC and the on-link prefixes.
              laptop.succeed("systemctl reload firewall.service")
              laptop.succeed("nft list table netdev laniso0")

              # Both families keep working to the gateway.
              laptop.succeed("ping -c1 -W2 10.10.0.1")
              laptop.succeed("ping -c1 -W2 fd00:10::1")
              gateway.succeed("ping -c1 -W2 10.10.0.2")
              gateway.succeed("ping -c1 -W2 fd00:10::2")

              # L2: a non-gateway peer gets no ARP/ND answer.
              peer.succeed("ip neigh del 10.10.0.2 dev enp12s0 || true")
              peer.succeed("ip neigh del fd00:10::2 dev enp12s0 || true")
              peer.succeed("! ping -c1 -W1 10.10.0.2")
              peer.succeed("! ping -c1 -W1 fd00:10::2")
              peer.succeed("! ip neigh show dev enp12s0 | grep -q '10.10.0.2.*lladdr'")
              peer.succeed("! ip neigh show dev enp12s0 | grep -q 'fd00:10::2.*lladdr'")

              # Drop the L2 table to let ARP resolve, then prove the L3 chain
              # still drops new connections from the peer.
              laptop.succeed("nft delete table netdev laniso0")
              peer.succeed("ip neigh del 10.10.0.2 dev enp12s0 || true")
              peer.succeed("! ping -c1 -W1 10.10.0.2")
              peer.succeed("ip neigh show dev enp12s0 | grep -q '10.10.0.2.*lladdr'")
            '';
          };
        });
    };
}
