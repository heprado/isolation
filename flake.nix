{
  description = "NixOS per-interface LAN isolation with FQDN blocking and egress allowlist";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs nixpkgs.lib.systems.flakeExposed;
    in
    {
      # NixOS module. Use isolation.nixosModules.default.
      nixosModules.default = import ./module.nix;
      nixosModules.isolation = self.nixosModules.default;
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
                  blockedFqdns = [ "example.com" "example.net" ];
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
          allowedEvaluated = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                networking.firewall.backend = "iptables";
                services.lanIsolation = {
                  enable = true;
                  allowedFqdns = [ "example.com" ];
                };
                system.stateVersion = "24.05";
              }
            ];
          };
        in
        {
          egress-eval = pkgs.writeText
            "lan-isolation-egress-extra-commands"
            allowedEvaluated.config.networking.firewall.extraCommands;

          fqdn-hosts = pkgs.runCommand "lan-isolation-fqdn-hosts" { } ''
            cat ${nixpkgs.lib.concatStringsSep " " evaluated.config.networking.hostFiles} > $out
            grep -qx '0.0.0.0 example.com' $out
            grep -qx ':: example.com' $out
          '';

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

          lan-isolation-denylist = pkgs.testers.runNixOSTest {
            name = "lan-isolation-denylist";
            nodes = {
              laptop = { config, pkgs, ... }: {
                imports = [ self.nixosModules.default ];
                networking.hostName = "laptop";
                networking.firewall.enable = true;
                networking.firewall.backend = "iptables";
                virtualisation.interfaces.enp12s0 = { vlan = 1; assignIP = false; };
                networking.interfaces.enp12s0 = {
                  ipv4.addresses = [ { address = "10.20.0.2"; prefixLength = 24; } ];
                };
                services.lanIsolation = {
                  enable = true;
                  mode = "denylist";
                  interfaces = {
                    "enp12s0" = [
                      {
                        mac = "02:00:00:00:00:03";
                        ip = "10.20.0.3";
                        protocol = "tcp";
                        destinationPort = 8080;
                      }
                    ];
                  };
                };
                environment.systemPackages = [ pkgs.busybox pkgs.nftables ];
              };

              peer = { config, pkgs, ... }: {
                networking.hostName = "peer";
                networking.firewall.enable = false;
                virtualisation.interfaces.enp12s0 = { vlan = 1; assignIP = false; };
                networking.interfaces.enp12s0 = {
                  ipv4.addresses = [ { address = "10.20.0.3"; prefixLength = 24; } ];
                  macAddress = "02:00:00:00:00:03";
                };
                environment.systemPackages = [ pkgs.busybox ];
              };
            };

            testScript = ''
              start_all()
              laptop.wait_for_unit("firewall.service")
              laptop.wait_until_succeeds("ip -4 addr show dev enp12s0 | grep -q '10.20.0.2/24'")
              peer.wait_until_succeeds("ip -4 addr show dev enp12s0 | grep -q '10.20.0.3/24'")
              laptop.succeed("systemctl reload firewall.service")
              laptop.succeed("nft list table netdev laniso0")

              laptop.succeed("mkdir -p /tmp/www && echo ok > /tmp/www/index.html")
              laptop.succeed("${pkgs.busybox}/bin/busybox httpd -f -p 8080 -h /tmp/www >/tmp/http8080.log 2>&1 &")
              laptop.succeed("${pkgs.busybox}/bin/busybox httpd -f -p 8081 -h /tmp/www >/tmp/http8081.log 2>&1 &")
              laptop.wait_until_succeeds("busybox wget -q -O /dev/null http://127.0.0.1:8080/")
              laptop.wait_until_succeeds("busybox wget -q -O /dev/null http://127.0.0.1:8081/")

              # L2 MAC deny: the peer MAC is in the rule, so even the port
              # that is not denied by L3 must be unreachable.
              peer.succeed("ip neigh del 10.20.0.2 dev enp12s0 || true")
              peer.succeed("! timeout 1 busybox wget -q -O /dev/null http://10.20.0.2:8081/")
              peer.succeed("! ip neigh show dev enp12s0 | grep -q '10.20.0.2.*lladdr'")

              # Remove L2 so ARP resolves; 8081 is allowed by the denylist
              # default, 8080 is denied by the rule.
              laptop.succeed("nft delete table netdev laniso0")
              peer.succeed("ip neigh del 10.20.0.2 dev enp12s0 || true")
              peer.succeed("timeout 2 busybox wget -q -O /dev/null http://10.20.0.2:8081/")
              peer.succeed("ip neigh show dev enp12s0 | grep -q '10.20.0.2.*lladdr'")
              peer.succeed("! timeout 2 busybox wget -q -O /dev/null http://10.20.0.2:8080/")
            '';
          };
        });
    };
}
