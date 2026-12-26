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
        });
    };
}
