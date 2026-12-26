# Minimal NixOS configuration fragment.
{ ... }:
{
  # NetworkManager is recommended so the rules refresh after DHCP/RA changes.
  networking.networkmanager.enable = true;

  # The module requires the iptables firewall backend.
  networking.firewall.enable = true;
  networking.firewall.backend = "iptables";

  services.lanIsolation = {
    enable = true;
    interfaces = import ./lan-exceptions.nix;
  };
}
