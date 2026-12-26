# nixos-lan-isolation

A NixOS module for locking a machine's LAN interfaces down to the gateway,
while allowing explicit inbound exceptions described by source MAC, source
IP, protocol, source port and local destination port.

For a configured interface, all traffic that is not addressed to the default
gateway is isolated:

- **L2:** unicast frames are accepted only from the gateway MAC and the MACs
  listed in exceptions. Broadcast and multicast (ARP, IPv6 ND) still arrive;
  replies to non-gateway peers are dropped.
- **L3:** new connections are accepted only from the gateway, or from an
  exception's IP to its configured local port. Replies return statefully;
  new outbound connections to a non-gateway LAN peer stay blocked.
- **IPv4 and IPv6:** IPv6 link-local, on-link prefixes and ND are handled too.
- Every interface key in `services.lanIsolation.interfaces` is isolated, even
  when its rule list is empty. Omitting an interface leaves it untouched.

## Requirements

- NixOS with `networking.firewall.enable = true` and the **iptables** firewall
  backend. The module currently uses `networking.firewall.extraCommands` and
  the `nixos-fw` chain; it is not compatible with the nftables or firewalld
  backends.
- NetworkManager is recommended: a dispatcher script reloads the firewall on
  `up`, `down`, `dhcp4-change`, `dhcp6-change` and `connectivity-change` so the
  gateway MAC and on-link prefixes are discovered after the network comes up.
  Without NetworkManager, reload the firewall manually after network changes.

## Usage

Add the flake input and module to a NixOS configuration:

```nix
{
  inputs.lan-isolation.url = "github:heprado/nixos-lan-isolation";

  outputs = { self, nixpkgs, lan-isolation, ... }: {
    nixosConfigurations.machine = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        lan-isolation.nixosModules.default
        {
          services.lanIsolation = {
            enable = true;
            interfaces = import ./lan-exceptions.nix;
          };
        }
      ];
    };
  };
}
```

`lan-exceptions.nix` is an attribute set keyed by interface:

```nix
{
  "enp12s0" = [
    # {
    #   mac = "aa:bb:cc:dd:ee:ff";
    #   ip = "192.168.15.50";
    #   protocol = "tcp";        # tcp or udp
    #   sourcePort = 12345;      # null = any
    #   destinationPort = 22;    # local service port
    # }
  ];
}
```

An empty list still isolates that interface with only the gateway allowed.

## Rule semantics

Each entry allows:

- L2 frames from `mac`;
- new L3 connections from `ip` (IPv4 or IPv6 address/CIDR) for `protocol` to
  the local `destinationPort`; if `sourcePort` is not `null`, the remote
  source port must match too;
- replies on the accepted connection via conntrack `ESTABLISHED,RELATED`.

New connections initiated by this machine to an exception host remain blocked
while it is on-link. The gateway and internet routes remain available.

## Goals and limitations

This is intended for the case where the built-in NixOS firewall options are
not enough: source MAC matching at L2, and a source IP + source port +
destination port match at L3. Firewalld does not provide that exact
combination and does not filter ARP at L2.

The module does not:

- filter ARP requests at ingress (broadcast/multicast is accepted by design);
- prevent spoofing of the gateway MAC or ARP/ND on the L2 segment;
- support the nftables or firewalld NixOS firewall backends yet.

## License

MIT.
