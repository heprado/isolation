# nixos-lan-isolation

A NixOS module for per-interface L2/L3 LAN rules with two modes:

- **blacklist (default):** everything is blocked; the configured rules allow
  specific source MACs/IPs and local ports. The default interface policy is
  the gateway-only isolation described below.
- **whitelist:** everything is allowed; the configured rules remove/deny
  specific source MACs/IPs and local ports.

Rules are described by source MAC, source IP, protocol, optional source port
and local destination port.

In **blacklist** mode, for each configured interface:

- **L2:** unicast frames are accepted only from the gateway MAC and the MACs
  listed in rules. Broadcast and multicast (ARP, IPv6 ND) still arrive;
  replies to non-gateway peers are dropped.
- **L3:** new connections are accepted only from the gateway, or from a
  rule's IP to its configured local port. Replies return statefully; new
  outbound connections to a non-gateway LAN peer stay blocked.
- **IPv4 and IPv6:** IPv6 link-local, on-link prefixes and ND are handled.
- Every interface key in `services.lanIsolation.interfaces` is isolated, even
  when its rule list is empty. Omitting an interface leaves it untouched.

In **whitelist** mode, for each configured interface:

- **L2:** frames to/from the MACs in the rules are dropped; all other unicast,
  broadcast and multicast traffic is allowed.
- **L3:** new connections from a rule's IP to its configured protocol/ports
  are dropped; everything else is allowed. The rule matches the same fields
  as in blacklist mode.
- The normal NixOS firewall on that interface is bypassed (accepted), except
  for the deny rules.

## Requirements

- NixOS with `networking.firewall.enable = true` and the **iptables** firewall
  backend. The module currently uses `networking.firewall.extraCommands` and
  the `nixos-fw` chain; it is not compatible with the nftables or firewalld
  backends.
- NetworkManager is recommended for **blacklist** mode: a dispatcher reloads
  the firewall on `up`, `down`, `dhcp4-change`, `dhcp6-change` and
  `connectivity-change` so the gateway MAC and on-link prefixes are discovered
  after the network comes up. Without NetworkManager, reload the firewall
  manually after network changes. Whitelist rules are static and do not need
  gateway discovery, although the dispatcher is harmless.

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
            mode = "blacklist"; # or "whitelist"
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

In blacklist mode an empty list still isolates that interface with only the
gateway allowed. In whitelist mode an empty list leaves it open.

## Rule semantics

A rule matches:

- L2 frames with source MAC `mac` (and destination MAC `mac` on egress);
- new L3 connections from `ip` (IPv4 or IPv6 address/CIDR) for `protocol` to
  the local `destinationPort`; if `sourcePort` is not `null`, the remote
  source port must match too.

In blacklist mode a match is allowed; in whitelist mode a match is dropped.
The L3 rule uses conntrack `NEW`, so replies to connections allowed in
blacklist mode pass via `ESTABLISHED,RELATED`. In whitelist mode the L2 MAC
deny blocks the host in both directions.

## Goals and limitations

This is intended for the case where the built-in NixOS firewall options are
not enough: source MAC matching at L2, and a source IP + source port +
destination port match at L3. Firewalld does not provide that exact
combination and does not filter ARP at L2.

The module does not:

- filter ARP requests at ingress (broadcast/multicast is accepted by design);
- prevent spoofing of the gateway MAC or ARP/ND on the L2 segment;
- support the nftables or firewalld NixOS firewall backends yet.

## Tests

The flake has NixOS VM tests for both modes:

```bash
nix build .#checks.x86_64-linux.lan-isolation
nix build .#checks.x86_64-linux.lan-isolation-whitelist
```

## License

MIT.
