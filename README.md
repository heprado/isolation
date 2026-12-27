# isolation

A NixOS module for per-interface L2/L3 LAN rules with two modes and host-wide FQDN blocking:

- **allowlist (default):** everything is blocked; the configured rules allow
  specific source MACs/IPs and local ports. The default interface policy is
  the gateway-only isolation described below.
- **denylist:** everything is allowed; the configured rules remove/deny
  specific source MACs/IPs and local ports.

Rules are described by source MAC, source IP, protocol, optional source port
and local destination port.

## Blocking FQDNs

`services.lanIsolation.blockedFqdns` blocks exact fully qualified domain names
host-wide by writing `0.0.0.0` and `::` entries into `/etc/hosts`:

```nix
services.lanIsolation.blockedFqdns = [
  "linkedin.com"
  "www.linkedin.com"
  "x.com"
  "www.x.com"
];
```

This is independent of the interface rules and of the mode. `/etc/hosts` has no
wildcard support, so subdomains (and CDNs used by the site) must be listed
individually. It does not stop applications that use a hardcoded IP or bypass
the system resolver.

## Egress allowlist / default deny

`services.lanIsolation.allowedFqdns` turns on a host-wide default-deny egress
policy. When it is non-empty, outbound IPv4/IPv6 traffic is dropped except:

- loopback;
- already established/related flows;
- DNS (UDP/TCP 53 and 853);
- DHCP and IPv6 neighbour discovery;
- addresses resolved from the listed FQDNs at firewall-reload time.

```nix
services.lanIsolation.allowedFqdns = [
  "github.com"
  "api.github.com"
  "deepseek.com"
  "api.deepseek.com"
];
```

Names are exact; `/etc/hosts`-style wildcards do not exist, so subdomains and
needed CDNs must be listed. The resolved addresses are refreshed on firewall
reload. This is an IP allowlist, not a true per-domain proxy: CDN/shared IPs
can allow more than the named sites. Applications using literal IPs are
subject to the same IP allowlist.

Do not combine `allowedFqdns` with `blockedFqdns`; the module asserts against
that. Enabling this policy also blocks traffic NixOS may otherwise need (for
example `cache.nixos.org`); list such infrastructure FQDNs explicitly if you
need it.

In **allowlist** mode, for each configured interface:

- **L2:** unicast frames are accepted only from the gateway MAC and the MACs
  listed in rules. Broadcast and multicast (ARP, IPv6 ND) still arrive;
  replies to non-gateway peers are dropped.
- **L3:** new connections are accepted only from the gateway, or from a
  rule's IP to its configured local port. Replies return statefully; new
  outbound connections to a non-gateway LAN peer stay blocked.
- **IPv4 and IPv6:** IPv6 link-local, on-link prefixes and ND are handled.
- Every interface key in `services.lanIsolation.interfaces` is isolated, even
  when its rule list is empty. Omitting an interface leaves it untouched.

In **denylist** mode, for each configured interface:

- **L2:** frames to/from the MACs in the rules are dropped; all other unicast,
  broadcast and multicast traffic is allowed.
- **L3:** new connections from a rule's IP to its configured protocol/ports
  are dropped; everything else is allowed. The rule matches the same fields
  as in allowlist mode.
- The normal NixOS firewall on that interface is bypassed (accepted), except
  for the deny rules.

## Requirements

- NixOS with `networking.firewall.enable = true` and the **iptables** firewall
  backend. The module currently uses `networking.firewall.extraCommands` and
  the `nixos-fw` chain; it is not compatible with the nftables or firewalld
  backends.
- NetworkManager is recommended for **allowlist** mode: a dispatcher reloads
  the firewall on `up`, `down`, `dhcp4-change`, `dhcp6-change` and
  `connectivity-change` so the gateway MAC and on-link prefixes are discovered
  after the network comes up. Without NetworkManager, reload the firewall
  manually after network changes. Denylist rules are static and do not need
  gateway discovery, although the dispatcher is harmless.

## Usage

Add the flake input and module to a NixOS configuration:

```nix
{
  inputs.isolation.url = "github:heprado/isolation";

  outputs = { self, nixpkgs, isolation, ... }: {
    nixosConfigurations.machine = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        isolation.nixosModules.default
        {
          services.lanIsolation = {
            enable = true;
            mode = "allowlist"; # or "denylist"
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

In allowlist mode an empty list still isolates that interface with only the
gateway allowed. In denylist mode an empty list leaves it open.

## Rule semantics

A rule matches:

- L2 frames with source MAC `mac` (and destination MAC `mac` on egress);
- new L3 connections from `ip` (IPv4 or IPv6 address/CIDR) for `protocol` to
  the local `destinationPort`; if `sourcePort` is not `null`, the remote
  source port must match too.

In allowlist mode a match is allowed; in denylist mode a match is dropped.
The L3 rule uses conntrack `NEW`, so replies to connections allowed in
allowlist mode pass via `ESTABLISHED,RELATED`. In denylist mode the L2 MAC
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
nix build .#checks.x86_64-linux.lan-isolation-denylist
```

## License

MIT.
