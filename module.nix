{ config, lib, pkgs, ... }:
let
  cfg = config.services.lanIsolation;

  ruleType = lib.types.submodule {
    options = {
      mac = lib.mkOption {
        type = lib.types.str;
        description = "Source MAC address matched by the rule.";
      };
      ip = lib.mkOption {
        type = lib.types.str;
        description = "Source IP address or CIDR matched by the rule.";
      };
      protocol = lib.mkOption {
        type = lib.types.enum [ "tcp" "udp" ];
        default = "tcp";
        description = "Transport protocol of the inbound rule.";
      };
      sourcePort = lib.mkOption {
        type = lib.types.nullOr lib.types.port;
        default = null;
        description = "Remote source port to match; null means any.";
      };
      destinationPort = lib.mkOption {
        type = lib.types.port;
        description = "Local destination port matched by the rule.";
      };
    };
  };

  isV6 = rule: lib.hasInfix ":" rule.ip;

  mkAllowlist = index: iface: rules:
    let
      inChain = "laniso${toString index}-in";
      outChain = "laniso${toString index}-out";
      table = "laniso${toString index}";
      extraMacs = lib.concatStringsSep " " (map (rule: rule.mac) rules);

      inRules = lib.concatMapStrings (rule:
        let
          sport = lib.optionalString (rule.sourcePort != null)
            " --sport ${toString rule.sourcePort}";
          cmd = if isV6 rule then "ip6tables" else "iptables";
        in ''
          ${cmd} -w -A ${inChain} -s ${lib.escapeShellArg rule.ip} -p ${rule.protocol}${sport} --dport ${toString rule.destinationPort} -m conntrack --ctstate NEW -j RETURN
        '') rules;

      outRules = lib.concatMapStrings (rule:
        let cmd = if isV6 rule then "ip6tables" else "iptables";
        in ''
          ${cmd} -w -A ${outChain} -d ${lib.escapeShellArg rule.ip} -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        '') rules;

      ndOutRules = lib.concatMapStrings (rule:
        lib.optionalString (isV6 rule) (lib.concatMapStrings (ndtype: ''
          ip6tables -w -A ${outChain} -d ${lib.escapeShellArg rule.ip} -p icmpv6 --icmpv6-type ${toString ndtype} -j RETURN
        '') [ 133 134 135 136 ])) rules;

      arpAllow = lib.concatMapStrings (rule:
        lib.optionalString (!(isV6 rule)) ''
          ether type arp arp operation reply arp daddr ip == ${rule.ip} accept
        '') rules;
    in
    pkgs.writeShellScript "lan-isolation-${toString index}" ''
      export PATH=${lib.makeBinPath [ pkgs.iproute2 pkgs.iptables pkgs.nftables pkgs.iputils pkgs.coreutils pkgs.gnused ]}:$PATH
      set -eu
      iface=${iface}
      in_chain=${inChain}
      out_chain=${outChain}
      table=${table}

      for cmd in iptables ip6tables; do
        $cmd -w -N "$in_chain" 2>/dev/null || true
        $cmd -w -F "$in_chain"
        $cmd -w -N "$out_chain" 2>/dev/null || true
        $cmd -w -F "$out_chain"
      done

      # Rebuild the L2 table below; the gateway MACs are resolved after this.
      ${pkgs.nftables}/bin/nft delete table netdev "$table" 2>/dev/null || true

      gw4=$(${pkgs.iproute2}/bin/ip -4 route show default dev "$iface" \
        | sed -n 's/.* via \([^ ]*\).*/\1/p' | head -n 1)
      gw6=$(${pkgs.iproute2}/bin/ip -6 route show default dev "$iface" \
        | sed -n 's/.* via \([^ ]*\).*/\1/p' | sed 's/%.*//' | head -n 1)

      # Resolve the gateway MACs. A ping is only used to provoke ARP/ND; the
      # MAC is read back from the neighbour table.
      mac4=""
      mac6=""
      if [ -n "$gw4" ]; then
        mac4=$(${pkgs.iproute2}/bin/ip -4 neigh show dev "$iface" \
          | sed -n "s/^$gw4 .*lladdr \([0-9a-fA-F:]*\).*/\1/p" | head -n 1)
        if [ -z "$mac4" ]; then
          ping -c 1 -W 1 -I "$iface" "$gw4" >/dev/null 2>&1 || true
          mac4=$(${pkgs.iproute2}/bin/ip -4 neigh show dev "$iface" \
            | sed -n "s/^$gw4 .*lladdr \([0-9a-fA-F:]*\).*/\1/p" | head -n 1)
        fi
      fi
      if [ -n "$gw6" ]; then
        mac6=$(${pkgs.iproute2}/bin/ip -6 neigh show dev "$iface" \
          | sed -n "s/^$gw6 .*lladdr \([0-9a-fA-F:]*\).*/\1/p" | head -n 1)
        if [ -z "$mac6" ]; then
          ping -6 -c 1 -W 1 -I "$iface" "$gw6" >/dev/null 2>&1 || true
          mac6=$(${pkgs.iproute2}/bin/ip -6 neigh show dev "$iface" \
            | sed -n "s/^$gw6 .*lladdr \([0-9a-fA-F:]*\).*/\1/p" | head -n 1)
        fi
      fi

      full_l2=1
      [ -n "$gw4$gw6" ] || full_l2=0
      if [ -n "$gw4" ] && [ -z "$mac4" ]; then full_l2=0; fi
      if [ -n "$gw6" ] && [ -z "$mac6" ]; then full_l2=0; fi
      macs=""
      for mac in "$mac4" "$mac6" ${extraMacs}; do
        [ -n "$mac" ] || continue
        case " $macs " in
          *" $mac "*) ;;
          *)
            if [ -n "$macs" ]; then macs="$macs $mac"; else macs="$mac"; fi
            ;;
        esac
      done

      # Inbound: only the gateway may initiate L3 traffic, plus the configured
      # exception rules. DHCP and IPv6 neighbour discovery have to work before
      # the gateway is known, so they stay accepted.
      iptables -w -A "$in_chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      ip6tables -w -A "$in_chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      iptables -w -A "$in_chain" ! -i "$iface" -j RETURN
      ip6tables -w -A "$in_chain" ! -i "$iface" -j RETURN
      iptables -w -A "$in_chain" -p udp --sport 67 --dport 68 -j RETURN
      ip6tables -w -A "$in_chain" -p udp --sport 547 --dport 546 -j RETURN
      for ndtype in 133 134 135 136; do
        ip6tables -w -A "$in_chain" -p icmpv6 --icmpv6-type "$ndtype" -j RETURN
      done
      if [ -n "$gw4" ]; then
        iptables -w -A "$in_chain" -s "$gw4" -j RETURN
      fi
      if [ -n "$gw6" ]; then
        ip6tables -w -A "$in_chain" -s "$gw6" -j RETURN
      fi
      ${inRules}
      iptables -w -A "$in_chain" -j DROP
      ip6tables -w -A "$in_chain" -j DROP

      # Outbound: the gateway and internet routes are allowed; every direct
      # destination in an on-link prefix is dropped. The configured exception
      # IPs are allowed to answer (established/related only).
      iptables -w -A "$out_chain" ! -o "$iface" -j RETURN
      ip6tables -w -A "$out_chain" ! -o "$iface" -j RETURN
      iptables -w -A "$out_chain" -d 224.0.0.0/4 -j DROP
      ip6tables -w -A "$out_chain" -d ff02::1/128 -j RETURN
      ip6tables -w -A "$out_chain" -d ff02::2/128 -j RETURN
      ip6tables -w -A "$out_chain" -d ff02::16/128 -j RETURN
      ip6tables -w -A "$out_chain" -d ff02::1:2/128 -j RETURN
      ip6tables -w -A "$out_chain" -d ff02::1:ff00:0/104 -j RETURN
      ip6tables -w -A "$out_chain" -d ff00::/8 -j DROP
      if [ -n "$gw4" ]; then
        iptables -w -A "$out_chain" -d "$gw4" -j RETURN
      fi
      if [ -n "$gw6" ]; then
        ip6tables -w -A "$out_chain" -d "$gw6" -j RETURN
      fi
      ${outRules}
      ${ndOutRules}
      ip6tables -w -A "$out_chain" -d fe80::/10 -j DROP

      # L2: only the gateway and the exception MACs may exchange unicast
      # frames with us. Broadcast/multicast still arrives (ARP/ND).
      if [ "$full_l2" = 1 ]; then
        ${pkgs.nftables}/bin/nft -f - <<EOF
table netdev $table {
  chain ingress {
    type filter hook ingress device "$iface" priority filter;
    meta pkttype { broadcast, multicast } accept
    ether saddr != { $macs } drop
  }
  chain egress {
    type filter hook egress device "$iface" priority filter;
    meta pkttype { broadcast, multicast } accept
    ether daddr != { $macs } drop
  }
}
EOF
      elif [ -n "$gw4" ]; then
        ${pkgs.nftables}/bin/nft -f - <<EOF
table netdev $table {
  chain egress {
    type filter hook egress device "$iface" priority filter;
    ${arpAllow}
    ether type arp arp operation reply arp daddr ip != $gw4 drop
  }
}
EOF
      fi

      while read -r net rest; do
        [ -n "$net" ] || continue
        iptables -w -A "$out_chain" -d "$net" -j DROP
      done < <(${pkgs.iproute2}/bin/ip -4 route show dev "$iface" scope link)

      while read -r net rest; do
        [ -n "$net" ] || continue
        case "$net" in
          default|ff00::/8|fe80::*) continue ;;
        esac
        case " $rest " in
          *" via "*) continue ;;
        esac
        ip6tables -w -A "$out_chain" -d "$net" -j DROP
      done < <(${pkgs.iproute2}/bin/ip -6 route show dev "$iface")

      for cmd in iptables ip6tables; do
        $cmd -w -D nixos-fw -j "$in_chain" 2>/dev/null || true
        $cmd -w -I nixos-fw 1 -j "$in_chain"
        $cmd -w -D OUTPUT -j "$out_chain" 2>/dev/null || true
        $cmd -w -I OUTPUT 1 -j "$out_chain"
      done
    '';

  mkDenylist = index: iface: rules:
    let
      inChain = "laniso${toString index}-in";
      table = "laniso${toString index}";
      macs = lib.concatStringsSep " " (map (rule: rule.mac) rules);

      denyRules = lib.concatMapStrings (rule:
        let
          sport = lib.optionalString (rule.sourcePort != null)
            " --sport ${toString rule.sourcePort}";
          cmd = if isV6 rule then "ip6tables" else "iptables";
        in ''
          ${cmd} -w -A ${inChain} -s ${lib.escapeShellArg rule.ip} -p ${rule.protocol}${sport} --dport ${toString rule.destinationPort} -m conntrack --ctstate NEW -j DROP
        '') rules;
    in
    pkgs.writeShellScript "lan-isolation-${toString index}" ''
      export PATH=${lib.makeBinPath [ pkgs.iptables pkgs.nftables pkgs.coreutils pkgs.gnused ]}:$PATH
      set -eu
      iface=${iface}
      in_chain=${inChain}
      table=${table}
      macs=${macs}

      for cmd in iptables ip6tables; do
        $cmd -w -N "$in_chain" 2>/dev/null || true
        $cmd -w -F "$in_chain"
      done

      ${pkgs.nftables}/bin/nft delete table netdev "$table" 2>/dev/null || true

      # Only this interface is managed; other interfaces continue through
      # the normal NixOS firewall.
      iptables -w -A "$in_chain" ! -i "$iface" -j RETURN
      ip6tables -w -A "$in_chain" ! -i "$iface" -j RETURN

      # Denylist: everything is allowed, then the configured rules remove
      # the listed permissions.
      ${denyRules}
      iptables -w -A "$in_chain" -j ACCEPT
      ip6tables -w -A "$in_chain" -j ACCEPT

      if [ -n "$macs" ]; then
        ${pkgs.nftables}/bin/nft -f - <<EOF
table netdev $table {
  chain ingress {
    type filter hook ingress device "$iface" priority filter;
    meta pkttype { broadcast, multicast } accept
    ether saddr { $macs } drop
  }
  chain egress {
    type filter hook egress device "$iface" priority filter;
    meta pkttype { broadcast, multicast } accept
    ether daddr { $macs } drop
  }
}
EOF
      fi

      for cmd in iptables ip6tables; do
        $cmd -w -D nixos-fw -j "$in_chain" 2>/dev/null || true
        $cmd -w -I nixos-fw 1 -j "$in_chain"
      done
    '';

  allowedEgress = pkgs.writeShellScript "lan-isolation-egress" ''
    export PATH=${lib.makeBinPath [ pkgs.glibc.getent pkgs.iptables pkgs.coreutils ]}:$PATH
    set -eu
    chain=laniso-egress

    for cmd in iptables ip6tables; do
      $cmd -w -N "$chain" 2>/dev/null || true
      $cmd -w -F "$chain"
    done

    # Keep local access, existing flows and the network plumbing alive.
    for cmd in iptables ip6tables; do
      $cmd -w -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      $cmd -w -A "$chain" -o lo -j RETURN
    done
    iptables -w -A "$chain" -p udp --dport 53 -j RETURN
    iptables -w -A "$chain" -p tcp --dport 53 -j RETURN
    iptables -w -A "$chain" -p udp --dport 853 -j RETURN
    iptables -w -A "$chain" -p tcp --dport 853 -j RETURN
    iptables -w -A "$chain" -p udp --sport 68 --dport 67 -j RETURN
    ip6tables -w -A "$chain" -p udp --dport 53 -j RETURN
    ip6tables -w -A "$chain" -p tcp --dport 53 -j RETURN
    ip6tables -w -A "$chain" -p udp --dport 853 -j RETURN
    ip6tables -w -A "$chain" -p tcp --dport 853 -j RETURN
    ip6tables -w -A "$chain" -p udp --sport 546 --dport 547 -j RETURN
    ip6tables -w -A "$chain" -p ipv6-icmp -d fe80::/10 -j RETURN
    ip6tables -w -A "$chain" -p ipv6-icmp -d ff02::/16 -j RETURN

    # Resolve the allowlist at firewall-reload time. FQDNs are exact names;
    # subdomains and CDNs have to be listed in the configuration.
    for name in ${lib.concatStringsSep " " (map lib.escapeShellArg cfg.allowedFqdns)}; do
      addrs=$(${pkgs.coreutils}/bin/timeout 5 ${pkgs.glibc.getent}/bin/getent ahosts "$name" 2>/dev/null \
        | ${pkgs.coreutils}/bin/cut -d' ' -f1 | ${pkgs.coreutils}/bin/sort -u || true)
      printf '%s\n' "$addrs" | while read -r addr rest; do
        [ -n "$addr" ] || continue
        case "$addr" in
          *:*) ip6tables -w -A "$chain" -d "$addr" -j RETURN ;;
          *) iptables -w -A "$chain" -d "$addr" -j RETURN ;;
        esac
      done
    done

    iptables -w -A "$chain" -j DROP
    ip6tables -w -A "$chain" -j DROP

    for cmd in iptables ip6tables; do
      $cmd -w -D OUTPUT -j "$chain" 2>/dev/null || true
      $cmd -w -I OUTPUT 1 -j "$chain"
    done
  '';

  cleanup = pkgs.writeShellScript "lan-isolation-cleanup" ''
    export PATH=${lib.makeBinPath [ pkgs.iptables pkgs.nftables pkgs.coreutils pkgs.gnused ]}:$PATH
    set -eu

    ${pkgs.nftables}/bin/nft list tables 2>/dev/null \
      | sed -n 's/^table netdev \(laniso[0-9][0-9]*\)$/\1/p' \
      | while read -r table; do
          ${pkgs.nftables}/bin/nft delete table netdev "$table" 2>/dev/null || true
        done

    for cmd in iptables ip6tables; do
      $cmd -w -S 2>/dev/null \
        | sed -n 's/^-N \(laniso[0-9][0-9]*-in\)$/\1/p' \
        | while read -r chain; do
            $cmd -w -D nixos-fw -j "$chain" 2>/dev/null || true
            $cmd -w -F "$chain" 2>/dev/null || true
            $cmd -w -X "$chain" 2>/dev/null || true
          done
      $cmd -w -S 2>/dev/null \
        | sed -n 's/^-N \(laniso[0-9][0-9]*-out\)$/\1/p' \
        | while read -r chain; do
            $cmd -w -D OUTPUT -j "$chain" 2>/dev/null || true
            $cmd -w -F "$chain" 2>/dev/null || true
            $cmd -w -X "$chain" 2>/dev/null || true
          done
      $cmd -w -D OUTPUT -j laniso-egress 2>/dev/null || true
      $cmd -w -F laniso-egress 2>/dev/null || true
      $cmd -w -X laniso-egress 2>/dev/null || true
    done

    # Clean up the artifact names used by the in-tree module before this
    # code was extracted into its own flake.
    ${pkgs.nftables}/bin/nft delete table netdev nexos_wired_l2 2>/dev/null || true
    for cmd in iptables ip6tables; do
      $cmd -w -D nixos-fw -j nexos-wired-in 2>/dev/null || true
      $cmd -w -D OUTPUT -j nexos-wired-out 2>/dev/null || true
      $cmd -w -F nexos-wired-in 2>/dev/null || true
      $cmd -w -X nexos-wired-in 2>/dev/null || true
      $cmd -w -F nexos-wired-out 2>/dev/null || true
      $cmd -w -X nexos-wired-out 2>/dev/null || true
    done
  '';

  interfaces = lib.attrNames cfg.interfaces;
  isolations = lib.imap0
    (index: iface:
      let rules = cfg.interfaces.${iface}; in
      if cfg.mode == "denylist"
      then mkDenylist index iface rules
      else mkAllowlist index iface rules)
    interfaces;
in
{
  options.services.lanIsolation = {
    enable = lib.mkEnableOption "per-interface LAN policy with L2/L3 rules";

    mode = lib.mkOption {
      type = lib.types.enum [ "allowlist" "denylist" ];
      default = "allowlist";
      description = ''
        How the rules in {option}`services.lanIsolation.interfaces` are
        interpreted.

        `allowlist`: the interface is isolated to the gateway by default and
        each rule allows its MAC/IP/ports.

        `denylist`: the interface allows everything by default and each rule
        denies its MAC/IP/ports.
      '';
    };

    blockedFqdns = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        Fully qualified domain names to block host-wide by pointing them at
        `0.0.0.0` and `::` in `/etc/hosts`. This is independent of the
        interface rules. `/etc/hosts` has no wildcard support, so subdomains
        must be listed individually.
      '';
    };

    allowedFqdns = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        Exact FQDNs allowed by a host-wide default-deny egress policy. When
        non-empty, outbound IPv4/IPv6 traffic is dropped unless it is
        loopback, DNS, DHCP/ND, established/related, or to an address resolved
        from one of these names. Subdomains and required CDNs must be listed
        individually. Do not combine with `blockedFqdns`.
      '';
    };

    interfaces = lib.mkOption {
      type = lib.types.attrsOf (lib.types.listOf ruleType);
      default = { };
      description = ''
        Interfaces governed by {option}`services.lanIsolation.mode`. The
        attribute name is the interface name. In allowlist mode every listed
        interface is isolated even when its rule list is empty (then only the
        gateway is allowed); in denylist mode an empty list leaves the
        interface open. Each rule matches an L2 source MAC and a new L3
        connection from an IP to a local destination port, optionally matching
        the source port.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    networking.hostFiles = lib.optionals (cfg.blockedFqdns != [ ]) [
      (pkgs.writeText "lan-isolation-blocked-fqdns" (
        lib.concatMapStrings (fqdn: ''
          0.0.0.0 ${fqdn}
          :: ${fqdn}
        '') cfg.blockedFqdns
      ))
    ];

    assertions = [
      {
        assertion = config.networking.firewall.enable;
        message = "services.lanIsolation requires networking.firewall.enable = true.";
      }
      {
        assertion =
          !(config.networking.firewall ? backend)
          || config.networking.firewall.backend == "iptables";
        message = "services.lanIsolation currently requires the iptables firewall backend.";
      }
      {
        assertion = cfg.allowedFqdns == [ ] || cfg.blockedFqdns == [ ];
        message = "services.lanIsolation: use either allowedFqdns or blockedFqdns, not both.";
      }
    ];

    networking.firewall.extraCommands = ''
      ${cleanup}
      ${lib.concatMapStrings (s: "${s}\n") isolations}
      ${lib.optionalString (cfg.allowedFqdns != [ ]) "${allowedEgress}\n"}
    '';
    networking.firewall.extraStopCommands = "${cleanup}";

    # Refresh the rules after DHCP/RA changes. The gateway MAC and the
    # on-link prefixes are discovered while the interface is up.
    networking.networkmanager.dispatcherScripts = [
      {
        type = "basic";
        source = pkgs.writeShellScript "lan-isolation-refresh" ''
          case "''${2:-}" in
            up | down | dhcp4-change | dhcp6-change | connectivity-change)
              ${config.systemd.package}/bin/systemctl --no-block reload firewall.service
              ;;
          esac
        '';
      }
    ];
  };
}
