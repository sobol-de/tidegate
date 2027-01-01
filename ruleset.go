package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const table = "inet tidegate"

// Ports der Verwaltungszonen: SSH und Weboberfläche.
const webPort = 8443

const header = "table " + table + " {}\ndelete table " + table + "\n"

// lockdown sperrt alles außer lokalem und bestehendem Verkehr.
const lockdown = header + `table ` + table + ` {
	chain input {
		type filter hook input priority filter; policy drop;
		iif lo accept
		ct state established,related accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
`

var protoMatch = map[string]string{
	"any": "", "tcp": "meta l4proto tcp ", "udp": "meta l4proto udp ",
	"tcp+udp": "meta l4proto { tcp, udp } ", "icmp": "meta l4proto { icmp, ipv6-icmp } ",
}

// liveLog kopiert Pakete an die Live-Ansicht, begrenzt gegen Fluten.
func liveLog(action, id string) string {
	return fmt.Sprintf("limit rate 50/second burst 100 packets log prefix \"%s:%s\" group %d snaplen 128", action, id, nflogGroup)
}

func ifset(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = `"` + n + `"`
	}
	return "{ " + strings.Join(q, ", ") + " }"
}

func addrset(p []netip.Prefix) string {
	s := make([]string, len(p))
	for i, x := range p {
		s[i] = x.String()
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

func portset(p [][2]int) string {
	s := make([]string, len(p))
	for i, x := range p {
		s[i] = fmt.Sprint(x[0])
		if x[1] != x[0] {
			s[i] = fmt.Sprintf("%d-%d", x[0], x[1])
		}
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

func (c *Config) zoneIfs(name string) string {
	for _, z := range c.Zones {
		if z.Name == name {
			return ifset(z.Interfaces)
		}
	}
	return ifset(nil) // durch Validate ausgeschlossen, nft würde es ablehnen
}

// families liefert die Adressbedingungen, je eine pro IP-Version.
func (c *Config) families(src, dst string) ([]string, error) {
	if src == "" && dst == "" {
		return []string{""}, nil
	}
	var s, d [2][]netip.Prefix
	var err error
	if src != "" {
		if s[0], s[1], err = c.resolve(src); err != nil {
			return nil, err
		}
	}
	if dst != "" {
		if d[0], d[1], err = c.resolve(dst); err != nil {
			return nil, err
		}
	}
	var out []string
	for i, fam := range []string{"ip", "ip6"} {
		if (src != "" && len(s[i]) == 0) || (dst != "" && len(d[i]) == 0) {
			continue
		}
		m := ""
		if src != "" {
			m += fam + " saddr " + addrset(s[i]) + " "
		}
		if dst != "" {
			m += fam + " daddr " + addrset(d[i]) + " "
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, errors.New("Quelle und Ziel haben keine gemeinsame IP-Version")
	}
	return out, nil
}

// Render übersetzt eine geprüfte Konfiguration in ein nft-Skript.
// nft lädt das Skript als eine Transaktion: ganz oder gar nicht.
func (c *Config) Render() (string, error) {
	c = c.effective()
	owner := map[string]string{} // letzte Sicherung: Jede wirkliche Schnittstelle gehört zu genau einer Zone.
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			if o, ok := owner[i]; ok {
				return "", fmt.Errorf("die Schnittstelle %s gehört zu %s und %s", i, o, z.Name)
			}
			owner[i] = z.Name
		}
	}
	var in, fwd, dnat, pfwd, snat, mgmt, cnt strings.Builder
	for _, r := range c.Rules {
		fmt.Fprintf(&cnt, "\tcounter r_%s {}\n", r.ID)
		if !r.Enabled {
			continue
		}
		fams, err := c.families(r.Source, r.Destination)
		if err != nil {
			return "", err
		}
		ports, err := parsePorts(r.Ports)
		if err != nil {
			return "", err
		}
		zone := ""
		if r.From != "any" {
			zone = "iifname " + c.zoneIfs(r.From) + " "
		}
		out := &fwd
		if r.To == "firewall" {
			out = &in
		} else if r.To != "any" {
			zone += "oifname " + c.zoneIfs(r.To) + " "
		}
		proto := protoMatch[r.Protocol]
		if ports != nil {
			proto += "th dport " + portset(ports) + " "
		}
		for _, f := range fams {
			m := zone + f + proto
			if r.Log {
				fmt.Fprintf(out, "\t\t%slimit rate 10/second log prefix \"tidegate %s %s: \"\n", m, r.ID, r.Action)
			}
			if r.Log || r.Action != "accept" {
				fmt.Fprintf(out, "\t\t%s%s\n", m, liveLog(r.Action, r.ID))
			}
			fmt.Fprintf(out, "\t\t%scounter name r_%s %s\n", m, r.ID, r.Action)
		}
	}
	var inner []string
	for _, z := range c.Zones {
		if !z.Masquerade {
			inner = append(inner, z.Interfaces...)
		}
	}
	if len(c.PortForwards) > 0 {
		for _, i := range inner {
			fmt.Fprintf(&snat, "\t\tiifname \"%s\" oifname \"%s\" ct status dnat meta nfproto ipv4 masquerade\n", i, i)
		}
	}
	for _, p := range c.PortForwards {
		fmt.Fprintf(&cnt, "\tcounter r_%s {}\n", p.ID)
		if !p.Enabled {
			continue
		}
		src := ""
		if p.Source != "" {
			v4, _, err := c.resolve(p.Source)
			if err != nil {
				return "", err
			}
			src = "ip saddr " + addrset(v4) + " "
		}
		zone := "iifname " + c.zoneIfs(p.From) + " "
		fmt.Fprintf(&dnat, "\t\t%s%sfib daddr type local %s dport %d dnat ip to %s:%d\n", zone, src, p.Protocol, p.Port, p.TargetIP, p.TargetPort)
		fmt.Fprintf(&pfwd, "\t\t%s%sct status dnat ct original proto-dst %d ip daddr %s %s dport %d counter name r_%s accept\n", zone, src, p.Port, p.TargetIP, p.Protocol, p.TargetPort, p.ID)
		// Aus den inneren Netzen soll die öffentliche Adresse genauso funktionieren (Hairpin-NAT).
		// Die eigene Adresse der Firewall im jeweiligen Netz bleibt unberührt.
		if p.Source == "" && len(inner) > 0 {
			in := "iifname " + ifset(inner) + " "
			fmt.Fprintf(&dnat, "\t\t%sfib daddr type local fib daddr . iif type != local %s dport %d dnat ip to %s:%d\n", in, p.Protocol, p.Port, p.TargetIP, p.TargetPort)
			fmt.Fprintf(&pfwd, "\t\t%sct status dnat ct original proto-dst %d ip daddr %s %s dport %d counter name r_%s accept\n", in, p.Port, p.TargetIP, p.Protocol, p.TargetPort, p.ID)
		}
	}
	for _, z := range c.Zones {
		if z.Management {
			fmt.Fprintf(&mgmt, "\t\tiifname %s tcp dport { 22, %d } accept\n", ifset(z.Interfaces), webPort)
			fmt.Fprintf(&mgmt, "\t\tiifname %s icmp type echo-request accept\n", ifset(z.Interfaces))
			fmt.Fprintf(&mgmt, "\t\tiifname %s icmpv6 type echo-request accept\n", ifset(z.Interfaces))
		}
		if z.Masquerade {
			// Router-Ankündigungen nur von außen, sonst könnte ein Gerät im LAN die Firewall umleiten.
			fmt.Fprintf(&mgmt, "\t\tiifname %s icmpv6 type nd-router-advert ip6 hoplimit 255 accept\n", ifset(z.Interfaces))
			fmt.Fprintf(&snat, "\t\toifname %s meta nfproto ipv4 masquerade\n", ifset(z.Interfaces))
			if c.IPv6.Enabled {
				// Antworten an den DHCPv6-Client des Systems
				fmt.Fprintf(&mgmt, "\t\tiifname %s ip6 saddr fe80::/10 udp dport 546 accept\n", ifset(z.Interfaces))
				if c.IPv6.NAT {
					fmt.Fprintf(&snat, "\t\toifname %s meta nfproto ipv6 masquerade\n", ifset(z.Interfaces))
				}
			}
		}
	}
	for _, s := range c.Services {
		fmt.Fprintf(&mgmt, "\t\tiifname \"%s\" meta l4proto { tcp, udp } th dport 53 accept\n", s.Interface)
		if s.DHCP {
			fmt.Fprintf(&mgmt, "\t\tiifname \"%s\" udp dport 67 accept\n", s.Interface)
		}
		if c.IPv6.Enabled && s.Address6 != "" {
			fmt.Fprintf(&mgmt, "\t\tiifname \"%s\" icmpv6 type nd-router-solicit accept\n", s.Interface)
		}
	}
	if c.WireGuard.Enabled {
		fmt.Fprintf(&mgmt, "\t\tudp dport %d accept\n", c.WireGuard.Port)
	}
	if c.OpenVPN.Enabled {
		fmt.Fprintf(&mgmt, "\t\t%s dport %d accept\n", c.OpenVPN.Proto, c.OpenVPN.Port)
	}
	if len(c.activeSites("wireguard")) > 0 {
		fmt.Fprintf(&mgmt, "\t\tudp dport %d accept\n", c.sitePort())
	}
	if len(c.activeSites("ipsec")) > 0 {
		mgmt.WriteString("\t\tudp dport { 500, 4500 } accept\n\t\tmeta l4proto esp accept\n")
	}
	// Gefälschte Absender: Aus den inneren Netzen kommt nur, was dorthin auch zurückfindet,
	// und von außen nie eine Adresse, die innen zu Hause ist.
	var outer []string
	for _, z := range c.Zones {
		if z.Masquerade {
			outer = append(outer, z.Interfaces...)
		}
	}
	spoof := func(cond string) (s string) {
		drop := liveLog("drop", "spoof") + "\n"
		if len(inner) > 0 {
			m := "\t\tiifname " + ifset(inner) + " " + cond + "fib saddr . iif oif missing "
			s += m + drop + m + "counter name d_drop drop\n"
			if len(outer) > 0 {
				m := "\t\tiifname " + ifset(outer) + " fib saddr oifname " + ifset(inner) + " "
				s += m + drop + m + "counter name d_drop drop\n"
			}
		}
		return
	}
	sd, err := c.sdwanChains()
	if err != nil {
		return "", err
	}
	return header + "table " + table + " {\n" + "\tcounter d_drop {}\n" + cnt.String() + `	chain input {
		type filter hook input priority filter; policy drop;
		iif lo accept
		ct state established,related accept
		ct state invalid drop
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
` + spoof("ip saddr != 0.0.0.0 ") + mgmt.String() + in.String() + "\t\t" + liveLog("drop", "") + `
		counter name d_drop
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu
		ct state established,related accept
		ct state invalid drop
` + spoof("") + fwd.String() + pfwd.String() + "\t\t" + liveLog("drop", "") + `
		counter name d_drop
	}
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
` + dnat.String() + `	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
` + snat.String() + "\t}\n" + sd + "}\n", nil
}
