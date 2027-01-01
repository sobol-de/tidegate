package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func linkConfig(l ...Link) *Config {
	c := starter("wan0", "lan0")
	c.Links = l
	return c
}

func TestLinksValidate(t *testing.T) {
	ppp := Link{Interface: "wan0", Mode: "pppoe", User: "001234567#0001@t-online.de", Password: `a"b\c d`, VLAN: 7}
	fix := Link{Interface: "wan0", Mode: "static", Address: "203.0.113.10/29", Gateway: "203.0.113.9", DNS: []string{"9.9.9.9"}}
	lan := Link{Interface: "lan0", Mode: "static", Address: "192.168.7.1/24"}
	mod := func(k Link, f func(*Link)) Link { f(&k); return k }
	for i, l := range [][]Link{{ppp}, {fix, lan}, {{Interface: "wan0", Mode: "dhcp", VLAN: 7}}, {mod(fix, func(k *Link) { k.Address = "203.0.113.10/32" })}} {
		if err := linkConfig(l...).Validate(); err != nil {
			t.Errorf("gut %d: %v", i, err)
		}
	}
	for i, l := range [][]Link{
		{ppp, ppp}, {{Interface: "fremd", Mode: "dhcp"}}, {{Interface: "lan0", Mode: "dhcp"}}, {{Interface: "wan0"}},
		{mod(ppp, func(k *Link) { k.Password = "" })}, {mod(ppp, func(k *Link) { k.Password = "a\nplugin x" })}, {mod(ppp, func(k *Link) { k.MTU = 1500 })},
		{mod(ppp, func(k *Link) { k.VLAN = 4095 })}, {mod(ppp, func(k *Link) { k.Address = "1.2.3.4/24" })},
		{mod(fix, func(k *Link) { k.Gateway = "" })}, {mod(fix, func(k *Link) { k.Gateway = "203.0.113.10" })}, {mod(fix, func(k *Link) { k.DNS = nil })},
		{mod(fix, func(k *Link) { k.Address = "203.0.113.8/29" })}, {mod(fix, func(k *Link) { k.Address = "203.0.113.15/29" })},
		{mod(lan, func(k *Link) { k.Gateway = "192.168.7.9" })},
	} {
		if linkConfig(l...).Validate() == nil {
			t.Errorf("schlecht %d wurde angenommen: %+v", i, l)
		}
	}
}

func TestLinksEffective(t *testing.T) {
	c := linkConfig(Link{Interface: "wan0", Mode: "pppoe", User: "u", Password: "p", VLAN: 7})
	c.SDWAN = SDWAN{Enabled: true, Mode: "failover", Uplinks: []Uplink{{Interface: "wan0", Weight: 1}}, Policies: []Policy{{ID: "a", Enabled: true, Protocol: "any", Uplink: "wan0"}}}
	s, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	dev := pppName("wan0")
	for _, x := range []string{`oifname { "wan0", "` + dev + `" } meta nfproto ipv4 masquerade`, `iifname "` + dev + `" ct state new ct mark set 0x100`} {
		if !strings.Contains(s, x) {
			t.Errorf("fehlt: %s", x)
		}
	}
	if len(c.Zones[0].Interfaces) != 1 || c.SDWAN.Uplinks[0].Interface != "wan0" {
		t.Error("die gespeicherte Konfiguration wurde verändert")
	}
	c.Services = []Service{{Interface: "lan0"}}
	if d := c.dnsmasqConf("/d", "u"); !strings.Contains(d, "resolv-file="+linkResolv) {
		t.Error("DNS-Server des Anbieters fehlen")
	}
}

func TestLinksSecrets(t *testing.T) {
	old := linkConfig(Link{Interface: "wan0", Mode: "pppoe", User: "u", Password: "geheim"})
	if old.redacted().Links[0].Password != "" || old.Links[0].Password != "geheim" {
		t.Fatal("Passwort nicht entfernt")
	}
	c := old.redacted()
	if c.keepSecrets(old); c.Links[0].Password != "geheim" {
		t.Error("leeres Feld behält das Passwort nicht")
	}
	c = old.redacted()
	c.Links[0].User = "anderer"
	if c.keepSecrets(old); c.Links[0].Password != "" {
		t.Error("Passwort wandert zu einem anderen Benutzer")
	}
	if p := (Link{Interface: "wan0", User: `a"b`, Password: `c\d`, VLAN: 7}).pppConf("ppp3", "/s", "/l"); !strings.Contains(p, `user "a\"b"`) || !strings.Contains(p, `password "c\\d"`) || !strings.Contains(p, "nic-wan0.7\nunit 3\n") {
		t.Error(p)
	}
}

func TestLease(t *testing.T) {
	a, g, d, err := lease{Address: "10.1.2.3", Bits: "24", Gateway: "10.1.2.1 10.1.2.2", DNS: "9.9.9.9 x;y 9.9.9.9 127.0.0.1 1.1.1.1"}.parse()
	if err != nil || a.String() != "10.1.2.3/24" || g.String() != "10.1.2.1" || strings.Join(d, ",") != "9.9.9.9,1.1.1.1" {
		t.Error(a, g, d, err)
	}
	for _, l := range []lease{{}, {Address: "127.0.0.1", Bits: "8"}, {Address: "1.2.3.4", Bits: "0"}, {Address: "1.2.3.4;id", Bits: "24"}, {Address: "224.0.0.1", Bits: "4"}} {
		if _, _, _, err := l.parse(); err == nil {
			t.Errorf("%+v angenommen", l)
		}
	}
}

func TestLinkHook(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	t.Setenv("IPLOCAL", "100.64.0.9")
	t.Setenv("IPREMOTE", "100.64.0.1")
	t.Setenv("DNS1", "9.9.9.9")
	if err := linkHook(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != `{"event":"bound","address":"100.64.0.9","bits":"32","gateway":"100.64.0.1","dns":"9.9.9.9 "}` {
		t.Error(string(b))
	}
}

func TestCheckLinks(t *testing.T) {
	addrs := func() map[string][]netip.Prefix {
		return map[string][]netip.Prefix{"wan0": {netip.MustParsePrefix("192.168.1.5/24")}, "lan0": {netip.MustParsePrefix("10.0.0.1/24")}}
	}
	c := linkConfig(Link{Interface: "lan0", Mode: "static", Address: "192.168.1.1/24"})
	if c.checkLocal(addrs()) == nil {
		t.Error("LAN im Netz des WAN angenommen")
	}
	c.Links[0].Address = "10.7.0.1/24"
	c.Services = []Service{{Interface: "lan0", DHCP: true, Start: "10.7.0.100", End: "10.7.0.200", Hours: 1}}
	if err := c.checkLocal(addrs()); err != nil {
		t.Error(err)
	}
	c.Services[0].End = "10.0.0.200"
	if c.checkLocal(addrs()) == nil {
		t.Error("alter DHCP-Bereich mit neuer LAN-Adresse angenommen")
	}
}
