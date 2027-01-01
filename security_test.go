package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Setzt in jedes Textfeld einer gültigen Konfiguration nacheinander Schadtext ein.
func TestSecurityInjection(t *testing.T) {
	base := func() *Config {
		c := starter("wan0", "lan0")
		c.Aliases = []Alias{{"liste", []string{"10.1.0.0/16"}}}
		c.VLANs = []VLAN{{Parent: "lan0", ID: 20, Address: "10.0.20.1/24"}}
		c.Zones[0].Interfaces = append(c.Zones[0].Interfaces, "wan1", "wan2")
		c.Links = []Link{{Interface: "wan0", Mode: "pppoe", User: "nutzer#1@x.example", Password: "geheim", VLAN: 7}, {Interface: "wan1", Mode: "static", Address: "198.51.100.9/24", Gateway: "198.51.100.1", DNS: []string{"9.9.9.9"}}, {Interface: "wan2", Mode: "dhcp"}, {Interface: "lan0", Mode: "static", Address: "10.0.0.1/24"}}
		c.Rules = append(c.Rules, Rule{ID: "x1", Enabled: true, Action: "accept", From: "lan", To: "wan", Source: "liste", Destination: "9.9.9.9", Protocol: "tcp", Ports: "80", Log: true, Comment: "k"})
		c.PortForwards = []PortForward{{ID: "p1", Enabled: true, From: "wan", Source: "liste", Protocol: "tcp", Port: 80, TargetIP: "10.0.0.5", TargetPort: 80}}
		c.Services = []Service{{Interface: "lan0", DHCP: true, Start: "10.0.0.100", End: "10.0.0.120", Hours: 1, Address6: "fd12:3456:789a:1::1/64"}}
		c.IPv6.Enabled = true
		c.Hosts = []Host{{Name: "nas", IP: "10.0.0.9", MAC: "02:00:00:00:00:01"}}
		c.DNS = DNS{Domain: "heim", Upstreams: []string{"9.9.9.9"}, Block: true, BlockLists: []string{"https://x.example/a"}, Allow: []string{"a.example"}}
		k := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		c.WireGuard = WireGuard{Enabled: true, Address: "10.10.30.1/24", Port: 51820, Endpoint: "vpn.example", Peers: []Peer{{Name: "h", PublicKey: k, Address: "10.10.30.2", Enabled: true}}}
		c.OpenVPN = OpenVPN{Enabled: true, Address: "10.10.40.1/24", Proto: "udp", Port: 1194, Endpoint: "vpn.example", Clients: []OVPNClient{{ID: "c1", Name: "l", Address: "10.10.40.2", Enabled: true}}}
		c.Sites = []Site{{ID: "s1", Name: "a", Enabled: true, Type: "ipsec", Endpoint: "198.51.100.1", Networks: []string{"10.60.0.0/24"}, LocalNetworks: []string{"10.0.0.0/24"}, LocalID: "a", RemoteID: "b", PSK: strings.Repeat("x", 20)},
			{ID: "s2", Name: "b", Enabled: true, Type: "wireguard", Endpoint: "x.example:1", Networks: []string{"10.61.0.0/24"}, PublicKey: k}}
		c.SDWAN = SDWAN{Enabled: true, Mode: "failover", Uplinks: []Uplink{{Name: "g", Interface: "wan0", Gateway: "10.9.9.9", Weight: 1}}, Checks: []string{"1.1.1.1"}, Policies: []Policy{{ID: "q1", Enabled: true, Name: "t", Source: "liste", Destination: "", Protocol: "tcp", Ports: "1", Uplink: "wan0"}}}
		return c
	}
	all := func(c *Config) string {
		s, err := c.Render()
		if err != nil {
			return "RENDER " + err.Error()
		}
		out := s + "\x1e" + c.dnsmasqConf("/d", "u") + "\x1e" + c.WireGuard.conf("K") + "\x1e" + c.siteWGConf("K") + "\x1e" + c.openvpnConf("/d") + "\x1e" + c.swanctlConf()
		for _, k := range c.Links {
			out += "\x1e" + strings.NewReplacer("$(", "", "`", "").Replace(k.pppConf("ppp0", "/self", "/lease")) // pppd kennt beides nicht
		}
		return out
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Count(all(base()), "\n")
	bad := []string{"\n", "\r", "\"", "'", ";", "{", "}", "#", "\\", "$(id)", "`id`", "\x00", " accept", ",", "/", "%any", "\u2028", "../x", "\nscript-security 2\nup /bin/sh"}
	fields, accepted := 0, map[string]bool{}
	var walk func(v reflect.Value, path string, f func(reflect.Value, string))
	walk = func(v reflect.Value, path string, f func(reflect.Value, string)) {
		switch v.Kind() {
		case reflect.String:
			f(v, path)
		case reflect.Struct:
			for i := range v.NumField() {
				walk(v.Field(i), path+"."+v.Type().Field(i).Name, f)
			}
		case reflect.Slice:
			for i := range v.Len() {
				walk(v.Index(i), path+"[]", f)
			}
		}
	}
	n := 0
	walk(reflect.ValueOf(base()).Elem(), "", func(reflect.Value, string) { n++ })
	for i := range n {
		for _, x := range bad {
			for mode := range 3 {
				c := base()
				k, name := 0, ""
				walk(reflect.ValueOf(c).Elem(), "", func(v reflect.Value, p string) {
					if k == i {
						s := v.String()
						v.SetString([]string{s + x, x + s, s[:len(s)/2] + x + s[len(s)/2:]}[mode])
						name = p
					}
					k++
				})
				fields++
				if c.Validate() != nil {
					continue
				}
				out := all(c)
				if strings.HasPrefix(out, "RENDER") {
					continue
				}
				if d := strings.Count(out, "\n"); d != lines || strings.Contains(out, "\x00") || strings.Contains(out, "id`") || strings.Contains(out, "$(") {
					t.Errorf("%s nimmt %q an und verändert die Ausgabe (%d statt %d Zeilen)", name, x, d, lines)
				}
				accepted[name] = true
			}
		}
	}
	t.Logf("%d Felder, %d Versuche, Sonderzeichen angenommen in: %v", n, fields, reflect.ValueOf(accepted).MapKeys())
}

// Jede API-Adresse muss ohne Anmeldung gesperrt sein.
func TestSecurityRoutes(t *testing.T) {
	re := regexp.MustCompile(`HandleFunc\("(GET|POST) (/api/[^"]*)", (s\.auth)?`)
	files, _ := os.ReadDir(".")
	d := t.TempDir()
	s := &Server{dir: d, sessions: nil}
	s.m = &Manager{sys: &fake{}, path: d + "/config.json", confirmed: starter("wan0", "lan0"), audit: s.audit}
	h := s.handler()
	n := 0
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") || f.Name() == "split.go" {
			continue
		}
		b, _ := os.ReadFile(f.Name())
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			n++
			p := strings.Replace(m[2], "{name}", "20260101-000000.json", 1)
			for _, ck := range []string{"", sessionCookie + "=", sessionCookie + "=AAAA"} {
				r := httptest.NewRequest(m[1], p, strings.NewReader("{}"))
				if ck != "" {
					r.Header.Set("Cookie", ck)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 401 && p != "/api/ping" && p != "/api/login" {
					t.Errorf("%s %s ohne Anmeldung: %d", m[1], p, w.Code)
				}
			}
		}
	}
	t.Logf("%d Adressen geprüft", n)
}

func FuzzNFLOG(f *testing.F) {
	f.Add([]byte{8, 0, 4, 0, 0, 0, 0, 1, 28, 0, 9, 0, 0x45, 0, 0, 20})
	f.Fuzz(func(t *testing.T, b []byte) { parseNFLOG(b, func(uint32) string { return "x" }) })
}
func FuzzArchive(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) { archiveVersion(b) }) }
func FuzzList(f *testing.F) {
	f.Add([]byte("0.0.0.0 a.b\n*.c.d\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m := map[string]bool{}
		parseList(bytes.NewReader(b), m)
		for d := range m {
			if strings.ContainsAny(d, "/\n#= ") {
				t.Fatal(d)
			}
		}
	})
}
func FuzzConfig(f *testing.F) {
	b, _ := json.Marshal(starter("wan0", "lan0"))
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		if c, err := parseConfig(bytes.NewReader(b)); err == nil {
			c.Render()
			c.dnsmasqConf("/d", "u")
			c.checkLocal(map[string][]netip.Prefix{})
		}
	})
}
func FuzzStatus(f *testing.F) {
	f.Fuzz(func(t *testing.T, s string) { parseWGDump(s); parseSAs(s); parsePub(s) })
}

func TestGuard(t *testing.T) {
	var g guard
	now := time.Now()
	for i := range 4 { // 4 falsche Versuche, danach muss die Adresse warten
		done, err := g.enter("10.0.0.66", now.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatal(i, err)
		}
		done(false)
	}
	if _, err := g.enter("10.0.0.66", time.Now()); err == nil {
		t.Fatal("Rateversuche werden nicht gebremst")
	}
	done, err := g.enter("10.0.0.3", time.Now()) // der Admin nebenan ist nicht betroffen
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.enter("10.0.0.3", time.Now()); err == nil {
		t.Fatal("zwei gleichzeitige Prüfungen von einer Adresse")
	}
	done(true)
	for range codeMax {
		if !g.codeAllowed(now) {
			t.Fatal("zu früh gesperrt")
		}
		g.wrongCode(now)
	}
	if g.codeAllowed(now) || !g.codeAllowed(now.Add(codeWindow)) {
		t.Fatal("Grenze für falsche Codes greift nicht")
	}
}

func TestSecurityMisc(t *testing.T) {
	d := t.TempDir()
	s := &Server{dir: d}
	for range 3 { // Protokoll wächst nicht unbegrenzt und bleibt lesbar
		os.WriteFile(d+"/audit.log", bytes.Repeat([]byte("{\"event\":\"alt\"}\n"), auditMax/16+100), 0o600)
		s.audit("x", "neu")
	}
	l := s.auditTail(100)
	if len(l) != 100 || !strings.Contains(string(l[99]), "neu") {
		t.Fatal(len(l))
	}
	if i, _ := os.Stat(d + "/audit.log"); i.Size() > 1000 {
		t.Fatal("nicht gewechselt", i.Size())
	}
	// Backup braucht das Passwort, eine Sitzung reicht nicht
	c := starter("wan0", "lan0")
	s.m = &Manager{sys: &fake{}, path: d + "/config.json", confirmed: c, audit: s.audit}
	if err := setPassword(d, "richtiges-passwort"); err != nil {
		t.Fatal(err)
	}
	s.sessions = map[string]*session{"tok": {time.Now(), time.Now(), time.Now()}}
	h := s.handler()
	for body, want := range map[string]int{`{"password":"angreifer-passwort"}`: 403, `{"password":"angreifer-passwort","login":"richtiges-passwort"}`: 200} {
		r := httptest.NewRequest("POST", "/api/backup", strings.NewReader(body))
		r.Header.Set("Cookie", sessionCookie+"=tok")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(body, w.Code)
		}
	}
	// Regeln gegen gefälschte Absender stehen vor allen eigenen
	n, _ := c.Render()
	if a, b := strings.Index(n, "fib saddr . iif oif missing"), strings.Index(n, "r_lanout accept"); a < 0 || a > b {
		t.Fatal(n)
	}
	if strings.Contains(strings.Split(n, "chain forward")[0], "iifname { \"lan0\" } icmpv6 type nd-router-advert") {
		t.Fatal("Router-Ankündigung aus dem LAN")
	}
}
