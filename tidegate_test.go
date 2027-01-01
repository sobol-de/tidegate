package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type fake struct {
	loaded  string
	fwd     bool
	failVPN bool
	vlans   []VLAN
	failV   bool
	fail    map[string]bool // welche Regeln sich nicht laden lassen
}

func (f *fake) Check(string) error { return nil }
func (f *fake) Load(s string) error {
	if f.fail[s] {
		return errors.New("nft kaputt")
	}
	f.loaded = s
	return nil
}
func (f *fake) EnableForwarding() error      { f.fwd = true; return nil }
func (f *fake) DisableForwarding() error     { f.fwd = false; return nil }
func (f *fake) Counters() map[string]Counter { return nil }
func (f *fake) SyncVLANs(v []VLAN) error {
	if f.failV && len(v) > 0 {
		return errors.New("kaputt")
	}
	f.vlans = v
	return nil
}

func (f *fake) SyncVPN(*Config) error {
	if f.failVPN {
		return errors.New("vpn kaputt")
	}
	return nil
}
func (f *fake) Health(*Config) []ServiceState { return nil }
func (f *fake) Block() BlockStatus            { return BlockStatus{} }
func (f *fake) Uplinks() []UplinkStatus       { return nil }
func (f *fake) SyncLinks(*Config) error       { return nil }
func (f *fake) Links() []LinkStatus           { return nil }
func (f *fake) Reconnect(string) error        { return nil }
func (f *fake) SyncServices(c *Config) error {
	if len(c.Services) > 0 {
		return errors.New("dienst kaputt")
	}
	return nil
}

func newManager(t *testing.T, timeout time.Duration) (*Manager, *fake) {
	f := &fake{}
	m := &Manager{sys: f, path: filepath.Join(t.TempDir(), "config.json"), timeout: timeout, audit: func(string, string) {}}
	if err := starter("eth0", "eth1").save(m.path); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	return m, f
}

func changed() *Config {
	c := starter("eth0", "eth1")
	c.Rules[0].Action = "drop"
	return c
}

func TestTimeoutRollsBack(t *testing.T) {
	m, f := newManager(t, 30*time.Millisecond)
	before := f.loaded
	if err := m.Apply(changed(), "t"); err != nil {
		t.Fatal(err)
	}
	if f.loaded == before {
		t.Fatal("Änderung nicht geladen")
	}
	if err := m.Apply(changed(), "t"); !errors.Is(err, errPending) {
		t.Fatalf("zweite Änderung: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, left := m.State(); left != 0 || f.loaded != before {
		t.Fatal("nicht zurückgerollt")
	}
}

func TestConfirm(t *testing.T) {
	m, f := newManager(t, 50*time.Millisecond)
	old := time.Now()
	if err := m.Apply(changed(), "t"); err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm("t", old); !errors.Is(err, errOldConn) {
		t.Fatalf("alte Verbindung akzeptiert: %v", err)
	}
	if c, _ := loadConfig(m.path); c.Rules[0].Action != "accept" {
		t.Fatal("unbestätigte Änderung gespeichert")
	}
	after := f.loaded
	if err := m.Confirm("t", time.Now().Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if c, _ := loadConfig(m.path); c.Rules[0].Action != "drop" || f.loaded != after {
		t.Fatal("bestätigte Änderung ging verloren")
	}
}

func TestFailedApplyRestores(t *testing.T) {
	m, f := newManager(t, time.Minute)
	before := f.loaded
	f.failV = true
	c := changed()
	c.VLANs = []VLAN{{Parent: "eth1", ID: 20}}
	if m.Apply(c, "t") == nil || f.loaded != before {
		t.Fatal("alter Stand nicht wiederhergestellt")
	}
}

func TestValidateRejects(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"Injection Schnittstelle": func(c *Config) { c.Zones[0].Interfaces[0] = `a" } accept #` },
		"Injection Quelle":        func(c *Config) { c.Rules[0].Source = "1.1.1.1 } accept" },
		"Injection ID":            func(c *Config) { c.Rules[0].ID = "a accept\n" },
		"Injection Ports":         func(c *Config) { c.Rules[0].Protocol = "tcp"; c.Rules[0].Ports = "80 } accept" },
		"keine Verwaltung":        func(c *Config) { c.Zones[1].Management = false },
		"doppelte Schnittstelle":  func(c *Config) { c.Zones[1].Interfaces[0] = "eth0" },
		"unbekannte Zone":         func(c *Config) { c.Rules[0].To = "dmz" },
		"Ports ohne Protokoll":    func(c *Config) { c.Rules[0].Ports = "80" },
		"gemischte IP-Version":    func(c *Config) { c.Rules[0].Source = "10.0.0.1"; c.Rules[0].Destination = "fd00::1" },
		"VLAN-ID":                 func(c *Config) { c.VLANs = []VLAN{{Parent: "eth1", ID: 5000}} },
	} {
		c := starter("eth0", "eth1")
		edit(c)
		if c.Validate() == nil {
			t.Errorf("%s: wurde akzeptiert", name)
		}
	}
}

func TestServiceErrors(t *testing.T) {
	m, f := newManager(t, time.Minute)
	before := f.loaded
	c := changed()
	c.Services = []Service{{Interface: "eth1"}}
	if m.Apply(c, "t") == nil || f.loaded != before {
		t.Fatal("Fehler beim Anwenden muss abbrechen")
	}
	if err := c.save(m.path); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal("DHCP-Fehler darf den Start nicht verhindern:", err)
	}
}

func TestValidateServices(t *testing.T) {
	key := b64(make([]byte, 32))
	wg := func(p ...Peer) WireGuard {
		return WireGuard{Enabled: true, Address: "10.9.0.1/24", Port: 51820, Peers: p}
	}
	dhcp := Service{Interface: "eth1", DHCP: true, Start: "10.0.0.100", End: "10.0.0.200", Hours: 12}
	good := starter("eth0", "eth1")
	good.Services, good.WireGuard = []Service{dhcp}, wg(Peer{Name: "iPhone", PublicKey: key, Address: "10.9.0.2"})
	good.Hosts = []Host{{Name: "nas", IP: "10.0.0.5", MAC: "aa:bb:cc:dd:ee:ff"}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	lan := func(p string) map[string][]netip.Prefix {
		return map[string][]netip.Prefix{"eth1": {netip.MustParsePrefix(p)}}
	}
	if err := good.checkLocal(lan("10.0.0.1/24")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"10.0.1.1/24", "10.0.0.150/24", "10.0.0.1/7"} {
		if good.checkLocal(lan(p)) == nil {
			t.Errorf("%s wurde akzeptiert", p)
		}
	}
	for name, edit := range map[string]func(*Config){
		"DHCP nach außen":     func(c *Config) { c.Services = []Service{{Interface: "eth0"}} },
		"DHCP verdreht":       func(c *Config) { d := dhcp; d.Start, d.End = d.End, d.Start; c.Services = []Service{d} },
		"Injection Domain":    func(c *Config) { c.DNS.Domain = "lan\nserver=6.6.6.6" },
		"Injection Host":      func(c *Config) { c.Hosts = []Host{{Name: "a\nport=0", IP: "10.0.0.5"}} },
		"Injection MAC":       func(c *Config) { c.Hosts = []Host{{Name: "a", IP: "10.0.0.5", MAC: "x\ny"}} },
		"Injection Upstream":  func(c *Config) { c.DNS.Upstreams = []string{"1.1.1.1\nuser=root"} },
		"VPN fremdes Netz":    func(c *Config) { c.WireGuard = wg(Peer{PublicKey: key, Address: "10.8.0.2"}) },
		"VPN Schlüssel":       func(c *Config) { c.WireGuard = wg(Peer{PublicKey: "abc", Address: "10.9.0.2"}) },
		"VPN Firewalladresse": func(c *Config) { c.WireGuard = wg(Peer{PublicKey: key, Address: "10.9.0.1"}) },
	} {
		c := starter("eth0", "eth1")
		edit(c)
		if c.Validate() == nil {
			t.Errorf("%s: wurde akzeptiert", name)
		}
	}
}

func TestParseSAs(t *testing.T) {
	s := parseSAs("site-abc: #1, ESTABLISHED, IKEv2, 1_i* 2_r\n  local  'tidegate' @ 1.2.3.4[4500]\n  remote 'zentrale' @ 5.6.7.8[4500]\n  net: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256\n    in  c0ffee12 (-|0x0000002a),    840 bytes,    10 packets\n    out deadbeef (-|0x0000002a),   1680 bytes,    20 packets\nsite-def: #2, CONNECTING, IKEv2\n")
	if s["abc"] != (SiteStatus{true, "5.6.7.8", 840, 1680}) || s["def"].Up {
		t.Fatal(s)
	}
}

func TestValidateTunnels(t *testing.T) {
	key := b64(make([]byte, 32))
	ipsec := Site{ID: "a", Name: "a", Enabled: true, Type: "ipsec", Endpoint: "vpn.example.de", Networks: []string{"10.5.0.0/24"}, LocalNetworks: []string{"10.0.0.0/24"}, LocalID: "l", RemoteID: "r", PSK: "1234567890123456"}
	wg := Site{ID: "b", Name: "b", Enabled: true, Type: "wireguard", Networks: []string{"10.6.0.0/24"}, PublicKey: key}
	up := Uplink{Interface: "eth0", Weight: 1}
	base := func() *Config {
		c := starter("eth0", "eth1")
		c.Sites = []Site{ipsec, wg}
		c.SDWAN = SDWAN{Enabled: true, Mode: "failover", Uplinks: []Uplink{up}, Policies: []Policy{{ID: "p", Protocol: "tcp", Ports: "443", Uplink: "best"}}}
		c.OpenVPN = OpenVPN{Enabled: true, Address: "10.8.0.1/24", Proto: "udp", Port: 1194, Clients: []OVPNClient{{ID: "c1", Address: "10.8.0.2"}}}
		return c
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}
	if base().redacted().Sites[0].PSK != "" || base().Sites[0].PSK == "" {
		t.Fatal("Schlüssel nicht entfernt")
	}
	for name, edit := range map[string]func(*Config){
		"Injection Kennung":   func(c *Config) { c.Sites[0].LocalID = "a\"\n}" },
		"Injection Netz":      func(c *Config) { c.Sites[0].LocalNetworks = []string{"10.0.0.0/24\n}"} },
		"Injection Endpoint":  func(c *Config) { c.Sites[1].Endpoint = "a\n[Peer]" },
		"Injection Client":    func(c *Config) { c.OpenVPN.Clients[0].ID = "../x" },
		"kurzer Schlüssel":    func(c *Config) { c.Sites[0].PSK = "kurz" },
		"alles umleiten":      func(c *Config) { c.Sites[1].Networks = []string{"0.0.0.0/0"} },
		"Netze überschneiden": func(c *Config) { c.Sites[1].Networks = []string{"10.5.0.0/16"} },
		"Uplink ohne NAT":     func(c *Config) { c.SDWAN.Uplinks[0].Interface = "eth1" },
		"Policy ohne Uplink":  func(c *Config) { c.SDWAN.Policies[0].Uplink = "eth9" },
		"Policy Injection":    func(c *Config) { c.SDWAN.Policies[0].Source = "1.1.1.1 } accept" },
	} {
		c := base()
		edit(c)
		if c.Validate() == nil {
			t.Errorf("%s: wurde akzeptiert", name)
		}
	}
	c := base()
	if c.checkLocal(map[string][]netip.Prefix{"eth0": {netip.MustParsePrefix("10.6.0.9/16")}}) == nil {
		t.Error("Standortnetz überschneidet lokales Netz und wurde akzeptiert")
	}
}

func TestTOTP(t *testing.T) {
	// Testwerte aus RFC 6238, auf 6 Stellen gekürzt
	sec := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 20000000000: "353130"} {
		step, ok := checkTOTP(sec, want, 0, time.Unix(at, 0))
		if !ok {
			t.Fatal(at, totp(sec, at/30))
		}
		if _, again := checkTOTP(sec, want, step, time.Unix(at, 0)); again {
			t.Fatal("Code ging zweimal")
		}
	}
}

func TestBackup(t *testing.T) {
	m, f := newManager(t, 40*time.Millisecond)
	d := m.dir()
	os.WriteFile(filepath.Join(d, "wg.key"), []byte("alt"), 0o600)
	b, err := makeBackup(d, changed(), "ein langes Passwort")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := openBackup(*b, "falsches Passwort"); err == nil {
		t.Fatal("falsches Passwort akzeptiert")
	}
	old := *b // so sahen Backups bis 0.8 aus
	old.Tidegate, old.Heimwall = 0, 1
	if _, _, err := openBackup(old, "ein langes Passwort"); err != nil {
		t.Fatal(err)
	}
	c, keys, err := openBackup(*b, "ein langes Passwort")
	if err != nil || string(keys["wg.key"]) != "alt" {
		t.Fatal(err, keys)
	}
	key := func() string { b, _ := os.ReadFile(filepath.Join(d, "wg.key")); return string(b) }
	keys["wg.key"] = []byte("neu")
	before := f.loaded
	if err := m.Restore(c, keys, "t"); err != nil || key() != "neu" {
		t.Fatal(err, key())
	}
	time.Sleep(150 * time.Millisecond)
	m.State() // wartet auf das Zurückrollen
	if key() != "alt" || f.loaded != before {
		t.Fatal("Schlüssel oder Regeln nicht zurückgerollt")
	}
	if err := m.Restore(c, keys, "t"); err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm("t", time.Now().Add(time.Millisecond)); err != nil || key() != "neu" {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil || key() != "neu" {
		t.Fatal("bestätigter Schlüssel ging verloren", err)
	}
	if len(listHistory(d)) != 2 {
		t.Fatal(listHistory(d))
	}
}

func TestBlocklist(t *testing.T) {
	d := t.TempDir()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/leer" {
			w.Write([]byte("<html>Fehler</html>"))
			return
		}
		w.Write([]byte("# Liste\n0.0.0.0 0.0.0.0\n127.0.0.1 localhost\n0.0.0.0 ads.example.com # x\nexample.com\nshop.test\ngut.shop.test\nboese/zeile.de\n1.2.3.4 umleitung.de\n*.wild.test\n"))
	}))
	defer srv.Close()
	listClient = srv.Client()
	if err := fetchList(d, srv.URL+"/l"); err != nil {
		t.Fatal(err)
	}
	if fetchList(d, srv.URL+"/leer") == nil {
		t.Fatal("Fehlerseite akzeptiert")
	}
	_, n, err := buildBlock(d, DNS{BlockLists: []string{srv.URL + "/l"}, Allow: []string{"gut.shop.test"}})
	b, _ := os.ReadFile(filepath.Join(d, "blocklist.conf"))
	if want := "local=/example.com/\nlocal=/shop.test/\nlocal=/wild.test/\nserver=/gut.shop.test/#\n"; err != nil || n != 3 || string(b) != want {
		t.Fatal(err, n, string(b))
	}
}

func TestMetrics(t *testing.T) {
	a := average([]sample{{Time: 1, Rates: map[string][2]float64{"a": {10, 2}}, Blocked: 3}, {Time: 2, Rates: map[string][2]float64{"a": {30, 4}}, Blocked: 4}})
	if a.Time != 2 || a.Blocked != 7 || a.Rates["a"] != [2]float64{20, 3} {
		t.Fatal(a)
	}
}

func TestDHCPRange(t *testing.T) {
	for in, want := range map[string]string{"10.10.10.1/24": "10.10.10.100 10.10.10.200", "10.0.0.150/24": "10.0.0.151 10.0.0.200", "192.168.1.110/24": "192.168.1.111 192.168.1.200", "192.168.1.190/24": "192.168.1.100 192.168.1.189", "10.0.0.17/28": "10.0.0.24 10.0.0.30", "10.0.0.1/16": "10.0.0.100 10.0.0.200"} {
		a, b, err := dhcpRange(in)
		if err != nil || a+" "+b != want {
			t.Errorf("%s: %s %s %v", in, a, b, err)
		}
	}
	if _, _, err := dhcpRange("10.0.0.1/30"); err == nil {
		t.Error("zu kleines Netz akzeptiert")
	}
}

func TestVersionFile(t *testing.T) {
	b, _ := os.ReadFile("VERSION")
	if strings.TrimSpace(string(b)) != version {
		t.Fatalf("VERSION %q passt nicht zu %q", b, version)
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.8.1", "0.8.0", true}, {"0.10.0", "0.9.9", true}, {"0.8.0", "0.8.0", false}, {"0.7.9", "0.8.0", false}, {"1.0", "0.8.0", false}, {"x.9.9", "0.8.0", false}} {
		if newer(c.a, c.b) != c.want {
			t.Error(c)
		}
	}
}

func makeArchive(v string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	a := tar.NewWriter(z)
	a.WriteHeader(&tar.Header{Name: "tidegate/VERSION", Mode: 0o644, Size: int64(len(v))})
	a.Write([]byte(v))
	a.Close()
	z.Close()
	return b.Bytes()
}

func TestUpdateSignature(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen fehlt")
	}
	d := t.TempDir()
	key := func(n string) string {
		p := filepath.Join(d, n)
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test key", "-f", p).CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		return p
	}
	good, evil := key("gut"), key("boese")
	sign := func(key, ns string, data []byte) []byte {
		p := filepath.Join(d, "x.tar.gz")
		os.Remove(p + ".sig")
		os.WriteFile(p, data, 0o600)
		if out, err := exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", ns, p).CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		b, _ := os.ReadFile(p + ".sig")
		return b
	}
	a := makeArchive("99.0.0")
	if _, err := stageUpdate(d, a, sign(good, sigNS, a)); err == nil {
		t.Fatal("Update ohne hinterlegten Schlüssel akzeptiert")
	}
	pub, _ := os.ReadFile(good + ".pub")
	if err := addSigner(d, string(pub)); err != nil {
		t.Fatal(err)
	}
	if addSigner(d, "ssh-ed25519 AAAA\n* ssh-ed25519 BBBB") == nil || addSigner(d, "quatsch") == nil {
		t.Fatal("kaputter Schlüssel akzeptiert")
	}
	old := makeArchive("0.0.1")
	other := makeArchive("99.0.1")
	for name, c := range map[string][2][]byte{
		"fremder Schlüssel": {a, sign(evil, sigNS, a)},
		"anderer Zweck":     {a, sign(good, "git", a)},
		"anderer Inhalt":    {other, sign(good, sigNS, a)},
		"alte Version":      {old, sign(good, sigNS, old)},
		"keine Signatur":    {a, []byte("x")},
	} {
		if _, err := stageUpdate(d, c[0], c[1]); err == nil {
			t.Errorf("%s: akzeptiert", name)
		}
	}
	if v, err := stageUpdate(d, a, sign(good, sigNS, a)); err != nil || v != "99.0.0" {
		t.Fatal(v, err)
	}
	if _, err := stageUpdate(d, a, sign(good, sigNS, a)); err == nil {
		t.Fatal("zweites Update gleichzeitig")
	}
}

func TestSigners(t *testing.T) {
	d := t.TempDir()
	// echter Schlüssel des Projekts, Fingerabdruck laut ssh-keygen
	k := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIElCm7gQoSzTF0+nhfLPY8Mi1CHGB9oPywKzA2q+PBkH tidegate"
	fp := "SHA256:EHFmNFWFhOMYOdshqtCLYvryCPnuOpi0TGyFvmXBzuo"
	k2 := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFJrkwQ/YTspgNQsk+6r6p1YUthlhYisoBdDXl2grnsb kumpel"
	n := func() int { l, _ := readSigners(d); return len(l) }
	for _, x := range []string{k, k, k2} {
		if err := addSigner(d, x); err != nil {
			t.Fatal(err)
		}
	}
	if l, _ := readSigners(d); len(l) != 2 || l[0].print != fp || l[1].name != "kumpel" {
		t.Fatal(l)
	}
	// von Hand angehängte Zeile wie in der Anleitung zu 0.8.0
	f, _ := os.OpenFile(signersPath(d), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("\n# Notiz\ntidegate-release namespaces=\"tidegate-update\" kaputt\n")
	f.Close()
	if n() != 3 || removeSigner(d, "") == nil || removeSigner(d, "gibtsnicht") == nil {
		t.Fatal(n())
	}
	if removeSigner(d, "kumpel") != nil || removeSigner(d, fp) != nil || removeSigner(d, "(nicht lesbar)") != nil || n() != 0 {
		t.Fatal(n())
	}
	if _, err := os.Stat(signersPath(d)); err == nil {
		t.Fatal("leere Liste muss Updates abschalten")
	}
}

func TestHistory(t *testing.T) {
	m := &metrics{dir: t.TempDir()}
	now := time.Now().Unix() / 86400 * 86400
	start := now - 3*86400
	put := func(from, to int64) {
		for x := from; x <= to; x += 10 {
			m.add(sample{Time: x, Rates: map[string][2]float64{"wan0": {100, 50}}, Blocked: 1})
		}
	}
	put(start, start+86400)
	m.save(true)
	n := &metrics{dir: m.dir} // Neustart mit einer Lücke von 2 Stunden
	n.load()
	m = n
	put(start+86400+7200, now)
	if len(m.hist[0]) != 360 || len(m.hist[1]) != 1440 || len(m.hist[2]) < 3*48-5 || len(m.hist[3]) < 11 {
		t.Fatal(len(m.hist[0]), len(m.hist[1]), len(m.hist[2]), len(m.hist[3]))
	}
	for i, l := range m.hist {
		for j, x := range l {
			if x.Rates["wan0"] != [2]float64{100, 50} && (x.Rates["wan0"][0] < 99.99 || x.Rates["wan0"][0] > 100.01) || j > 0 && bucket(l[j-1].Time, tiers[i].step) >= bucket(x.Time, tiers[i].step) {
				t.Fatal(i, j, x)
			}
		}
	}
	if x := m.hist[2][10]; x.Blocked != 180 { // 30 Minuten zu je 6 Paketen
		t.Fatal(x)
	}
	sum := uint64(0)
	for _, x := range m.list("7d") {
		sum += x.Blocked
	}
	if want := uint64(3*8640 - 720); sum < want-200 || sum > want+200 {
		t.Fatal(sum, want)
	}
	for v, max := range map[string]int{"1h": 360, "24h": 289, "7d": 337, "30d": 361, "1y": 367, "quatsch": 360} {
		if l := m.list(v); l == nil || len(l) > max {
			t.Fatal(v, len(l))
		}
	}
	// Uhr läuft rückwärts: neue Werte kommen trotzdem an
	m.add(sample{Time: now - 86400})
	if l := m.hist[1]; l[len(l)-1].Time > now-86400 {
		t.Fatal("Werte aus der Zukunft blockieren")
	}
	os.WriteFile(m.path(1), []byte("kaputt"), 0o600)
	k := &metrics{dir: m.dir}
	k.load()
	if len(k.hist[1]) != 0 || len(k.hist[2]) == 0 {
		t.Fatal("eine kaputte Stufe darf die anderen nicht mitreißen")
	}
}

func TestWatch(t *testing.T) {
	now := time.Now()
	w := &watch{}
	run := func(ok bool, n int) (out []verdict) {
		for range n {
			now = now.Add(checkStep)
			if v := w.step(ok, 4, now); v != silent {
				out = append(out, v)
			}
		}
		return
	}
	eq := func(got []verdict, want ...verdict) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Fatal(got, want)
		}
	}
	eq(run(true, 10))
	eq(run(false, 3)) // kurzer Aussetzer
	eq(run(true, 5))
	eq(run(false, 20), wentDown)
	eq(run(true, 20), cameBack)
	eq(run(false, 4), wentDown)
	eq(run(true, 4), cameBack)
	eq(run(false, 4), flapping)
	eq(run(true, 100)) // eine Stunde Ruhe
	eq(run(false, 50))
	eq(run(true, 200), cameBack)
	eq(run(false, 4), wentDown)
}

func TestNotify(t *testing.T) {
	d := t.TempDir()
	good := Notify{Email: Email{Enabled: true, Host: "mail.example", Port: 465, TLS: "tls", User: "u", Password: "p", From: "a@example.org", To: []string{"b@example.org"}}, Webhook: Webhook{Enabled: true, URL: "https://ntfy.example/x", Format: "ntfy", Token: "tk"}, Events: allEvents}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for i, f := range []func(n *Notify){
		func(n *Notify) { n.Email.Host = "a b" }, func(n *Notify) { n.Email.TLS = "" }, func(n *Notify) { n.Email.From = "a@b\r\nBcc: x@y" },
		func(n *Notify) { n.Email.To = []string{"X <b@example.org>"} }, func(n *Notify) { n.Email.To = nil }, func(n *Notify) { n.Email.Password = "" },
		func(n *Notify) { n.Webhook.URL = "file:///etc/passwd" }, func(n *Notify) { n.Webhook.URL = "https://u:p@x/" }, func(n *Notify) { n.Webhook.URL = "http://x/" },
		func(n *Notify) { n.Webhook.Token = "a\r\nX: y" }, func(n *Notify) { n.Webhook.Format = "xml" }, func(n *Notify) { n.Events = []string{"quatsch"} },
	} {
		n := good
		f(&n)
		if n.validate() == nil {
			t.Fatal(i, "hätte abgelehnt werden müssen")
		}
	}
	// Geheimnisse bleiben, gehen aber nie an einen anderen Server
	n := good
	n.Email.Password, n.Webhook.Token = "", ""
	n.keepSecrets(good)
	if n.Email.Password != "p" || n.Webhook.Token != "tk" {
		t.Fatal(n)
	}
	n.Email.Password, n.Webhook.Token, n.Email.Host, n.Webhook.URL = "", "", "boese.example", "https://boese.example/"
	n.keepSecrets(good)
	if n.Email.Password != "" || n.Webhook.Token != "" {
		t.Fatal("Geheimnis an fremden Server übernommen")
	}

	// eigene CA für Mailserver und Webhook
	type got struct {
		h    http.Header
		body string
	}
	hooks := make(chan got, 9)
	status := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hooks <- got{r.Header, string(b)}
		w.Header().Set("Location", "/anders")
		w.WriteHeader(status)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	msg := &message{Event: evSite, Title: "Störung: Büro", Text: "Standort Büro ist nicht verbunden.", Bad: true, Time: time.Now()}
	hook := Webhook{Enabled: true, URL: srv.URL, Format: "ntfy", Token: "geheim"}
	if err := hook.send(msg); err == nil || !strings.Contains(err.Error(), "Zertifikat") {
		t.Fatal("fremdes Zertifikat angenommen", err)
	}
	rootCAs.RootCAs = pool
	defer func() { rootCAs.RootCAs = nil }()
	if err := hook.send(msg); err != nil {
		t.Fatal(err)
	}
	if g := <-hooks; g.h.Get("Authorization") != "Bearer geheim" || g.h.Get("Priority") != "high" || !strings.Contains(g.body, "Büro") {
		t.Fatal(g)
	}
	hook.Format = "json"
	hook.send(msg)
	var j map[string]any
	if g := <-hooks; json.Unmarshal([]byte(g.body), &j) != nil || j["title"] != "Störung: Büro" || j["problem"] != true {
		t.Fatal(g)
	}
	status = 302
	if hook.send(msg) == nil || len(hooks) != 1 {
		t.Fatal("Weiterleitung darf nicht verfolgt werden")
	}

	for _, mode := range []string{"tls", "starttls", "plain"} {
		mails := make(chan string, 1)
		port := smtpServer(t, srv.TLS.Certificates[0], mode, mails)
		e := Email{Enabled: true, Host: "127.0.0.1", Port: port, TLS: mode, User: "u", Password: "p", From: "fw@example.org", To: []string{"b@example.org"}}
		if mode == "plain" { // Server ohne Verschlüsselung: Passwort darf nicht hinaus
			e.TLS = "starttls"
			if err := e.send(msg); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
				t.Fatal(err)
			}
			continue
		}
		if err := e.send(msg); err != nil {
			t.Fatal(mode, err)
		}
		if m := <-mails; !strings.Contains(m, "Subject: =?utf-8?q?") || !strings.Contains(m, "B=C3=BCro") || strings.Count(m, "Subject:") != 1 {
			t.Fatal(m)
		}
	}

	// Warteschlange: erst Fehler, dann Zustellung
	c := Notify{Webhook: Webhook{Enabled: true, URL: srv.URL, Format: "json"}, Events: []string{evLogin}}
	b, _ := json.Marshal(c)
	os.WriteFile(filepath.Join(d, notifyFile), b, 0o600)
	var x notifier
	x.init(d, func(string) {})
	x.push(evDisk, "abgewählt", "", true)
	for range 20 {
		x.badLogin("192.0.2.9")
	}
	if q := x.queues["webhook"]; len(q) != 1 || !strings.Contains(q[0].Text, "192.0.2.9") {
		t.Fatal(len(q))
	}
	m := x.queues["webhook"][0]
	x.result("webhook", m, errors.New("weg"), false)
	if len(x.queues["webhook"]) != 1 || !m.next.After(time.Now()) || x.lastErr["webhook"] == "" {
		t.Fatal("Meldung darf bei einem Fehler nicht verloren gehen")
	}
	x.result("webhook", m, nil, false)
	if len(x.queues["webhook"]) != 0 || x.lastErr["webhook"] != "" {
		t.Fatal("zugestellt, steht aber noch in der Schlange")
	}
	if clean("a\r\nBcc: x\x00", 50) != "aBcc: x" {
		t.Fatal(clean("a\r\nBcc: x\x00", 50))
	}
	s, _ := json.Marshal(x.state())
	if strings.Contains(string(s), "geheim") {
		t.Fatal("Token im Status")
	}
}

// smtpServer nimmt eine Mail an. Bei plain bietet er keine Verschlüsselung an.
func smtpServer(t *testing.T, cert tls.Certificate, mode string, out chan string) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{Certificates: []tls.Certificate{cert}}
	go func() {
		defer l.Close()
		c, err := l.Accept()
		if err != nil {
			return
		}
		if mode == "tls" {
			c = tls.Server(c, conf)
		}
		r := bufio.NewReader(c)
		say := func(s string) { io.WriteString(c, s+"\r\n") }
		say("220 test ESMTP")
		secure := mode == "tls"
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch f := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(f, "EHLO"):
				if mode == "starttls" && !secure {
					say("250-test\r\n250 STARTTLS")
				} else if mode == "starttls" {
					say("250-test\r\n250 AUTH LOGIN")
				} else {
					say("250-test\r\n250 AUTH PLAIN")
				}
			case f == "STARTTLS":
				say("220 los")
				c = tls.Server(c, conf)
				r, secure = bufio.NewReader(c), true
			case f == "AUTH LOGIN":
				say("334 VXNlcm5hbWU6")
				u, _ := r.ReadString('\n')
				say("334 UGFzc3dvcmQ6")
				p, _ := r.ReadString('\n')
				if strings.TrimSpace(u) != "dQ==" || strings.TrimSpace(p) != "cA==" {
					say("535 falsch")
				} else {
					say("235 ok")
				}
			case strings.HasPrefix(f, "AUTH PLAIN"):
				say("235 ok")
			case f == "DATA":
				say("354 los")
				var b strings.Builder
				for {
					x, err := r.ReadString('\n')
					if err != nil || x == ".\r\n" {
						break
					}
					b.WriteString(x)
				}
				out <- b.String()
				say("250 ok")
			case f == "QUIT":
				say("221 tschüss")
				c.Close()
				return
			default:
				say("250 ok")
			}
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestRelease(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen fehlt")
	}
	d := t.TempDir()
	// mitgelieferte Schlüssel: einmal, und nach dem Entfernen nicht wieder
	if err := trustProject(d); err != nil {
		t.Fatal(err)
	}
	l, _ := readSigners(d)
	if len(l) == 0 {
		t.Fatal("kein Projektschlüssel dabei")
	}
	for _, x := range l {
		removeSigner(d, x.print)
	}
	if err := trustProject(d); err != nil {
		t.Fatal(err)
	}
	if l, _ := readSigners(d); len(l) != 0 {
		t.Fatal("entfernter Schlüssel kam zurück")
	}
	// eigene Veröffentlichung auf einem Testserver
	k := filepath.Join(d, "k")
	if _, err := run("", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", k); err != nil {
		t.Fatal(err)
	}
	pub, _ := os.ReadFile(k + ".pub")
	addSigner(d, string(pub))
	pack := func(v string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		w := tar.NewWriter(z)
		w.WriteHeader(&tar.Header{Name: "tidegate/VERSION", Mode: 0o644, Size: int64(len(v))})
		w.Write([]byte(v))
		w.Close()
		z.Close()
		return b.Bytes()
	}
	sign := func(b []byte) []byte {
		p := filepath.Join(d, "a")
		os.Remove(p + ".sig")
		os.WriteFile(p, b, 0o600)
		if _, err := run("", "ssh-keygen", "-q", "-Y", "sign", "-f", k, "-n", sigNS, p); err != nil {
			t.Fatal(err)
		}
		s, _ := os.ReadFile(p + ".sig")
		return s
	}
	good := pack("99.0.0")
	files := map[string][]byte{
		"/dl/download/v99.0.0/tidegate.tar.gz": good, "/dl/download/v99.0.0/tidegate.tar.gz.sig": sign(good),
		"/dl/download/v99.0.1/tidegate.tar.gz": good, "/dl/download/v99.0.1/tidegate.tar.gz.sig": sign(good), // falsches Etikett
		"/dl/download/v99.0.2/tidegate.tar.gz": pack("99.0.2"), "/dl/download/v99.0.2/tidegate.tar.gz.sig": sign(good),
	}
	tag := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" && tag != "" {
			fmt.Fprintf(w, `{"tag_name":%q,"body":"Neu"}`, tag)
		} else if b, ok := files[r.URL.Path]; ok {
			w.Write(b)
		} else {
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	defer func(a, b string) { releaseAPI, releaseBase = a, b }(releaseAPI, releaseBase)
	releaseAPI, releaseBase = srv.URL+"/latest", srv.URL+"/dl"
	if _, err := latestRelease(); err == nil {
		t.Fatal("ohne Veröffentlichung muss es einen Fehler geben")
	}
	for _, x := range []struct {
		tag       string
		ok, newer bool
	}{{"v99.0.0", true, true}, {"v" + version, true, false}, {"v0.1.0", true, false}, {"v1.0/../../x", false, false}, {"nightly", false, false}} {
		tag = x.tag
		if r, err := latestRelease(); (err == nil) != x.ok || r.Newer != x.newer {
			t.Fatal(x, r, err)
		}
	}
	for _, v := range []string{"99.0.1", "99.0.2", "99.0.3", "../x"} {
		if installRelease(d, v) == nil {
			t.Fatal(v, "hätte abgelehnt werden müssen")
		}
	}
	if err := installRelease(d, "99.0.0"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(stateDir(d), "update", "ready")); string(b) != "99.0.0\n" {
		t.Fatalf("%q", b)
	}
}

func TestWebProxy(t *testing.T) {
	d := t.TempDir()
	sock := filepath.Join(d, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var got http.Header
	hits := 0
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; got = r.Header.Clone(); w.Write([]byte("{}")) }))
	h := webHandler(sock, nil)
	do := func(method, path, cookie string) int {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set(hdrClient, "6.6.6.6")
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if do("GET", "/api/state", "") != 401 || do("POST", "/api/apply", "") != 401 || hits != 0 {
		t.Fatal("Anfrage ohne Sitzung kam bis zum Kern")
	}
	if do("GET", "/api/state", "x") != 200 || got.Get(hdrClient) != "192.0.2.1" || len(got.Values(hdrClient)) != 1 {
		t.Fatal("Absenderadresse lässt sich fälschen", got)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(w.Body.String(), "/font.woff2?v="+version) {
		t.Fatal("Schrift hängt nicht an der Version")
	}
	if do("DELETE", "/api/state", "x") == 200 || do("GET", "/etc/passwd", "x") == 200 || hits != 1 {
		t.Fatal("unerwarteter Pfad kam durch")
	}
	h = webHandler(filepath.Join(d, "weg"), nil)
	if do("GET", "/api/state", "x") != 503 {
		t.Fatal("Ausfall des Kerns nicht gemeldet")
	}
}

func TestMerging(t *testing.T) {
	p, err := parsePorts("443, 80,8000-8100,8050-8200")
	if err != nil || portset(p) != "{ 80, 443, 8000-8200 }" {
		t.Fatal(p, err)
	}
	c := starter("eth0", "eth1")
	c.Aliases = []Alias{{Name: "netz", Addresses: []string{"10.0.0.5", "10.0.0.0/24", "10.0.0.0/8", "fd00::1"}}}
	c.Rules[0].Source = "netz"
	s, _ := c.Render()
	if !strings.Contains(s, "ip saddr { 10.0.0.0/8 }") || !strings.Contains(s, "ip6 saddr { fd00::1/128 }") {
		t.Fatal(s)
	}
}
