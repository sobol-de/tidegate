package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests zu den Funden TG-01 bis TG-12 der Prüfung vom Januar 2027.

func TestTG01Interfaces(t *testing.T) {
	ppp := Link{Interface: "wan0", Mode: "pppoe", User: "u", Password: "p"}
	c := linkConfig(ppp)
	c.Zones[1].Interfaces = append(c.Zones[1].Interfaces, pppName("wan0"))
	if c.Validate() == nil {
		t.Error("Schnittstelle der Einwahl steht auch im LAN")
	}
	if _, err := c.Render(); err == nil {
		t.Error("Regeln trotz doppelter Schnittstelle erzeugt")
	}
	c = linkConfig(ppp)
	c.SDWAN.Uplinks = []Uplink{{Interface: pppName("wan0"), Weight: 1}}
	if c.Validate() == nil {
		t.Error("Schnittstelle der Einwahl ist zugleich eigener Anschluss")
	}
	// Der Name hängt nicht davon ab, welche Anschlüsse es sonst gibt.
	a := linkConfig(ppp)
	a.Zones[0].Interfaces = []string{"wan0", "wan1"}
	two := ppp
	two.Interface = "wan1"
	a.Links = []Link{ppp, two}
	both := a.linkDevs()
	a.Links = a.Links[1:]
	if both["wan1"] != a.linkDevs()["wan1"] || both["wan0"] == both["wan1"] {
		t.Error(both, a.linkDevs())
	}
}

func TestTG02Rollback(t *testing.T) {
	m, f := newManager(t, time.Hour)
	m.retry = 20 * time.Millisecond
	good, _ := m.confirmed.Render()
	if err := m.Apply(changed(), "x"); err != nil {
		t.Fatal(err)
	}
	f.fail = map[string]bool{good: true}
	if m.Rollback("x") == nil || f.loaded != lockdown || m.Fault() == "" {
		t.Fatal("unbestätigte Regeln blieben nach gescheitertem Rückrollen aktiv")
	}
	m.mu.Lock()
	f.fail = nil
	m.mu.Unlock()
	for range 200 {
		if m.Fault() == "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if f.loaded != good || m.Fault() != "" {
		t.Fatal("erholt sich nicht von selbst")
	}
	// Dasselbe, wenn schon das Anwenden mittendrin scheitert
	c := changed()
	c.Services = []Service{{Interface: "eth1"}}
	f.fail = map[string]bool{good: true}
	if m.Apply(c, "x") == nil || f.loaded != lockdown {
		t.Fatal("halb angewendete Änderung nicht gesperrt")
	}
}

func TestTG04Gateway(t *testing.T) {
	if _, g, _, err := (lease{Address: "10.1.2.3", Bits: "32", Gateway: "127.0.0.1"}).parse(); err != nil || g.IsValid() {
		t.Error("Loopback als Gateway angenommen")
	}
}

func TestTG06Certs(t *testing.T) {
	d := t.TempDir()
	// Ein altes Zertifikat von Tidegate wird ersetzt, ein eigenes des Betreibers nicht.
	for cn, own := range map[string]bool{"heimwall": false, "fw.firma.example": true} {
		x := &x509.Certificate{DNSNames: []string{cn}, NotAfter: time.Now().Add(time.Hour)}
		x.Subject.CommonName = cn
		c, k, _, _ := sign(x, nil, nil)
		os.WriteFile(d+"/tls.crt", c, 0o600)
		os.WriteFile(d+"/tls.key", k, 0o600)
		s, err := newCerts(d)
		if err != nil || (s.own != nil) != own {
			t.Fatal(cn, err)
		}
	}
	os.Remove(d + "/tls.key")
	os.Remove(d + "/tls.crt")
	c, err := newCerts(d)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: webHandler("/nirgends", c), TLSConfig: &tls.Config{GetCertificate: c.get}}
	go srv.ServeTLS(l, "", "")
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(c.ca)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	r, err := cl.Get("https://" + l.Addr().String() + "/tidegate-ca.crt") // ohne abgeschaltete Prüfung
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	if p, _ := pem.Decode(b); p == nil || p.Type != "CERTIFICATE" || strings.Contains(string(b), "PRIVATE") {
		t.Fatal("falsche Datei", r.Status)
	}
	if _, err := http.Get("https://" + l.Addr().String()); err == nil {
		t.Fatal("ohne hinterlegte Stelle angenommen")
	}
	again, _ := newCerts(d)
	if again.fingerprint() != c.fingerprint() {
		t.Fatal("neue Stelle nach Neustart")
	}
	// Die Stelle taugt nicht für fremde Websites.
	x := &x509.Certificate{DNSNames: []string{"bank.example"}, NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	crt, _, _, err := sign(x, c.ca, c.key)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := pem.Decode(crt)
	leaf, _ := x509.ParseCertificate(p.Bytes)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "bank.example"}); err == nil {
		t.Fatal("Zertifikat für eine fremde Website gilt")
	}
}

func TestTG07CSP(t *testing.T) {
	w := httptest.NewRecorder()
	webHandler("/nirgends", nil).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	csp := w.Header().Get("Content-Security-Policy")
	if strings.Contains(strings.Split(csp, "script-src")[1], "script") || !strings.Contains(csp, "script-src 'sha256-") || strings.Contains(strings.Split(strings.Split(csp, "script-src")[1], ";")[0], "unsafe") {
		t.Fatal(csp)
	}
	if strings.Count(w.Body.String(), "<script") != 1 {
		t.Fatal("mehr als ein Skript, der Hash passt nur zu einem")
	}
}

func TestTG08Fresh(t *testing.T) {
	d := t.TempDir()
	s := &Server{dir: d, m: &Manager{sys: &fake{}, path: d + "/config.json", confirmed: starter("wan0", "lan0"), audit: func(string, string) {}}}
	if err := setPassword(d, "richtiges-passwort"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.sessions = map[string]*session{"alt": {now.Add(-time.Hour), now, now.Add(-16 * time.Minute)}, "idle": {now.Add(-time.Hour), now.Add(-31 * time.Minute), now}, "lang": {now.Add(-9 * time.Hour), now, now}}
	h := s.handler()
	post := func(tok, p, body string) (int, string) {
		r := httptest.NewRequest("POST", "/api/"+p, strings.NewReader(body))
		r.Header.Set("Cookie", sessionCookie+"="+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, p := range []string{"apply", "restore", "ovpncert", "flush", "update", "update/install"} {
		if c, b := post("alt", p, "{}"); c != 403 || !strings.Contains(b, "reauth") {
			t.Errorf("%s ohne frisches Passwort: %d %s", p, c, b)
		}
		for _, tok := range []string{"idle", "lang"} {
			if c, _ := post(tok, p, "{}"); c != 401 {
				t.Errorf("abgelaufene Sitzung %s: %d", tok, c)
			}
		}
	}
	if c, _ := post("alt", "reauth", `{"password":"falsches-passwort"}`); c != 403 {
		t.Fatal(c)
	}
	if c, _ := post("alt", "ovpncert", `{"id":"a1"}`); c != 403 {
		t.Fatal("falsches Passwort hat gereicht")
	}
	if c, b := post("alt", "reauth", `{"password":"richtiges-passwort"}`); c != 200 {
		t.Fatal(c, b)
	}
	if c, b := post("alt", "ovpncert", `{"id":"a1"}`); c != 200 {
		t.Fatal(c, b)
	}
	if c, _ := post("alt", "logoutall", "{}"); c != 200 || len(s.sessions) != 1 || s.sessions["alt"] != nil {
		t.Fatal("Überall abmelden", c, len(s.sessions))
	}
}

func TestTG09Clients(t *testing.T) {
	d := t.TempDir()
	p, err := openPKI(d)
	if err != nil {
		t.Fatal(err)
	}
	cn := func() string {
		m, err := p.issue("laptop")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode([]byte(m["cert"]))
		c, _ := x509.ParseCertificate(b.Bytes)
		return c.Subject.CommonName
	}
	a, b := cn(), cn()
	known, err := readClients(d)
	if err != nil || a == b || known["laptop"] != b || !strings.HasPrefix(b, "laptop.") {
		t.Fatal(a, b, known, err)
	}
	// Ein Backup derselben Firewall macht das gesperrte Zertifikat nicht wieder gültig.
	ca, _ := os.ReadFile(d + "/openvpn/ca.crt")
	keys := map[string][]byte{"openvpn/ca.crt": ca, clientsFile: []byte(`{"laptop":"` + a + `"}`)}
	if keepClients(d, keys); !strings.Contains(string(keys[clientsFile]), b) {
		t.Error("altes Zertifikat gilt nach dem Einspielen wieder")
	}
	for _, x := range []string{`{"a":"b.c"}`, `{"a":"a"}`, `{"a":"a./x"}`, `{"../a":"../a.b"}`, `[]`} {
		if _, err := parseClients([]byte(x)); err == nil {
			t.Errorf("%s angenommen", x)
		}
	}
}

func TestTG10Preseed(t *testing.T) {
	b, err := os.ReadFile("deploy/preseed.cfg")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || f[0] == "#" {
			continue
		}
		if seen[f[1]] {
			t.Errorf("%s steht doppelt, nur der letzte Eintrag gilt", f[1])
		}
		seen[f[1]] = true
		if f[1] == "pkgsel/include" && !strings.Contains(l, "unattended-upgrades") {
			t.Error("automatische Updates fehlen")
		}
	}
}

func TestTG12Socket(t *testing.T) {
	s := &Server{dir: t.TempDir(), m: &Manager{}}
	p := filepath.Join(t.TempDir(), "s", "core.sock")
	go s.listenCore(p)
	for range 100 {
		if i, err := os.Stat(p); err == nil && i.Mode().Perm() == 0o660 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	i, _ := os.Stat(p)
	if _, err := os.Stat("/etc/passwd"); os.Getuid() == 0 && err == nil {
		t.Skip("Benutzer tidegate-web fehlt hier, Rechte: ", i.Mode())
	}
}
