package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	if c.fingerprint() != "" {
		t.Fatal("schon beim Lesen angelegt, als root gehörte die Datei dem Falschen")
	}
	ip := netip.MustParseAddr
	c.ips = func() []netip.Addr {
		return []netip.Addr{ip("10.0.0.1"), ip("192.168.5.1"), ip("203.0.113.9"), ip("127.0.0.1")}
	}
	// Echter Handschlag mit Prüfung, als käme der Browser an dieser Adresse an
	shake := func(addr, name string, roots *x509.CertPool) error {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(time.Second)) // nach einem Fehler liest niemand mehr
		defer a.Close()
		defer b.Close()
		go tls.Server(atAddr{b, addr}, &tls.Config{GetCertificate: c.get}).Handshake()
		return tls.Client(a, &tls.Config{ServerName: name, RootCAs: roots}).Handshake()
	}
	pool := x509.NewCertPool()
	if shake("10.0.0.1", "10.0.0.1", pool) == nil {
		t.Fatal("ohne hinterlegte Stelle angenommen")
	}
	pool.AddCert(c.ca)
	for _, x := range [][2]string{{"10.0.0.1", "10.0.0.1"}, {"192.168.5.1", "192.168.5.1"}, {"10.0.0.1", "tidegate.lan"}} {
		if err := shake(x[0], x[1], pool); err != nil {
			t.Error(x, err)
		}
	}
	if shake("10.0.0.1", "10.0.0.2", pool) == nil || shake("203.0.113.9", "203.0.113.9", pool) == nil {
		t.Error("fremde oder öffentliche Adresse beglaubigt")
	}
	// Neue Adresse: erst Warnung statt Sackgasse, nach dem Erneuern passt es
	if c.covers(ip("10.9.0.1")) || shake("10.9.0.1", "10.9.0.1", pool) == nil {
		t.Error("unbekannte Adresse gilt")
	}
	own := x509.NewCertPool()
	own.AddCert(c.leaf["10.9.0.1"].Leaf)
	if err := shake("10.9.0.1", "10.9.0.1", own); err != nil {
		t.Error("Ausweichzertifikat unbrauchbar", err)
	}
	fp := c.fingerprint()
	again, _ := newCerts(d)
	if again.fingerprint() != fp {
		t.Fatal("neue Stelle nach Neustart")
	}
	// Mit dem Schlüssel der Stelle lässt sich nichts anderes beglaubigen (RT-02).
	for _, n := range []string{"bank.example", "nas.lan", "10.0.0.2", "192.168.5.2", "fd00::1"} {
		x := &x509.Certificate{NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if a, err := netip.ParseAddr(n); err == nil {
			x.IPAddresses = []net.IP{a.AsSlice()}
		} else {
			x.DNSNames = []string{n}
		}
		crt, _, _, err := sign(x, c.ca, c.key)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := pem.Decode(crt)
		leaf, _ := x509.ParseCertificate(p.Bytes)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: n}); err == nil {
			t.Errorf("Zertifikat für %s gilt", n)
		}
	}
	if err := c.renew(ip("10.9.0.1")); err != nil || c.fingerprint() == fp || !c.covers(ip("10.9.0.1")) {
		t.Fatal("Erneuern", err)
	}
	if c.renew(ip("8.8.8.8")) == nil {
		t.Fatal("für öffentliche Adresse erneuert")
	}
}

type atAddr struct {
	net.Conn
	ip string
}

func (a atAddr) LocalAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(a.ip), Port: 8443} }

func TestRT02WideCA(t *testing.T) { // die Stelle aus 1.2.1 galt für ganze Netze
	d := t.TempDir()
	_, n, _ := net.ParseCIDR("10.0.0.0/8")
	x := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, NotAfter: time.Now().AddDate(9, 0, 0), PermittedIPRanges: []*net.IPNet{n}}
	crt, key, _, _ := sign(x, nil, nil)
	os.WriteFile(d+"/ca.pem", append(crt, key...), 0o600)
	c, err := newCerts(d)
	if err != nil || c.fingerprint() != "" {
		t.Fatal("alte Stelle weiter benutzt", err)
	}
}

func TestRT01Logout(t *testing.T) {
	d := t.TempDir()
	s := &Server{dir: d, m: &Manager{sys: &fake{}, path: d + "/config.json", confirmed: starter("wan0", "lan0"), audit: func(string, string) {}}}
	login, fresh := time.Now().Add(-7*time.Hour), time.Now().Add(-time.Hour)
	s.sessions = map[string]*session{"ich": {login, time.Now(), fresh}, "andere": {login, time.Now(), fresh}}
	h := s.handler()
	post := func(p string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/"+p, strings.NewReader("{}"))
		r.Header.Set("Cookie", sessionCookie+"=ich")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := post("logoutall")
	x := s.sessions["ich"]
	if w.Code != 200 || w.Header().Get("Set-Cookie") != "" || len(s.sessions) != 1 || x == nil || !x.login.Equal(login) || !x.fresh.Equal(fresh) {
		t.Fatal("Sitzung wurde verlängert oder gilt als frisch", w.Code, s.sessions)
	}
	if w := post("apply"); w.Code != 403 || !strings.Contains(w.Body.String(), "reauth") {
		t.Fatal("Passwortabfrage umgangen", w.Code, w.Body)
	}
	// Neue Sitzungen entstehen nur nach geprüftem Passwort.
	b, _ := os.ReadFile("auth.go")
	if n := strings.Count(string(b), "s.dropSessions(w)"); n != 3 || strings.Count(string(b), "s.newSession(w)") != 2 {
		t.Fatal("neue Stelle, die Sitzungen ausstellt: erst prüfen, ob sie das Passwort verlangt", n)
	}
}

func TestRT03Seal(t *testing.T) {
	m, f := newManager(t, time.Hour)
	m.retry = 20 * time.Millisecond
	good, _ := m.confirmed.Render()
	if err := m.Apply(changed(), "x"); err != nil {
		t.Fatal(err)
	}
	f.fail = map[string]bool{good: true, lockdown: true}
	if m.Rollback("x") == nil || f.fwd {
		t.Fatal("Weiterleitung blieb an, obwohl weder Regeln noch Sperre luden")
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
	m.mu.Lock()
	if f.loaded != good || !f.fwd {
		t.Fatal("erholt sich nicht")
	}
	// Ein Dienst, der beim Zurückrollen scheitert, wird nicht verschwiegen.
	f.failVPN = true
	m.mu.Unlock()
	if m.Apply(changed(), "x") == nil {
		t.Fatal("Fehler beim Anwenden verschluckt")
	}
	if m.Fault() != "" || !strings.Contains(m.Warn(), "vpn kaputt") {
		t.Fatal("Teilerfolg als Erfolg gemeldet", m.Warn())
	}
	f.failVPN = false
	if err := m.Apply(changed(), "x"); err != nil || m.Warn() != "" {
		t.Fatal(err, m.Warn())
	}
}

func TestRT04Held(t *testing.T) {
	k := &link{cfg: Link{Interface: "gibtsnicht0", Mode: "dhcp"}, held: true}
	l := &links{list: []*link{k}}
	if err := l.reconnect("gibtsnicht0"); err == nil || !strings.Contains(err.Error(), "abgegeben") || k.proc.cmd != nil {
		t.Fatal("Neu verbinden umgeht die Sperre", err)
	}
	if err := k.start(); err == nil || k.started {
		t.Fatal("start umgeht die Sperre")
	}
}

func TestRT05Revoke(t *testing.T) {
	m, f := newManager(t, time.Hour)
	if _, err := m.IssueClient("laptop"); err != nil {
		t.Fatal(err)
	}
	keys := readKeys(m.dir())
	if err := m.Restore(changed(), keys, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.IssueClient("laptop"); !errors.Is(err, errPending) {
		t.Fatal("Ausstellung bei offener Änderung", err)
	}
	// Selbst wenn es jemand schafft: Zurückrollen macht die Sperre nicht rückgängig.
	p, _ := openPKI(m.dir())
	p.issue("laptop")
	want, _ := readClients(m.dir())
	if err := m.Rollback("x"); err != nil {
		t.Fatal(err)
	}
	if got, _ := readClients(m.dir()); got["laptop"] != want["laptop"] {
		t.Fatal("gesperrtes Zertifikat gilt nach dem Zurückrollen wieder")
	}
	// Scheitert das Neuladen, ist das alte trotzdem gesperrt.
	ccd := filepath.Join(ovpnRun(m.dir()), "ccd")
	os.MkdirAll(ccd, 0o755)
	old := filepath.Join(ccd, want["laptop"])
	os.WriteFile(old, nil, 0o644)
	os.WriteFile(filepath.Join(ccd, "anderes"), nil, 0o644)
	f.failVPN = true
	if _, err := m.IssueClient("laptop"); err == nil {
		t.Fatal("Fehler verschwiegen")
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("altes Zertifikat noch zugelassen")
	}
	if _, err := os.Stat(filepath.Join(ccd, "anderes")); err != nil {
		t.Fatal("anderes Gerät mit ausgesperrt")
	}
}

func TestTG11Parallel(t *testing.T) {
	d := t.TempDir()
	k := filepath.Join(d, "k")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "t", "-f", k).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	pub, _ := os.ReadFile(k + ".pub")
	if err := addSigner(d, string(pub)); err != nil {
		t.Fatal(err)
	}
	s := &Server{dir: d, m: &Manager{sys: &fake{}, path: d + "/config.json", confirmed: starter("wan0", "lan0"), audit: func(string, string) {}}}
	s.sessions = map[string]*session{"t": {time.Now(), time.Now(), time.Now()}}
	h := s.handler()
	var wg sync.WaitGroup
	var ok, no atomic.Int32
	for i := range 8 {
		a := makeArchive(fmt.Sprintf("99.0.%d", i))
		p := filepath.Join(d, fmt.Sprint("a", i))
		os.WriteFile(p, a, 0o600)
		exec.Command("ssh-keygen", "-Y", "sign", "-f", k, "-n", sigNS, p).Run()
		sig, _ := os.ReadFile(p + ".sig")
		body, _ := json.Marshal(map[string][]byte{"Archive": a, "Signature": sig})
		wg.Go(func() {
			r := httptest.NewRequest("POST", "/api/update", bytes.NewReader(body))
			r.Header.Set("Cookie", sessionCookie+"=t")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == 200 {
				ok.Add(1)
			} else {
				no.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || no.Load() != 7 {
		t.Fatal("angenommen", ok.Load())
	}
	// Das abgelegte Paar passt zusammen.
	u := filepath.Join(stateDir(d), "update")
	a, _ := os.ReadFile(u + "/update.tar.gz")
	if err := verifySig(d, a, u+"/update.tar.gz.sig"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/apply", strings.NewReader("{}"))
	r.Header.Set("Cookie", sessionCookie+"=t")
	w := httptest.NewRecorder()
	if h.ServeHTTP(w, r); w.Code != 409 {
		t.Fatal("Änderung während eines Updates", w.Code)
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
	if c, _ := post("alt", "logoutall", "{}"); c != 200 || len(s.sessions) != 1 || s.sessions["alt"] == nil {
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
	u, err := user.Lookup(webUser)
	if err != nil || os.Getuid() != 0 {
		t.Skip("braucht root und den Benutzer ", webUser)
	}
	base := t.TempDir()
	for p := base; p != "/tmp" && p != "/"; p = filepath.Dir(p) {
		os.Chmod(p, 0o755)
	}
	p := filepath.Join(base, "core.sock")
	go (&Server{dir: t.TempDir(), m: &Manager{}}).listenCore(p)
	var i os.FileInfo
	for range 200 {
		if i, err = os.Stat(p); err == nil && i.Mode().Perm() == 0o660 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || i.Mode().Perm() != 0o660 || fmt.Sprint(i.Sys().(*syscall.Stat_t).Gid) != u.Gid {
		t.Fatal("Rechte", i, err)
	}
	try := func(uid, gid string) string {
		c := exec.Command("python3", "-c", "import socket,sys;s=socket.socket(1);s.connect(sys.argv[1]);s.send(b'GET /api/ping HTTP/1.0\\r\\n\\r\\n');print(s.recv(99))", p)
		a, _ := strconv.Atoi(uid)
		b, _ := strconv.Atoi(gid)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(a), Gid: uint32(b)}}
		out, _ := c.CombinedOutput()
		return string(out)
	}
	if o := try("65534", "65534"); !strings.Contains(o, "PermissionError") {
		t.Fatal("fremder Benutzer kommt an den Socket", o)
	}
	if o := try(u.Uid, u.Gid); !strings.Contains(o, "200 OK") {
		t.Fatal("Webbenutzer kommt nicht an den Kern", o)
	}
}
