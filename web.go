package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML []byte

//go:embed font.woff2
var fontFile []byte

type Server struct {
	dir      string
	m        *Manager
	mu       sync.Mutex
	sessions map[string]time.Time
	newTOTP  []byte // wartet auf den ersten Code
	guard    guard
	codeMu   sync.Mutex // jeder Code gilt nur einmal
	auditMu  sync.Mutex
	live     live
	metrics  metrics
	notify   notifier
}

type connKey struct{}

const sessionCookie = "__Host-tidegate"

func (s *Server) audit(user, event string) {
	log.Printf("%s: %s", user, event)
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	p := filepath.Join(s.dir, "audit.log")
	if i, err := os.Stat(p); err == nil && i.Size() > auditMax {
		os.Rename(p, p+".1") // die vorige Datei bleibt, mehr nicht
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("Protokoll nicht schreibbar: %v", err)
		return
	}
	defer f.Close()
	json.NewEncoder(f).Encode(map[string]string{"time": time.Now().Format(time.RFC3339), "user": user, "event": event})
}

const auditMax = 2 << 20

// auditTail liest nur das Ende, denn die Oberfläche fragt alle paar Sekunden.
func (s *Server) auditTail(n int) []json.RawMessage {
	out := []json.RawMessage{}
	for _, name := range []string{"audit.log.1", "audit.log"} {
		f, err := os.Open(filepath.Join(s.dir, name))
		if err != nil {
			continue
		}
		const window = 64 << 10
		cut := false
		if i, err := f.Stat(); err == nil && i.Size() > window {
			_, err = f.Seek(-window, io.SeekEnd)
			cut = err == nil
		}
		for sc := bufio.NewScanner(f); sc.Scan(); cut = false {
			if !cut && json.Valid(sc.Bytes()) { // Die erste Zeile kann angeschnitten sein.
				out = append(out, append(json.RawMessage{}, sc.Bytes()...))
			}
		}
		f.Close()
	}
	return out[max(0, len(out)-n):]
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	reply(w, code, map[string]string{"error": err.Error()})
}

func (s *Server) auth(h func(w http.ResponseWriter, r *http.Request, user string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(sessionCookie)
		ok := false
		if err == nil {
			s.mu.Lock()
			exp, found := s.sessions[ck.Value]
			ok = found && time.Now().Before(exp)
			s.mu.Unlock()
		}
		if !ok {
			fail(w, 401, errors.New("bitte anmelden"))
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		h(w, r, ip)
	}
}

type ifaceInfo struct {
	Name      string   `json:"name"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses"`
	Received  uint64   `json:"received"`
	Sent      uint64   `json:"sent"`
}

func ifBytes(name, dir string) uint64 {
	b, _ := os.ReadFile("/sys/class/net/" + name + "/statistics/" + dir + "_bytes")
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

func listInterfaces() []ifaceInfo {
	out := []ifaceInfo{}
	l, _ := net.Interfaces()
	for _, i := range l {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		e := ifaceInfo{Name: i.Name, Up: i.Flags&net.FlagRunning != 0, Addresses: []string{}}
		e.Received, e.Sent = ifBytes(i.Name, "rx"), ifBytes(i.Name, "tx")
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				e.Addresses = append(e.Addresses, n.String())
			}
		}
		out = append(out, e)
	}
	return out
}

func (s *Server) vpnState(c *Config) map[string]any {
	out := map[string]any{"publicKey": "", "peers": map[string]PeerStatus{}}
	if k, err := wgKey(s.dir); err == nil {
		out["publicKey"] = b64(k.PublicKey().Bytes())
	}
	if c.WireGuard.Enabled {
		if d, err := run("", "wg", "show", wgIface, "dump"); err == nil {
			out["peers"] = parseWGDump(d)
		}
	}
	out["ovpn"] = map[string]PeerStatus{}
	if c.OpenVPN.Enabled {
		out["ovpn"] = ovpnStatus(s.dir)
	}
	out["sites"] = siteStatus(c)
	return out
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ping", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]bool{"ok": true}) })
	s.updateRoutes(mux)
	mux.HandleFunc("POST /api/login", s.login)
	s.authRoutes(mux)
	s.backupRoutes(mux)
	s.notifyRoutes(mux)
	mux.HandleFunc("GET /api/metrics", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		reply(w, 200, s.metrics.list(r.URL.Query().Get("range")))
	}))
	mux.HandleFunc("GET /api/live", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		reply(w, 200, s.live.list())
	}))
	mux.HandleFunc("POST /api/flush", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		if _, err := run("", "conntrack", "-F"); err != nil {
			fail(w, 500, err)
			return
		}
		s.audit(u, "Alle laufenden Verbindungen getrennt")
		reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /api/logout", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		ck, _ := r.Cookie(sessionCookie)
		s.mu.Lock()
		delete(s.sessions, ck.Value)
		s.mu.Unlock()
		reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("GET /api/state", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		c, left := s.m.State()
		host, _ := os.Hostname()
		a, _ := readAuth(s.dir)
		reply(w, 200, map[string]any{"config": c.redacted(), "pendingSeconds": left, "counters": s.m.sys.Counters(), "interfaces": listInterfaces(), "hostname": host, "audit": s.auditTail(100), "leases": readLeases(s.dir), "vpn": s.vpnState(c), "uplinks": s.m.sys.Uplinks(), "links": s.m.sys.Links(),
			"block": s.m.sys.Block(), "system": s.metrics.system(), "health": s.m.sys.Health(c), "history": listHistory(s.dir), "totp": len(a.TOTP) > 0, "update": updateState(s.dir), "notify": s.notify.state()})
	}))
	mux.HandleFunc("POST /api/wgkeys", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		// Der private Schlüssel des Geräts wird nur hier ausgegeben und nicht gespeichert.
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			fail(w, 500, err)
			return
		}
		reply(w, 200, map[string]string{"private": b64(k.Bytes()), "public": b64(k.PublicKey().Bytes())})
	}))
	mux.HandleFunc("POST /api/ovpncert", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ ID string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || !reID.MatchString(in.ID) {
			fail(w, 400, errors.New("ungültige Anfrage"))
			return
		}
		p, err := openPKI(s.dir)
		if err != nil {
			fail(w, 500, err)
			return
		}
		c, err := p.issue(in.ID)
		if err != nil {
			fail(w, 500, err)
			return
		}
		s.audit(u, "OpenVPN-Zertifikat ausgestellt: "+in.ID)
		reply(w, 200, c)
	}))
	mux.HandleFunc("POST /api/qr", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		var in struct{ Text string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
			fail(w, 400, errors.New("ungültige Anfrage"))
			return
		}
		m, err := qrEncode(in.Text)
		if err != nil {
			fail(w, 400, err)
			return
		}
		reply(w, 200, m)
	}))
	mux.HandleFunc("POST /api/reconnect", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Interface string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || !reIface.MatchString(in.Interface) {
			fail(w, 400, errors.New("ungültige Anfrage"))
			return
		}
		if err := s.m.sys.Reconnect(in.Interface); err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(u, "Internet über "+in.Interface+" neu verbunden")
		reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /api/apply", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		c, err := decodeConfig(http.MaxBytesReader(w, r.Body, 1<<20))
		if err == nil {
			err = s.m.Apply(c, u)
		}
		s.result(w, err)
	}))
	mux.HandleFunc("POST /api/confirm", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		t, _ := r.Context().Value(connKey{}).(time.Time)
		s.result(w, s.m.Confirm(u, t))
	}))
	mux.HandleFunc("POST /api/rollback", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		s.result(w, s.m.Rollback(u))
	}))
	return secure(mux)
}

func (s *Server) result(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		reply(w, 200, map[string]bool{"ok": true})
	case errors.Is(err, errPending), errors.Is(err, errNoPending), errors.Is(err, errOldConn):
		fail(w, 409, err)
	default:
		fail(w, 400, err)
	}
}

func selfSigned(certPath, keyPath string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return err
	}
	t := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: "tidegate"}, DNSNames: []string{"tidegate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	if err := writeAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	return writeAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}
