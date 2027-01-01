package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Tidegate besteht aus zwei Prozessen:
//
//	tidegate serve  Kern mit Root-Rechten: Regeln, Dienste, Anmeldung, Schlüssel
//	tidegate web    ohne Rechte: spricht TLS und HTTP mit der Außenwelt
//
// Sie reden über einen Unix-Socket. Der Kern prüft jede Sitzung selbst, der
// Webprozess kann also ohne gültige Anmeldung nichts auslösen.
const (
	webUser     = "tidegate-web"
	defaultSock = "/run/tidegate/core.sock"
	defaultWeb  = "/var/lib/tidegate-web"
	hdrClient   = "X-Tidegate-Client"
	hdrConn     = "X-Tidegate-Conn"
)

// peerListener nimmt nur Verbindungen von root und dem Webbenutzer an.
type peerListener struct {
	net.Listener
	uids map[uint32]bool
}

func (l peerListener) Accept() (net.Conn, error) {
	var last time.Time
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		raw, err := c.(*net.UnixConn).SyscallConn()
		ok := false
		if err == nil {
			raw.Control(func(fd uintptr) {
				if u, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
					ok = l.uids[u.Uid]
				}
			})
		}
		if ok {
			return c, nil
		}
		if time.Since(last) > time.Minute { // sonst füllt jemand damit das Protokoll
			last = time.Now()
			log.Print("Kern: Verbindung eines fremden Benutzers abgelehnt")
		}
		c.Close()
	}
}

func (s *Server) listenCore(sock string) error {
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		return err
	}
	if err := os.Remove(sock); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	uids, gid := map[uint32]bool{0: true}, 0
	if u, err := user.Lookup(webUser); err == nil {
		if n, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			uids[uint32(n)] = true
		}
		gid, _ = strconv.Atoi(u.Gid)
	}
	// Den Zugang regelt der Benutzer der Gegenseite. Andere kommen gar nicht erst an den Socket.
	// Ohne die Gruppe startet Tidegate nicht, statt ihn für alle zu öffnen.
	if gid != 0 {
		if err := os.Chown(sock, -1, gid); err != nil {
			return fmt.Errorf("der Socket lässt sich nicht der Gruppe %s geben: %w", webUser, err)
		}
	}
	if err := os.Chmod(sock, 0o660); err != nil {
		return err
	}
	h := s.handler()
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 90 * time.Second, WriteTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = net.JoinHostPort(r.Header.Get(hdrClient), "0")
			n, _ := strconv.ParseInt(r.Header.Get(hdrConn), 10, 64)
			h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), connKey{}, time.Unix(0, n))))
		}),
	}
	log.Print("Kern bereit")
	return srv.Serve(peerListener{l, uids})
}

// coreReply fängt die Antwort des Kerns auf, statt sie weiterzugeben.
type coreReply struct {
	h    http.Header
	code int
	b    bytes.Buffer
}

func (v *coreReply) Header() http.Header { return v.h }
func (v *coreReply) WriteHeader(c int)   { v.code = c }
func (v *coreReply) Write(b []byte) (int, error) {
	if v.code == 0 {
		v.code = 200
	}
	return v.b.Write(b)
}

func localIP(r *http.Request) netip.Addr {
	a, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if a == nil {
		return netip.Addr{}
	}
	return connIP(a)
}

// bodyLimit begrenzt Anfragen schon im Webprozess.
func bodyLimit(path string) int64 {
	switch path {
	case "/api/update":
		return updateMax
	case "/api/restore":
		return 8 << 20
	}
	return 1 << 20
}

func webHandler(sock string, ca *certs) http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(&url.URL{Scheme: "http", Host: "kern"})
			p.Out.Host = p.In.Host // der Kern prüft damit die Herkunft
			ip, _, _ := net.SplitHostPort(p.In.RemoteAddr)
			t, _ := p.In.Context().Value(connKey{}).(time.Time)
			p.Out.Header.Set(hdrClient, ip)
			p.Out.Header.Set(hdrConn, strconv.FormatInt(t.UnixNano(), 10))
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", sock)
			},
			MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second, DisableCompression: true,
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var big *http.MaxBytesError
			if errors.As(err, &big) {
				fail(w, 413, errors.New("die Datei ist zu groß"))
				return
			}
			log.Printf("Kern nicht erreichbar: %v", err)
			fail(w, 503, errors.New("Tidegate startet gerade neu, bitte gleich noch einmal versuchen"))
		},
	}
	// Die Version in der Adresse sorgt dafür, dass der Browser nach einem Update die neue Schrift lädt.
	page := bytes.ReplaceAll(uiHTML, []byte("url(/font.woff2)"), []byte("url(/font.woff2?v="+version+")"))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	mux.HandleFunc("GET /font.woff2", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "font/woff2")
		w.Header().Set("Cache-Control", "private, max-age=604800")
		w.Write(fontFile)
	})
	mux.HandleFunc("GET /tidegate-ca.crt", func(w http.ResponseWriter, r *http.Request) {
		if ca == nil || ca.own != nil || ca.fingerprint() == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="tidegate-ca.crt"`)
		w.Write(pemBlock("CERTIFICATE", ca.ca.Raw))
	})
	mux.HandleFunc("GET /api/cert", func(w http.ResponseWriter, r *http.Request) { // öffentlich wie das Zertifikat selbst
		if ca == nil {
			http.NotFound(w, r)
			return
		}
		reply(w, 200, map[string]any{"own": ca.own != nil, "fingerprint": ca.fingerprint(), "covers": ca.covers(localIP(r)), "private": privateIP(localIP(r))})
	})
	// Ob das erlaubt ist, entscheidet der Kern. Erneuern kann nur dieser Prozess.
	mux.HandleFunc("POST /api/cert/renew", func(w http.ResponseWriter, r *http.Request) {
		if ca == nil {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		q := r.Clone(r.Context())
		q.URL.Path = "/api/certrenew"
		v := &coreReply{h: http.Header{}}
		proxy.ServeHTTP(v, q)
		if v.code != 200 {
			w.WriteHeader(v.code)
			w.Write(v.b.Bytes())
			return
		}
		if err := ca.renew(localIP(r)); err != nil {
			fail(w, 400, err)
			return
		}
		reply(w, 200, map[string]bool{"ok": true})
	})
	api := func(w http.ResponseWriter, r *http.Request) {
		// Ohne Sitzung kommt nur die Anmeldung bis zum Kern.
		if _, err := r.Cookie(sessionCookie); err != nil && r.URL.Path != "/api/login" && r.URL.Path != "/api/ping" {
			fail(w, 401, errors.New("bitte anmelden"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit(r.URL.Path))
		proxy.ServeHTTP(w, r)
	}
	mux.HandleFunc("GET /api/", api)
	mux.HandleFunc("POST /api/", api)
	return secure(mux)
}

func serveWeb(addr, sock, dir string) error {
	if os.Getuid() == 0 && dir == defaultWeb {
		return fmt.Errorf("die Weboberfläche läuft nicht als root, sondern als %s", webUser)
	}
	ca, err := newCerts(dir)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: addr, Handler: webHandler(sock, ca),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 90 * time.Second, WriteTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: ca.get},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, // kein HTTP/2
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, time.Now())
		},
	}
	srv.SetKeepAlivesEnabled(false) // jede Anfrage prüft damit die aktuellen Regeln
	log.Printf("Weboberfläche: https://%s", addr)
	return srv.ListenAndServeTLS("", "")
}

// scriptHash erlaubt genau das eine Skript der Oberfläche. Eingeschleustes läuft nicht.
var scriptHash = func() string {
	_, s, _ := bytes.Cut(uiHTML, []byte("<script>"))
	s, _, _ = bytes.Cut(s, []byte("</script>"))
	h := sha256.Sum256(s)
	return "sha256-" + base64.StdEncoding.EncodeToString(h[:])
}()

// secure setzt Schutz-Header und weist Anfragen fremder Seiten ab.
func secure(next http.Handler) http.Handler {
	csrf := http.NewCrossOriginProtection().Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src '"+scriptHash+"'; connect-src 'self'; font-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Content-Type", "application/json")
		}
		csrf.ServeHTTP(w, r)
	})
}
