package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DNS-Blocklisten: täglich laden, zu einer dnsmasq-Datei zusammenfassen.
type BlockStatus struct {
	Domains int    `json:"domains"`
	Updated int64  `json:"updated"`
	Error   string `json:"error"`
}

const listMax = 32 << 20

func validListURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && len(s) < 500 && !strings.ContainsAny(s, "\r\n\t ")
}

func listPath(dir, u string) string {
	h := sha256.Sum256([]byte(u))
	return filepath.Join(dir, "blocklists", hex.EncodeToString(h[:8])+".txt")
}

// parseList versteht hosts-Dateien (0.0.0.0 name) und einfache Listen mit einer Domain je Zeile.
func parseList(r io.Reader, out map[string]bool) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		l, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(l)
		if len(f) == 0 || len(f) > 2 {
			continue
		}
		d := f[len(f)-1]
		if len(f) == 2 {
			if a, err := netip.ParseAddr(f[0]); err != nil || !a.IsUnspecified() && !a.IsLoopback() {
				continue
			}
		}
		d = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(d, ".")), "*.")
		if _, err := netip.ParseAddr(d); err != nil && strings.Contains(d, ".") && okDomain(d) {
			out[d] = true
		}
	}
}

// okDomain ist reDomain ohne Regex, das zählt bei Hunderttausenden Zeilen.
func okDomain(d string) bool {
	if len(d) > 253 {
		return false
	}
	for _, p := range strings.Split(d, ".") {
		if p == "" || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		for i := 0; i < len(p); i++ {
			if c := p[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// buildBlock schreibt die Sperrdatei und liefert ihren Hash (leer: nichts zu sperren).
func buildBlock(dir string, d DNS) (string, int, error) {
	set := map[string]bool{}
	for _, u := range d.BlockLists {
		f, err := os.Open(listPath(dir, u))
		if err != nil {
			continue // noch nicht geladen
		}
		parseList(f, set)
		f.Close()
	}
	allowed := map[string]bool{}
	for _, a := range d.Allow {
		allowed[a] = true
	}
	names := make([]string, 0, len(set))
next:
	for n := range set {
		// Untergeordnete Namen sind mit gesperrt und werden nicht doppelt geschrieben.
		for p := n; ; {
			if allowed[p] {
				continue next
			}
			_, rest, ok := strings.Cut(p, ".")
			if !ok {
				break
			}
			if set[rest] && !allowed[rest] {
				continue next
			}
			p = rest
		}
		names = append(names, n)
	}
	if len(names) == 0 {
		return "", 0, nil
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		b.WriteString("local=/" + n + "/\n")
	}
	for _, a := range d.Allow { // Ausnahme unterhalb einer gesperrten Domain
		b.WriteString("server=/" + a + "/#\n")
	}
	h := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(h[:8]), len(names), writeAtomic(filepath.Join(dir, "blocklist.conf"), b.Bytes())
}

var listClient = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if r.URL.Scheme != "https" || len(via) > 5 {
		return errors.New("Weiterleitung abgelehnt")
	}
	return nil
}}

func fetchList(dir, u string) error {
	r, err := listClient.Get(u)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("%s antwortet mit %s", u, r.Status)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, listMax+1))
	if err != nil {
		return err
	}
	if len(b) > listMax {
		return fmt.Errorf("%s ist zu groß", u)
	}
	set := map[string]bool{}
	parseList(bytes.NewReader(b), set)
	if len(set) == 0 { // z. B. eine Fehlerseite: alte Liste behalten
		return fmt.Errorf("%s enthält keine Domains", u)
	}
	p := listPath(dir, u)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return writeAtomic(p, b)
}

func (l *linux) syncDNS(c *Config) error {
	l.dnsMu.Lock()
	defer l.dnsMu.Unlock()
	return l.applyDNS(c)
}

func (l *linux) applyDNS(c *Config) error {
	extra, st := "", BlockStatus{}
	if c.DNS.Block && len(c.Services) > 0 {
		h, n, err := buildBlock(l.dir, c.DNS)
		if err != nil {
			return err
		}
		if h != "" {
			extra = "conf-file=" + filepath.Join(l.dir, "blocklist.conf") + "\n# " + h + "\n"
		}
		st.Domains = n
		for _, u := range c.DNS.BlockLists {
			if f, err := os.Stat(listPath(l.dir, u)); err == nil {
				st.Updated = max(st.Updated, f.ModTime().Unix())
			}
		}
	}
	l.blockMu.Lock()
	st.Error = l.block.Error
	l.block, l.svcCfg = st, c
	l.blockMu.Unlock()
	conf := c.dnsmasqConf(l.dir, dnsUser())
	if conf != "" {
		conf += extra
	}
	select {
	case l.fetch <- struct{}{}:
	default:
	}
	return l.dns.sync(filepath.Join(l.dir, "dnsmasq.conf"), conf)
}

// updateLists lädt fehlende Listen sofort und alle übrigen einmal am Tag.
func (l *linux) updateLists() {
	tick := time.NewTicker(time.Hour)
	for {
		select {
		case <-l.fetch:
		case <-tick.C:
		}
		l.blockMu.Lock()
		c := l.svcCfg
		l.blockMu.Unlock()
		if c == nil || !c.DNS.Block {
			continue
		}
		var errs []error
		changed := false
		for _, u := range c.DNS.BlockLists {
			if f, err := os.Stat(listPath(l.dir, u)); err == nil && time.Since(f.ModTime()) < 24*time.Hour {
				continue
			}
			if err := fetchList(l.dir, u); err != nil {
				errs = append(errs, err)
			} else {
				changed = true
			}
		}
		l.blockMu.Lock()
		l.block.Error = ""
		if err := errors.Join(errs...); err != nil {
			l.block.Error = err.Error()
		}
		l.blockMu.Unlock()
		if changed {
			l.dnsMu.Lock()
			if l.svcCfg == c { // sonst hat inzwischen jemand die Konfiguration geändert
				if err := l.applyDNS(c); err != nil {
					log.Printf("Blocklisten: %v", err)
				}
			}
			l.dnsMu.Unlock()
		}
	}
}

func (l *linux) Block() BlockStatus {
	l.blockMu.Lock()
	defer l.blockMu.Unlock()
	return l.block
}
