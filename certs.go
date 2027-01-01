package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// certs stellt die Zertifikate der Weboberfläche aus. Wer das Zertifikat der kleinen eigenen
// Stelle einmal im Browser hinterlegt, sieht keine Warnung mehr und merkt, wenn sich jemand
// dazwischenschaltet. Die Stelle darf nur diese eine Firewall beglaubigen: ihre Namen und die
// privaten Adressen, die sie beim Anlegen hatte. Mehr taugt ein gestohlener Schlüssel nicht.
type certs struct {
	dir  string
	host string
	own  *tls.Certificate // selbst hinterlegt: tls.crt und tls.key
	mu   sync.Mutex
	ca   *x509.Certificate // nil, bis jemand die Oberfläche zum ersten Mal aufruft
	key  *ecdsa.PrivateKey
	leaf map[string]*tls.Certificate
	ips  func() []netip.Addr
}

var (
	certNets   = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}
	reCertHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

const leafRenew = 30 * 24 * time.Hour

func newCerts(dir string) (*certs, error) {
	c := &certs{dir: dir, leaf: map[string]*tls.Certificate{}, ips: procIPs}
	if h, _ := os.Hostname(); reCertHost.MatchString(strings.ToLower(h)) {
		c.host = strings.ToLower(h)
	}
	if own, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")); err == nil {
		// Bis 1.2.0 hat Tidegate hier selbst eins abgelegt, ohne Adresse und für niemanden prüfbar.
		x, err := x509.ParseCertificate(own.Certificate[0])
		if err == nil && !(bytes.Equal(x.RawIssuer, x.RawSubject) && (x.Subject.CommonName == "tidegate" || x.Subject.CommonName == "heimwall")) {
			own.Leaf = x
			c.own = &own
			return c, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		log.Printf("tls.crt und tls.key sind unbrauchbar, Tidegate nimmt ein eigenes Zertifikat: %v", err)
	}
	if err := c.loadCA(); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("Die Zertifizierungsstelle wird neu angelegt: %v", err)
	}
	return c, nil
}

func (c *certs) path() string { return filepath.Join(c.dir, "ca.pem") }

func (c *certs) loadCA() error {
	pair, err := tls.LoadX509KeyPair(c.path(), c.path())
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	for _, n := range ca.PermittedIPRanges {
		if ones, bits := n.Mask.Size(); ones != bits {
			return errors.New("die aus Version 1.2.1 galt für ganze Netze")
		}
	}
	k, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || time.Until(ca.NotAfter) < leafRenew || len(ca.PermittedIPRanges) == 0 {
		return errors.New("die alte ist abgelaufen oder unbrauchbar")
	}
	c.ca, c.key = ca, k
	return nil
}

func privateIP(ip netip.Addr) bool {
	return slices.ContainsFunc(certNets, func(n string) bool { return netip.MustParsePrefix(n).Contains(ip) })
}

func (c *certs) names() []string {
	n := []string{"tidegate", "tidegate.lan"}
	if c.host != "" && c.host != "tidegate" {
		n = append(n, c.host, c.host+".lan")
	}
	return n
}

// create legt die Stelle an. Den Schlüssel liest nur der Webprozess.
func (c *certs) create(now netip.Addr) error {
	var ips []net.IPNet
	seen := map[netip.Addr]bool{}
	for _, ip := range append([]netip.Addr{now}, c.ips()...) {
		if privateIP(ip) && !seen[ip] {
			seen[ip] = true
			ips = append(ips, net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(ip.BitLen(), ip.BitLen())})
		}
	}
	id := strings.ToLower(rand.Text()[:6]) // mehrere Firewalls im selben Browser auseinanderhalten
	t := &x509.Certificate{Subject: pkix.Name{CommonName: "Tidegate " + id}, NotAfter: time.Now().AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: c.names()}
	for i := range ips {
		t.PermittedIPRanges = append(t.PermittedIPRanges, &ips[i])
	}
	cert, key, _, err := sign(t, nil, nil)
	if err != nil {
		return err
	}
	old, _ := filepath.Glob(filepath.Join(c.dir, "leaf-*.pem"))
	for _, p := range old {
		os.Remove(p)
	}
	if err := writeAtomic(c.path(), append(cert, key...)); err != nil {
		return err
	}
	clear(c.leaf)
	return c.loadCA()
}

// renew ersetzt die Stelle, zum Beispiel nach einer neuen LAN-Adresse.
func (c *certs) renew(now netip.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.own != nil || !privateIP(now) {
		return errors.New("für diese Adresse stellt Tidegate kein Zertifikat aus")
	}
	return c.create(now)
}

func (c *certs) fingerprint() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var raw []byte
	switch {
	case c.own != nil:
		raw = c.own.Certificate[0]
	case c.ca != nil:
		raw = c.ca.Raw
	default:
		return ""
	}
	return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(raw)), " ", ":")
}

// covers sagt, ob die Stelle für diese Adresse gilt.
func (c *certs) covers(ip netip.Addr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ca != nil && c.may(ip)
}

func (c *certs) may(ip netip.Addr) bool {
	return slices.ContainsFunc(c.ca.PermittedIPRanges, func(n *net.IPNet) bool { return n.Contains(ip.AsSlice()) })
}

func connIP(a net.Addr) netip.Addr {
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap().WithZone("")
}

// get liefert ein Zertifikat für die Adresse, unter der der Browser die Firewall erreicht.
func (c *certs) get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c.own != nil {
		return c.own, nil
	}
	ip := connIP(h.Conn.LocalAddr())
	if !ip.IsValid() {
		return nil, errors.New("unbekannte Adresse")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if x := c.leaf[ip.String()]; x != nil && time.Until(x.Leaf.NotAfter) > leafRenew {
		return x, nil
	}
	if c.ca == nil && privateIP(ip) {
		if err := c.create(ip); err != nil {
			return nil, err
		}
	}
	// Für Adressen, die die Stelle nicht kennt, gibt es ein einzelnes Zertifikat ohne sie. Dann
	// warnt der Browser, lässt sich aber noch überreden. Eins außerhalb ihrer Grenzen nicht.
	ca := c.ca != nil && c.may(ip)
	kind := "leaf-"
	if !ca {
		kind = "self-"
	}
	p := filepath.Join(c.dir, kind+strings.ReplaceAll(ip.String(), ":", "_")+".pem")
	x, err := c.load(p, ip, ca)
	if err != nil {
		if err = c.issue(p, ip, ca); err != nil {
			return nil, err
		}
		if x, err = c.load(p, ip, ca); err != nil {
			return nil, err
		}
	}
	c.leaf[ip.String()] = x
	return x, nil
}

func (c *certs) load(path string, ip netip.Addr, ca bool) (*tls.Certificate, error) {
	x, err := tls.LoadX509KeyPair(path, path)
	if err != nil {
		return nil, err
	}
	if x.Leaf, err = x509.ParseCertificate(x.Certificate[0]); err != nil {
		return nil, err
	}
	if time.Until(x.Leaf.NotAfter) < leafRenew {
		return nil, errors.New("läuft bald ab")
	}
	if ca {
		if err := x.Leaf.CheckSignatureFrom(c.ca); err != nil {
			return nil, err
		}
	}
	return &x, x.Leaf.VerifyHostname(ip.String())
}

func (c *certs) issue(path string, ip netip.Addr, ca bool) error {
	t := &x509.Certificate{Subject: pkix.Name{CommonName: "Tidegate"}, NotAfter: time.Now().AddDate(0, 0, 397),
		IPAddresses: []net.IP{ip.AsSlice()},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	var parent *x509.Certificate
	var key *ecdsa.PrivateKey
	if ca {
		parent, key = c.ca, c.key
		// Ein Name außerhalb der Grenzen, etwa nach dem Umbenennen, machte alles ungültig.
		for _, n := range c.names() {
			if slices.Contains(c.ca.PermittedDNSDomains, n) {
				t.DNSNames = append(t.DNSNames, n)
			}
		}
	}
	cert, k, _, err := sign(t, parent, key)
	if err != nil {
		return err
	}
	return writeAtomic(path, append(cert, k...))
}

// procIPs liest die eigenen Adressen aus /proc. Netlink ist dem Webprozess verboten.
func procIPs() (out []netip.Addr) {
	b, _ := os.ReadFile("/proc/net/fib_trie")
	l := strings.Split(string(b), "\n")
	for i := 1; i < len(l); i++ {
		if strings.HasSuffix(strings.TrimSpace(l[i]), "/32 host LOCAL") {
			if a, err := netip.ParseAddr(strings.TrimPrefix(strings.TrimSpace(l[i-1]), "|-- ")); err == nil {
				out = append(out, a)
			}
		}
	}
	b, _ = os.ReadFile("/proc/net/if_inet6")
	for _, x := range strings.Split(string(b), "\n") {
		if f := strings.Fields(x); len(f) > 0 {
			if h, err := hex.DecodeString(f[0]); err == nil {
				if a, ok := netip.AddrFromSlice(h); ok {
					out = append(out, a)
				}
			}
		}
	}
	return
}
