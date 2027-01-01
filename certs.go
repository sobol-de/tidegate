package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// certs stellt die Zertifikate der Weboberfläche aus. Wer das Zertifikat der kleinen eigenen
// Stelle einmal im Browser hinterlegt, sieht keine Warnung mehr und merkt, wenn sich jemand
// dazwischenschaltet. Die Stelle darf nur private Adressen und lokale Namen beglaubigen, ein
// gestohlener Schlüssel taugt also nicht für fremde Websites.
type certs struct {
	dir  string
	ca   *x509.Certificate
	key  *ecdsa.PrivateKey
	host string
	own  *tls.Certificate // selbst hinterlegt: tls.crt und tls.key
	mu   sync.Mutex
	leaf map[string]*tls.Certificate
}

var (
	certNames  = []string{"tidegate", "lan", "local", "internal", "intern", "home", "home.arpa"}
	certNets   = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128"}
	reCertHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

const leafRenew = 30 * 24 * time.Hour

func newCerts(dir string) (*certs, error) {
	c := &certs{dir: dir, leaf: map[string]*tls.Certificate{}}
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
	p := filepath.Join(dir, "ca.pem")
	if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
		if err := c.create(p); err != nil {
			return nil, err
		}
	}
	pair, err := tls.LoadX509KeyPair(p, p)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if c.ca, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
		return nil, err
	}
	k, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ca.pem: unerwarteter Schlüsseltyp")
	}
	c.key = k
	return c, nil
}

func (c *certs) create(path string) error {
	id := strings.ToLower(rand.Text()[:6]) // mehrere Firewalls im selben Browser auseinanderhalten
	t := &x509.Certificate{Subject: pkix.Name{CommonName: "Tidegate " + id}, NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: certNames}
	if c.host != "" {
		t.PermittedDNSDomains = append([]string{c.host}, certNames...)
	}
	for _, n := range certNets {
		_, x, _ := net.ParseCIDR(n)
		t.PermittedIPRanges = append(t.PermittedIPRanges, x)
	}
	cert, key, _, err := sign(t, nil, nil)
	if err != nil {
		return err
	}
	return writeAtomic(path, append(cert, key...))
}

func (c *certs) fingerprint() string {
	raw := []byte{}
	if c.own != nil {
		raw = c.own.Certificate[0]
	} else {
		raw = c.ca.Raw
	}
	s := fmt.Sprintf("% X", sha256.Sum256(raw))
	return strings.ReplaceAll(s, " ", ":")
}

// get liefert ein Zertifikat für die Adresse, unter der der Browser die Firewall erreicht.
func (c *certs) get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c.own != nil {
		return c.own, nil
	}
	ap, err := netip.ParseAddrPort(h.Conn.LocalAddr().String())
	if err != nil {
		return nil, err
	}
	ip := ap.Addr().Unmap().WithZone("")
	c.mu.Lock()
	defer c.mu.Unlock()
	if x := c.leaf[ip.String()]; x != nil && time.Until(x.Leaf.NotAfter) > leafRenew {
		return x, nil
	}
	p := filepath.Join(c.dir, "leaf-"+strings.ReplaceAll(ip.String(), ":", "_")+".pem")
	x, err := c.load(p, ip)
	if err != nil {
		if err = c.issue(p, ip); err != nil {
			return nil, err
		}
		if x, err = c.load(p, ip); err != nil {
			return nil, err
		}
	}
	c.leaf[ip.String()] = x
	return x, nil
}

func (c *certs) load(path string, ip netip.Addr) (*tls.Certificate, error) {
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
	if c.host != "" && x.Leaf.VerifyHostname(c.host) != nil && c.may(c.host) {
		return nil, errors.New("der Rechner heißt jetzt anders")
	}
	return &x, errors.Join(x.Leaf.CheckSignatureFrom(c.ca), x.Leaf.VerifyHostname(ip.String()))
}

// may sagt, ob die Stelle diesen Namen beglaubigen darf. Ein unerlaubter macht alles ungültig.
func (c *certs) may(name string) bool {
	for _, d := range c.ca.PermittedDNSDomains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func (c *certs) issue(path string, ip netip.Addr) error {
	t := &x509.Certificate{Subject: pkix.Name{CommonName: "Tidegate"}, NotAfter: time.Now().AddDate(0, 0, 397),
		DNSNames: []string{"tidegate", "tidegate.lan"}, IPAddresses: []net.IP{ip.AsSlice()},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if c.host != "" && c.host != "tidegate" {
		for _, n := range []string{c.host, c.host + ".lan"} {
			if c.may(n) {
				t.DNSNames = append(t.DNSNames, n)
			}
		}
	}
	cert, key, _, err := sign(t, c.ca, c.key)
	if err != nil {
		return err
	}
	return writeAtomic(path, append(cert, key...))
}
