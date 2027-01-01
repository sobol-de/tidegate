package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const ovpnIface = "ovpn0"

type OpenVPN struct {
	Enabled  bool         `json:"enabled"`
	Address  string       `json:"address"`
	Proto    string       `json:"proto"` // udp, tcp
	Port     int          `json:"port"`
	Endpoint string       `json:"endpoint"`
	Clients  []OVPNClient `json:"clients"`
}

type OVPNClient struct {
	ID      string `json:"id"` // steht als Name im Zertifikat
	Name    string `json:"name"`
	Address string `json:"address"`
	Enabled bool   `json:"enabled"`
}

func (o OpenVPN) validate() error {
	if !o.Enabled && o.Address == "" && len(o.Clients) == 0 {
		return nil
	}
	p, err := netip.ParsePrefix(o.Address)
	if err != nil || !p.Addr().Is4() || p.Bits() > 29 || p.Addr() == p.Masked().Addr() {
		return errors.New("OpenVPN: Die Adresse muss wie 10.10.40.1/24 aussehen")
	}
	if o.Proto != "udp" && o.Proto != "tcp" {
		return errors.New("OpenVPN: Protokoll muss udp oder tcp sein")
	}
	if o.Port < 1 || o.Port > 65535 || o.Proto == "tcp" && (o.Port == 22 || o.Port == webPort) {
		return errors.New("OpenVPN: Der Port ist ungültig oder wird schon benutzt")
	}
	if o.Endpoint != "" && !reEndpoint.MatchString(o.Endpoint) {
		return errors.New("OpenVPN: Die öffentliche Adresse ist ungültig")
	}
	ids, ips := map[string]bool{}, map[netip.Addr]bool{p.Addr(): true}
	for _, c := range o.Clients {
		if !reID.MatchString(c.ID) || ids[c.ID] {
			return fmt.Errorf("OpenVPN-Gerät %q: ID ungültig oder doppelt", c.Name)
		}
		ids[c.ID] = true
		a, err := ipv4(c.Address)
		if err != nil || !p.Contains(a) || ips[a] {
			return fmt.Errorf("OpenVPN-Gerät %q: Die Adresse %s liegt nicht in %s oder ist schon vergeben", c.Name, c.Address, p.Masked())
		}
		ips[a] = true
	}
	return nil
}

// ovpnRun ist der Ordner, den der Dienst nach Abgabe seiner Rechte noch braucht.
func ovpnRun(dir string) string {
	if dir == defaultDir {
		return "/run/tidegate/openvpn"
	}
	return filepath.Join(dir, "openvpn-run")
}

func netmask(bits int) string { return net.IP(net.CIDRMask(bits, 32)).String() }

func (c *Config) openvpnConf(dir string) string {
	o := c.OpenVPN
	if !o.Enabled {
		return ""
	}
	p := netip.MustParsePrefix(o.Address)
	d := filepath.Join(dir, "openvpn")
	proto := "udp4"
	if o.Proto == "tcp" {
		proto = "tcp4-server"
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("mode server\ntls-server\ndev %s\ndev-type tun\ndisable-dco\ntopology subnet", ovpnIface)
	w("ifconfig %s %s\nproto %s\nport %d", p.Addr(), netmask(p.Bits()), proto, o.Port)
	w("ca %s/ca.crt\ncert %s/server.crt\nkey %s/server.key\ntls-crypt %s/tls-crypt.key\ndh none", d, d, d, d)
	// Nur Geräte mit eigener Datei dürfen sich verbinden. Löschen sperrt also sofort.
	w("remote-cert-tls client\nclient-config-dir %s/ccd\nccd-exclusive", ovpnRun(dir))
	w("user nobody\ngroup nogroup") // nach dem Start ohne Root-Rechte
	w("tls-version-min 1.2\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM")
	w("keepalive 10 60\npersist-key\npersist-tun\nverb 2\nstatus %s/status 5\nstatus-version 2", ovpnRun(dir))
	w("push \"topology subnet\"\npush \"route-gateway %s\"", p.Addr())
	if proto == "udp4" {
		w("explicit-exit-notify 1")
	}
	for _, s := range c.Services {
		if s.Interface == ovpnIface {
			w("push \"dhcp-option DNS %s\"", p.Addr())
		}
	}
	for _, q := range o.Clients { // Änderungen an Geräten sollen den Dienst neu starten
		w("# %s %s %t", q.ID, q.Address, q.Enabled)
	}
	return b.String()
}

var pkiMu sync.Mutex

// pki verwaltet die Zertifikatsstelle für OpenVPN.
type pki struct {
	dir string
	ca  *x509.Certificate
	key *ecdsa.PrivateKey
}

func pemBlock(typ string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
}

func sign(t, parent *x509.Certificate, signer *ecdsa.PrivateKey) (cert, key []byte, k *ecdsa.PrivateKey, err error) {
	if k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return
	}
	if t.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)); err != nil {
		return
	}
	t.NotBefore = time.Now().Add(-time.Hour)
	if parent == nil {
		parent, signer = t, k
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, &k.PublicKey, signer)
	if err != nil {
		return
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	return pemBlock("CERTIFICATE", der), pemBlock("PRIVATE KEY", kb), k, err
}

func openPKI(dir string) (*pki, error) {
	pkiMu.Lock()
	defer pkiMu.Unlock()
	p := &pki{dir: filepath.Join(dir, "openvpn")}
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return nil, err
	}
	f := func(n string) string { return filepath.Join(p.dir, n) }
	if _, err := os.Stat(f("server.crt")); os.IsNotExist(err) {
		ca := &x509.Certificate{Subject: pkix.Name{CommonName: "Tidegate CA"}, NotAfter: time.Now().AddDate(15, 0, 0),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		cc, ck, caKey, err := sign(ca, nil, nil)
		if err != nil {
			return nil, err
		}
		b, _ := pem.Decode(cc)
		caCert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		srv := &x509.Certificate{Subject: pkix.Name{CommonName: "tidegate-server"}, NotAfter: time.Now().AddDate(15, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		sc, sk, _, err := sign(srv, caCert, caKey)
		if err != nil {
			return nil, err
		}
		raw := make([]byte, 256)
		rand.Read(raw)
		tc := "-----BEGIN OpenVPN Static key V1-----\n"
		for i := 0; i < 256; i += 16 {
			tc += hex.EncodeToString(raw[i:i+16]) + "\n"
		}
		tc += "-----END OpenVPN Static key V1-----\n"
		// server.crt zuletzt: Sie zeigt an, dass alles vollständig ist.
		for _, x := range []struct {
			n string
			b []byte
		}{{"ca.key", ck}, {"ca.crt", cc}, {"tls-crypt.key", []byte(tc)}, {"server.key", sk}, {"server.crt", sc}} {
			if err := writeAtomic(f(x.n), x.b); err != nil {
				return nil, err
			}
		}
	}
	cb, err := os.ReadFile(f("ca.crt"))
	if err != nil {
		return nil, err
	}
	kb, err := os.ReadFile(f("ca.key"))
	if err != nil {
		return nil, err
	}
	c, _ := pem.Decode(cb)
	k, _ := pem.Decode(kb)
	if c == nil || k == nil {
		return nil, errors.New("OpenVPN: Zertifikatsstelle ist beschädigt")
	}
	if p.ca, err = x509.ParseCertificate(c.Bytes); err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(k.Bytes)
	if err != nil {
		return nil, err
	}
	p.key, _ = key.(*ecdsa.PrivateKey)
	if p.key == nil {
		return nil, errors.New("OpenVPN: unerwarteter Schlüsseltyp")
	}
	return p, nil
}

// clientsFile merkt sich je Gerät den Namen im gerade gültigen Zertifikat. Nur der bekommt eine
// Datei in ccd, und nur damit lässt OpenVPN jemanden herein. Ein neues Zertifikat sperrt also
// das alte. Geräte aus der Zeit vor 1.2.1 stehen nicht darin, bei ihnen ist es die Kennung.
const clientsFile = "openvpn/clients.json"

func parseClients(b []byte) (map[string]string, error) {
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for id, cn := range m {
		i, serial, ok := strings.Cut(cn, ".")
		if !reID.MatchString(id) || i != id || !ok || !reID.MatchString(serial) {
			return nil, errors.New("OpenVPN: ungültige Geräteliste")
		}
	}
	return m, nil
}

func readClients(dir string) (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, clientsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return parseClients(b)
}

// keepClients ergänzt ein Backup derselben Zertifikatsstelle um neuere Ausstellungen. Sonst
// würde das Einspielen gesperrte Zertifikate wieder gültig machen.
func keepClients(dir string, keys map[string][]byte) {
	ca, err := os.ReadFile(filepath.Join(dir, "openvpn/ca.crt"))
	if err != nil || !bytes.Equal(ca, keys["openvpn/ca.crt"]) {
		return
	}
	if b, err := os.ReadFile(filepath.Join(dir, clientsFile)); err == nil {
		keys[clientsFile] = b
	}
}

// dropStaleClients nimmt ersetzten Zertifikaten sofort die Zulassung.
func dropStaleClients(dir string) error {
	known, err := readClients(dir)
	if err != nil {
		return err
	}
	ccd := filepath.Join(ovpnRun(dir), "ccd")
	files, _ := os.ReadDir(ccd)
	for _, f := range files {
		id, _, _ := strings.Cut(f.Name(), ".")
		if cn, ok := known[id]; ok && cn != f.Name() {
			if err := os.Remove(filepath.Join(ccd, f.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// issue stellt ein Gerätezertifikat aus. Der Schlüssel wird nicht gespeichert.
func (p *pki) issue(id string) (map[string]string, error) {
	pkiMu.Lock()
	defer pkiMu.Unlock()
	known, err := readClients(filepath.Dir(p.dir))
	if err != nil {
		return nil, err
	}
	cn := id + "." + strings.ToLower(rand.Text()[:12])
	known[id] = cn
	t := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, NotAfter: time.Now().AddDate(5, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	c, k, _, err := sign(t, p.ca, p.key)
	if err != nil {
		return nil, err
	}
	tc, err := os.ReadFile(filepath.Join(p.dir, "tls-crypt.key"))
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(known)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(p.dir, filepath.Base(clientsFile)), b); err != nil {
		return nil, err
	}
	return map[string]string{"ca": string(pemBlock("CERTIFICATE", p.ca.Raw)), "cert": string(c), "key": string(k), "tlsCrypt": string(tc)}, nil
}

func (l *linux) syncOpenVPN(c *Config) error {
	conf := c.openvpnConf(l.dir)
	if conf != "" {
		p, err := openPKI(l.dir)
		if err != nil {
			return err
		}
		conf += fmt.Sprintf("# CA %x\n", p.ca.SerialNumber) // neue Schlüssel nach einem Backup: neu starten
		mask := netmask(netip.MustParsePrefix(c.OpenVPN.Address).Bits())
		files := map[string]string{}
		known, err := readClients(l.dir)
		if err != nil {
			return err
		}
		for _, q := range c.OpenVPN.Clients {
			cn := q.ID
			if x, ok := known[q.ID]; ok {
				cn = x
			}
			conf += "# " + cn + "\n"
			if q.Enabled {
				files[cn] = "ifconfig-push " + q.Address + " " + mask + "\n"
			}
		}
		// Lesbar für den Dienst ohne Rechte. Hier stehen nur Kennungen und VPN-Adressen.
		ccd := filepath.Join(ovpnRun(l.dir), "ccd")
		if err := os.MkdirAll(ccd, 0o755); err != nil {
			return err
		}
		for _, d := range []string{ovpnRun(l.dir), ccd} {
			if err := os.Chmod(d, 0o755); err != nil {
				return err
			}
		}
		for n, s := range files {
			p := filepath.Join(ccd, n)
			if err := writeAtomic(p, []byte(s)); err != nil {
				return err
			}
			if err := os.Chmod(p, 0o644); err != nil {
				return err
			}
		}
		if err := removeStale(ccd, files); err != nil {
			return err
		}
	}
	return l.ovpn.sync(filepath.Join(l.dir, "openvpn.conf"), conf)
}

func ovpnStatus(dir string) map[string]PeerStatus {
	out := map[string]PeerStatus{}
	b, _ := os.ReadFile(filepath.Join(ovpnRun(dir), "status"))
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ",")
		if len(f) < 9 || f[0] != "CLIENT_LIST" || f[3] == "" { // ohne Adresse: abgewiesen
			continue
		}
		rx, _ := strconv.ParseUint(f[5], 10, 64)
		tx, _ := strconv.ParseUint(f[6], 10, 64)
		id, _, _ := strings.Cut(f[1], ".")
		out[id] = PeerStatus{f[2], time.Now().Unix(), rx, tx}
	}
	return out
}
