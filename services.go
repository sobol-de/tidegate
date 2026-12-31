package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const wgIface = "wg0"

// Service schaltet DNS und auf Wunsch DHCP auf einer Schnittstelle ein.
type Service struct {
	Interface string `json:"interface"`
	DHCP      bool   `json:"dhcp"`
	Start     string `json:"start"`
	End       string `json:"end"`
	Hours     int    `json:"hours"`
	Address6  string `json:"address6"` // eigene IPv6-Adresse mit /64, Geräte bekommen ihr Netz automatisch
}

// IPv6 schaltet die Weiterleitung ein. NAT ist nur nötig, wenn der Anbieter kein eigenes Netz zuteilt.
type IPv6 struct {
	Enabled bool `json:"enabled"`
	NAT     bool `json:"nat"`
}

// Host ist ein Gerät mit festem Namen und fester Adresse. Mit MAC gilt sie auch für DHCP.
type Host struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
}

type DNS struct {
	Domain     string   `json:"domain"`
	Upstreams  []string `json:"upstreams"` // leer: DNS-Server des Systems
	Block      bool     `json:"block"`
	BlockLists []string `json:"blockLists"`
	Allow      []string `json:"allow"` // Ausnahmen
}

type WireGuard struct {
	Enabled  bool   `json:"enabled"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Endpoint string `json:"endpoint"` // nur für die Konfiguration der Geräte
	Peers    []Peer `json:"peers"`
}

type Peer struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
	Address   string `json:"address"`
	Enabled   bool   `json:"enabled"`
}

var (
	reHost     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reDomain   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){0,8}$`)
	reEndpoint = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$`)
)

var tunnel = map[string]bool{wgIface: true, ovpnIface: true, siteIface: true, ipsecIface: true}

func ipv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return a, fmt.Errorf("%q ist keine IPv4-Adresse", s)
	}
	return a, nil
}

func (c *Config) domain() string {
	if c.DNS.Domain == "" {
		return "lan"
	}
	return c.DNS.Domain
}

func (c *Config) validateServices() error {
	zoneOf := map[string]Zone{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			zoneOf[i] = z
		}
	}
	seen := map[string]bool{}
	for _, s := range c.Services {
		z, ok := zoneOf[s.Interface]
		if !ok {
			return fmt.Errorf("DHCP/DNS: %q gehört zu keiner Zone", s.Interface)
		}
		if z.Masquerade {
			return fmt.Errorf("DHCP/DNS geht nicht auf %q: Die Zone %q zeigt nach außen", s.Interface, z.Name)
		}
		if seen[s.Interface] {
			return fmt.Errorf("DHCP/DNS für %q ist doppelt", s.Interface)
		}
		seen[s.Interface] = true
		if s.Address6 != "" {
			p, err := netip.ParsePrefix(s.Address6)
			if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 64 || p.Addr() == p.Masked().Addr() || !p.Addr().IsGlobalUnicast() {
				return fmt.Errorf("IPv6 auf %s: Die Adresse muss wie fd12:3456:789a:1::1/64 aussehen", s.Interface)
			}
			if tunnel[s.Interface] {
				return errors.New("in VPN-Netzen geht IPv6 noch nicht")
			}
		}
		if !s.DHCP {
			continue
		}
		if tunnel[s.Interface] {
			return errors.New("im VPN gibt es kein DHCP, die Adressen stehen bei den Geräten")
		}
		a, e1 := ipv4(s.Start)
		b, e2 := ipv4(s.End)
		if err := errors.Join(e1, e2); err != nil {
			return fmt.Errorf("DHCP auf %s: %w", s.Interface, err)
		}
		if b.Less(a) {
			return fmt.Errorf("DHCP auf %s: Das Ende liegt vor dem Anfang", s.Interface)
		}
		if s.Hours < 1 || s.Hours > 720 {
			return fmt.Errorf("DHCP auf %s: Die Laufzeit muss zwischen 1 und 720 Stunden liegen", s.Interface)
		}
	}
	names, ips, macs := map[string]bool{"tidegate": true}, map[string]bool{}, map[string]bool{}
	for _, h := range c.Hosts {
		if !reHost.MatchString(h.Name) || names[h.Name] {
			return fmt.Errorf("Gerätename %q ist ungültig, reserviert oder doppelt", h.Name)
		}
		names[h.Name] = true
		if _, err := ipv4(h.IP); err != nil {
			return fmt.Errorf("Gerät %s: %w", h.Name, err)
		}
		if ips[h.IP] {
			return fmt.Errorf("Gerät %s: Die Adresse %s ist schon vergeben", h.Name, h.IP)
		}
		ips[h.IP] = true
		if h.MAC != "" {
			m, err := net.ParseMAC(h.MAC)
			if err != nil || len(m) != 6 {
				return fmt.Errorf("Gerät %s: %q ist keine MAC-Adresse", h.Name, h.MAC)
			}
			if macs[m.String()] {
				return fmt.Errorf("Gerät %s: Die MAC-Adresse ist doppelt", h.Name)
			}
			macs[m.String()] = true
		}
	}
	if !reDomain.MatchString(c.domain()) {
		return fmt.Errorf("ungültige lokale Domain %q", c.DNS.Domain)
	}
	for _, u := range c.DNS.Upstreams {
		if a, err := netip.ParseAddr(u); err != nil || a.Zone() != "" {
			return fmt.Errorf("DNS-Server %q ist keine IP-Adresse", u)
		}
	}
	if c.DNS.Block && len(c.DNS.BlockLists) == 0 {
		return errors.New("DNS-Blocklisten: Wähle mindestens eine Liste")
	}
	for _, u := range c.DNS.BlockLists {
		if !validListURL(u) {
			return fmt.Errorf("Blockliste %q: Es geht nur eine https-Adresse", u)
		}
	}
	for _, d := range c.DNS.Allow {
		if !okDomain(d) {
			return fmt.Errorf("Ausnahme %q ist keine Domain", d)
		}
	}
	for _, f := range []func() error{c.validateLinks, c.WireGuard.validate, c.OpenVPN.validate, c.validateSites, c.validateSDWAN} {
		if err := f(); err != nil {
			return err
		}
	}
	return nil
}

func validKey(s string) bool {
	k, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(k) == 32 && b64(k) == s // Go überliest sonst Zeilenumbrüche
}

func (w WireGuard) validate() error {
	if !w.Enabled && w.Address == "" && len(w.Peers) == 0 {
		return nil // nie eingerichtet
	}
	p, err := netip.ParsePrefix(w.Address)
	if err != nil || !p.Addr().Is4() || p.Bits() > 30 || p.Addr() == p.Masked().Addr() {
		return errors.New("VPN: Die Adresse muss wie 10.10.30.1/24 aussehen")
	}
	if w.Port < 1 || w.Port > 65535 {
		return errors.New("VPN: Der Port muss zwischen 1 und 65535 liegen")
	}
	if w.Endpoint != "" && !reEndpoint.MatchString(w.Endpoint) {
		return errors.New("VPN: Die öffentliche Adresse ist ungültig")
	}
	keys, ips := map[string]bool{}, map[netip.Addr]bool{p.Addr(): true}
	for _, q := range w.Peers {
		if !validKey(q.PublicKey) || keys[q.PublicKey] {
			return fmt.Errorf("VPN-Gerät %q: Schlüssel ungültig oder doppelt", q.Name)
		}
		keys[q.PublicKey] = true
		a, err := ipv4(q.Address)
		if err != nil || !p.Contains(a) || ips[a] {
			return fmt.Errorf("VPN-Gerät %q: Die Adresse %s liegt nicht in %s oder ist schon vergeben", q.Name, q.Address, p.Masked())
		}
		ips[a] = true
	}
	return nil
}

// checkLocal vergleicht die Konfiguration mit den Adressen des Systems.
// Das läuft nur beim Anwenden, damit ein Neustart nie daran scheitert.
func (c *Config) checkLocal(addrs map[string][]netip.Prefix) error {
	for _, v := range c.VLANs {
		addrs[v.Name()] = nil
		if p, err := netip.ParsePrefix(v.Address); err == nil {
			addrs[v.Name()] = []netip.Prefix{p}
		}
	}
	for _, i := range []string{wgIface, ovpnIface, siteIface, ipsecIface} {
		delete(addrs, i)
	}
	if err := c.checkLinks(addrs); err != nil {
		return err
	}
	// Jedes VPN-Netz muss frei sein, sonst laufen Antworten in die falsche Richtung.
	add := func(name, cidr string) error {
		w := netip.MustParsePrefix(cidr)
		for o, l := range addrs {
			for _, p := range l {
				if o != name && p.Overlaps(w) {
					return fmt.Errorf("%s: Das Netz %s überschneidet sich mit %s (%s)", name, w.Masked(), o, p.Masked())
				}
			}
		}
		addrs[name] = append(addrs[name], w)
		return nil
	}
	if c.WireGuard.Enabled {
		if err := add("VPN", c.WireGuard.Address); err != nil {
			return err
		}
	}
	if c.OpenVPN.Enabled {
		if err := add("OpenVPN", c.OpenVPN.Address); err != nil {
			return err
		}
	}
	for _, s := range c.Sites {
		for _, n := range s.Networks {
			if s.Enabled {
				if err := add("Standort "+s.Name, n); err != nil {
					return err
				}
			}
		}
	}
next:
	for _, s := range c.Services {
		if !s.DHCP {
			continue
		}
		a, b := netip.MustParseAddr(s.Start), netip.MustParseAddr(s.End)
		for _, p := range addrs[s.Interface] {
			if p.Contains(a) && p.Contains(b) {
				if !p.Addr().Less(a) && !b.Less(p.Addr()) {
					return fmt.Errorf("DHCP auf %s: Der Bereich enthält die Adresse der Firewall (%s)", s.Interface, p.Addr())
				}
				continue next
			}
		}
		return fmt.Errorf("DHCP auf %s: Der Bereich passt nicht zur Adresse der Schnittstelle", s.Interface)
	}
	return nil
}

func localAddrs() map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	l, _ := net.Interfaces()
	for _, i := range l {
		as, _ := i.Addrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				out[i.Name] = append(out[i.Name], p)
			}
		}
	}
	return out
}

// dnsmasqConf erzeugt die Konfiguration, leer heißt: kein Dienst nötig.
func (c *Config) dnsmasqConf(dir, uid string) string {
	if len(c.Services) == 0 {
		return ""
	}
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("user=%s\npid-file=\nlog-facility=-\nbind-dynamic\nexcept-interface=lo\nno-hosts\ncache-size=2000", uid)
	p("domain-needed\nbogus-priv\ndomain=%s\nlocal=/%s/\nexpand-hosts\nlocalise-queries", c.domain(), c.domain())
	p("dhcp-authoritative\ndhcp-leasefile=%s", filepath.Join(dir, "dnsmasq.leases"))
	if len(c.DNS.Upstreams) > 0 {
		p("no-resolv")
		for _, u := range c.DNS.Upstreams {
			p("server=%s", u)
		}
	} else if c.outerLinks() { // vom Anbieter, dnsmasq liest Änderungen selbst nach
		p("resolv-file=%s", linkResolv)
	}
	for _, s := range c.Services {
		p("interface=%s\ninterface-name=tidegate.%s,%s", s.Interface, c.domain(), s.Interface)
		if s.DHCP {
			p("dhcp-range=%s,%s,%dh", s.Start, s.End, s.Hours)
		}
		if six := c.IPv6.Enabled && s.Address6 != ""; six {
			p("enable-ra\ndhcp-range=%s,ra-only,64,12h\ndhcp-option=option6:dns-server,[::]", netip.MustParsePrefix(s.Address6).Masked().Addr())
		} else if !s.DHCP {
			p("no-dhcp-interface=%s", s.Interface)
		}
	}
	for _, h := range c.Hosts {
		p("host-record=%s.%s,%s,%s", h.Name, c.domain(), h.Name, h.IP)
		if h.MAC != "" {
			p("dhcp-host=%s,%s,%s", h.MAC, h.IP, h.Name)
		}
	}
	return b.String()
}

// tail behält die letzten Ausgaben und reicht sie ans Systemprotokoll weiter.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > 2000 {
		t.b = append([]byte{}, t.b[len(t.b)-2000:]...)
	}
	return os.Stderr.Write(p)
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}

// child überwacht einen Dienst als Kindprozess (dnsmasq, openvpn).
type child struct {
	name string // für Meldungen
	bin  string
	args func(path string) []string
	test func(path string) error
	mu   sync.Mutex
	conf string
	cmd  *exec.Cmd
	done chan struct{}
	out  *tail
}

// output liefert die letzten Meldungen des Dienstes.
func (d *child) output() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.out == nil {
		return ""
	}
	return d.out.String()
}

func (d *child) sync(path, conf string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if conf == d.conf {
		return nil
	}
	if conf != "" {
		if err := writeAtomic(path, []byte(conf)); err != nil {
			return err
		}
		if d.test != nil {
			if err := d.test(path); err != nil {
				return err
			}
		}
	}
	if d.cmd != nil {
		d.cmd.Process.Signal(sigterm)
		select {
		case <-d.done:
		case <-time.After(3 * time.Second):
			d.cmd.Process.Kill()
			<-d.done
		}
		d.cmd = nil
	}
	d.conf = conf
	if conf == "" {
		return nil
	}
	if err := d.start(path); err != nil {
		d.conf = ""
		return err
	}
	return nil
}

func (d *child) start(path string) error {
	out := &tail{}
	d.out = out
	cmd := exec.Command(d.bin, d.args(path)...)
	cmd.Stdout, cmd.Stderr = out, out
	early := make(chan struct{})
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(early); close(done) }()
	select {
	case <-early:
		return fmt.Errorf("%s startet nicht: %s", d.name, strings.TrimSpace(out.String()))
	case <-time.After(500 * time.Millisecond):
	}
	d.cmd, d.done = cmd, done
	go func() { // unerwartet beendet: neu starten
		<-done
		for {
			time.Sleep(2 * time.Second)
			d.mu.Lock()
			if d.cmd != cmd {
				d.mu.Unlock()
				return
			}
			log.Printf("%s war beendet und wird neu gestartet", d.name)
			err := d.start(path)
			d.mu.Unlock()
			if err == nil {
				return
			}
			log.Print(err)
		}
	}()
	return nil
}

type Lease struct {
	Expires int64  `json:"expires"`
	MAC     string `json:"mac"`
	IP      string `json:"ip"`
	Name    string `json:"name"`
}

func readLeases(dir string) []Lease {
	out := []Lease{}
	b, _ := os.ReadFile(filepath.Join(dir, "dnsmasq.leases"))
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		exp, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || exp < time.Now().Unix() {
			continue
		}
		out = append(out, Lease{exp, f[1], f[2], strings.TrimPrefix(f[3], "*")})
	}
	return out
}

func dnsUser() string {
	if _, err := user.Lookup("dnsmasq"); err == nil {
		return "dnsmasq"
	}
	return "nobody"
}

var wgKeyMu sync.Mutex

// wgKey liest den privaten Schlüssel der Firewall und erzeugt ihn beim ersten Mal.
// Er steht bewusst nicht in der Konfiguration und verlässt die Firewall nie.
func wgKey(dir string) (*ecdh.PrivateKey, error) {
	wgKeyMu.Lock()
	defer wgKeyMu.Unlock()
	path := filepath.Join(dir, "wg.key")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k, writeAtomic(path, []byte(b64(k.Bytes())+"\n"))
	}
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func (w WireGuard) conf(key string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", key, w.Port)
	for _, p := range w.Peers {
		if p.Enabled {
			fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", p.PublicKey, p.Address)
		}
	}
	return b.String()
}

type PeerStatus struct {
	Endpoint  string `json:"endpoint"`
	Handshake int64  `json:"handshake"`
	Received  uint64 `json:"received"`
	Sent      uint64 `json:"sent"`
}

// parseWGDump liest "wg show wg0 dump". Die erste Zeile enthält den privaten Schlüssel und wird übersprungen.
func parseWGDump(s string) map[string]PeerStatus {
	out := map[string]PeerStatus{}
	for i, l := range strings.Split(s, "\n") {
		f := strings.Split(l, "\t")
		if i == 0 || len(f) < 7 {
			continue
		}
		hs, _ := strconv.ParseInt(f[4], 10, 64)
		rx, _ := strconv.ParseUint(f[5], 10, 64)
		tx, _ := strconv.ParseUint(f[6], 10, 64)
		if f[2] == "(none)" {
			f[2] = ""
		}
		out[f[0]] = PeerStatus{f[2], hs, rx, tx}
	}
	return out
}
