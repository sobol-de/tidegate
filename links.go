package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Link legt fest, wie eine Netzwerkkarte zu ihrer Adresse kommt. Karten ohne Eintrag
// verwaltet weiter das Betriebssystem.
type Link struct {
	Interface string   `json:"interface"`
	Mode      string   `json:"mode"`    // dhcp, static, pppoe
	Address   string   `json:"address"` // z. B. 203.0.113.10/29, nur bei static
	Gateway   string   `json:"gateway"`
	User      string   `json:"user"` // nur bei pppoe
	Password  string   `json:"password"`
	VLAN      int      `json:"vlan"` // 0: keins
	MTU       int      `json:"mtu"`  // 0: passend zur Zugangsart
	DNS       []string `json:"dns"`  // leer: vom Anbieter
}

const (
	linkProto = "88" // Kennung der Standardrouten aus Link, getrennt von SD-WAN
	pppoeMTU  = 1492
)

// Laufzeitdaten liegen neben dem Socket des Kerns, dnsmasq muss resolv.conf lesen können.
var (
	linkRun    = "/run/tidegate/links"
	linkResolv = linkRun + "/resolv.conf"
)

// base ist die Karte, auf der die Verbindung läuft, bei Bedarf mit VLAN.
func (k Link) base() string {
	if k.VLAN > 0 {
		return VLAN{Parent: k.Interface, ID: k.VLAN}.Name()
	}
	return k.Interface
}

// pppName hängt nur an der Karte. Zählte man durch, bekäme ein Anschluss beim Löschen eines
// anderen dessen Namen und für einen Moment auch dessen Regeln.
func pppName(iface string) string {
	h := fnv.New32a()
	h.Write([]byte(iface))
	return fmt.Sprintf("ppp%d", 100+h.Sum32()%900)
}

// linkDevs nennt zu jeder Karte die Schnittstelle, über die der Verkehr wirklich läuft.
func (c *Config) linkDevs() map[string]string {
	out := map[string]string{}
	for _, k := range c.Links {
		out[k.Interface] = k.base()
		if k.Mode == "pppoe" {
			out[k.Interface] = pppName(k.Interface)
		}
	}
	return out
}

// effective übersetzt die Kartennamen für Regeln und SD-WAN. In der Konfiguration steht
// immer die Karte, denn ppp0 gibt es erst, wenn die Einwahl steht.
func (c *Config) effective() *Config {
	devs := c.linkDevs()
	if len(devs) == 0 {
		return c
	}
	real := func(i string) string {
		if d, ok := devs[i]; ok {
			return d
		}
		return i
	}
	d := *c
	d.Zones = slices.Clone(c.Zones)
	for i, z := range d.Zones {
		d.Zones[i].Interfaces = slices.Clone(z.Interfaces)
		for _, n := range z.Interfaces {
			if real(n) != n {
				d.Zones[i].Interfaces = append(d.Zones[i].Interfaces, real(n))
			}
		}
	}
	d.SDWAN.Uplinks, d.SDWAN.Policies = slices.Clone(c.SDWAN.Uplinks), slices.Clone(c.SDWAN.Policies)
	for i := range d.SDWAN.Uplinks {
		d.SDWAN.Uplinks[i].Interface = real(d.SDWAN.Uplinks[i].Interface)
	}
	for i := range d.SDWAN.Policies {
		d.SDWAN.Policies[i].Uplink = real(d.SDWAN.Policies[i].Uplink)
	}
	return &d
}

// linkVLANs sind die VLANs der Anschlüsse. Ihre Adresse setzt syncLinks.
func (c *Config) linkVLANs() (out []VLAN) {
	for _, k := range c.Links {
		if k.VLAN > 0 {
			out = append(out, VLAN{Parent: k.Interface, ID: k.VLAN, link: true})
		}
	}
	return
}

// outerLinks sagt, ob Tidegate mindestens einen Internetanschluss selbst aufbaut.
func (c *Config) outerLinks() bool {
	for _, z := range c.Zones {
		for _, k := range c.Links {
			if z.Masquerade && slices.Contains(z.Interfaces, k.Interface) {
				return true
			}
		}
	}
	return false
}

// credential lässt nur druckbare ASCII-Zeichen zu, damit nichts in die Datei von pppd rutscht.
func credential(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for _, r := range s {
		if r < ' ' || r > '~' {
			return false
		}
	}
	return true
}

func (c *Config) validateLinks() error {
	zone, own, devs := map[string]Zone{}, map[string]bool{}, map[string]bool{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			zone[i] = z
			devs[i] = true
		}
	}
	for _, v := range c.VLANs {
		own[v.Name()] = true
		devs[v.Name()] = true
	}
	seen := map[string]bool{}
	for _, k := range c.Links {
		fail := func(f string, a ...any) error {
			return fmt.Errorf("Anschluss %q: "+f, append([]any{k.Interface}, a...)...)
		}
		z, ok := zone[k.Interface]
		if !ok || seen[k.Interface] {
			return fail("gehört zu keiner Zone oder ist doppelt")
		}
		seen[k.Interface] = true
		if tunnel[k.Interface] || own[k.Interface] {
			return fail("Tunnel und VLANs haben ihre Adresse an anderer Stelle")
		}
		if !z.Masquerade && (k.Mode != "static" || k.Gateway != "" || k.VLAN != 0 || len(k.DNS) > 0) {
			return fail("In inneren Netzen geht nur eine feste Adresse, ohne Gateway, VLAN und DNS-Server")
		}
		if k.VLAN < 0 || k.VLAN > 4094 {
			return fail("Die VLAN-ID muss zwischen 1 und 4094 liegen")
		}
		if k.VLAN > 0 && (devs[k.base()] || !reIface.MatchString(k.base())) {
			return fail("Das VLAN %s gibt es schon oder der Name ist zu lang", k.base())
		}
		most := 9000
		if k.Mode == "pppoe" {
			most = pppoeMTU
		}
		if k.MTU != 0 && (k.MTU < 576 || k.MTU > most) {
			return fail("Die MTU muss zwischen 576 und %d liegen", most)
		}
		for _, d := range k.DNS {
			if a, err := netip.ParseAddr(d); err != nil || a.Zone() != "" {
				return fail("DNS-Server %q ist keine IP-Adresse", d)
			}
		}
		if len(k.DNS) > 3 {
			return fail("Mehr als drei DNS-Server nutzt das System nicht")
		}
		if k.Mode != "static" && (k.Address != "" || k.Gateway != "") || k.Mode != "pppoe" && (k.User != "" || k.Password != "") {
			return fail("Angaben passen nicht zur Zugangsart")
		}
		switch k.Mode {
		case "dhcp":
		case "pppoe":
			if !credential(k.User) || !credential(k.Password) {
				return fail("Benutzername und Passwort fehlen oder enthalten ungültige Zeichen")
			}
		case "static":
			p, err := netip.ParsePrefix(k.Address)
			if err != nil || !p.Addr().Is4() || !p.Addr().IsGlobalUnicast() || p.Bits() < 8 || p.Bits() < 31 && (p.Addr() == p.Masked().Addr() || p.Addr() == lastAddr(p)) {
				return fail("Die Adresse muss wie 203.0.113.10/24 aussehen")
			}
			if z.Masquerade {
				g, err := ipv4(k.Gateway)
				if err != nil {
					return fail("Gateway %w", err)
				}
				if g == p.Addr() || !g.IsGlobalUnicast() {
					return fail("Das Gateway ist der Router des Anbieters, nicht die eigene Adresse")
				}
				if len(k.DNS) == 0 && len(c.DNS.Upstreams) == 0 {
					return fail("Bei fester Adresse fehlt ein DNS-Server")
				}
			}
		default:
			return fail("unbekannte Zugangsart %q", k.Mode)
		}
	}
	// Die Schnittstelle, über die der Verkehr wirklich läuft, darf nirgends sonst vorkommen.
	for _, u := range c.SDWAN.Uplinks {
		devs[u.Interface] = true
	}
	real := c.linkDevs()
	for _, k := range c.Links {
		d := real[k.Interface]
		if d != k.Interface && devs[d] {
			return fmt.Errorf("Anschluss %q: Die Schnittstelle %s entsteht dabei von selbst und darf in keiner anderen Zone und keinem anderen Anschluss stehen", k.Interface, d)
		}
		devs[d] = true
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

// checkLinks sucht vor dem Anwenden Netze, die sich mit einer anderen Karte überschneiden,
// und trägt die neuen Adressen für die weiteren Prüfungen ein.
func (c *Config) checkLinks(addrs map[string][]netip.Prefix) error {
	devs := c.linkDevs()
	for _, k := range c.Links {
		if k.Mode != "static" { // Die alte Adresse gilt bald nicht mehr.
			delete(addrs, k.Interface)
			delete(addrs, devs[k.Interface])
			continue
		}
		delete(addrs, k.Interface)
		addrs[devs[k.Interface]] = []netip.Prefix{netip.MustParsePrefix(k.Address)}
	}
	for _, k := range c.Links {
		if k.Mode != "static" {
			continue
		}
		p := netip.MustParsePrefix(k.Address)
		if o, q := overlap(devs[k.Interface], p, addrs); o != "" {
			return fmt.Errorf("Anschluss %q: Das Netz %s überschneidet sich mit %s (%s)", k.Interface, p.Masked(), o, q.Masked())
		}
	}
	return nil
}

func overlap(dev string, p netip.Prefix, addrs map[string][]netip.Prefix) (string, netip.Prefix) {
	for o, l := range addrs {
		for _, q := range l {
			if o != dev && o != "lo" && q.Overlaps(p) {
				return o, q
			}
		}
	}
	return "", netip.Prefix{}
}

// pppConf erzeugt die Optionen für pppd. Das Passwort steht nur in dieser Datei (0600),
// nicht auf der Befehlszeile.
func (k Link) pppConf(dev, self, lease string) string {
	q := func(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }
	mtu := k.MTU
	if mtu == 0 {
		mtu = pppoeMTU
	}
	return fmt.Sprintf(`nodetach
logfd 2
plugin pppoe.so
nic-%s
unit %s
noauth
noipdefault
nodefaultroute
usepeerdns
persist
maxfail 0
holdoff 5
mtu %d
mru %d
noaccomp
nopcomp
novj
noccp
noipv6
lcp-echo-interval 10
lcp-echo-failure 3
hide-password
ip-up-script %s
ip-down-script /bin/true
set TIDEGATE_LINK=%s
user %s
password %s
`, k.base(), strings.TrimPrefix(dev, "ppp"), mtu, mtu, self, lease, q(k.User), q(k.Password))
}

// lease ist das, was Anbieter oder DHCP-Server zugeteilt haben.
type lease struct {
	Event   string `json:"event"`
	Address string `json:"address"`
	Bits    string `json:"bits"`
	Gateway string `json:"gateway"`
	DNS     string `json:"dns"`
}

// linkHook läuft als Skript von pppd und udhcpc und schreibt nur auf, was zugeteilt wurde.
func linkHook(path string) error {
	l := lease{Event: "bound", Address: os.Getenv("IPLOCAL"), Bits: "32", Gateway: os.Getenv("IPREMOTE"), DNS: os.Getenv("DNS1") + " " + os.Getenv("DNS2")}
	if l.Address == "" { // udhcpc nennt das Ereignis als erstes Argument
		if len(os.Args) < 2 {
			return errors.New("ohne Ereignis aufgerufen")
		}
		l = lease{Event: os.Args[1]}
		if l.Event == "bound" || l.Event == "renew" {
			l = lease{"bound", os.Getenv("ip"), os.Getenv("mask"), os.Getenv("router"), os.Getenv("dns")}
		}
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}

// parse prüft die Angaben von außen, bevor sie auf eine Karte kommen.
func (l lease) parse() (addr netip.Prefix, gw netip.Addr, dns []string, err error) {
	a, err := ipv4(l.Address)
	bits, e := strconv.Atoi(l.Bits)
	if err != nil || e != nil || bits < 1 || bits > 32 || !a.IsGlobalUnicast() {
		return addr, gw, nil, errors.New("Der Anbieter hat keine brauchbare Adresse geschickt")
	}
	addr = netip.PrefixFrom(a, bits)
	if f := strings.Fields(l.Gateway); len(f) > 0 {
		if g, err := ipv4(f[0]); err == nil && g.IsGlobalUnicast() && g != a {
			gw = g
		}
	}
	for _, d := range strings.Fields(l.DNS) {
		if x, err := netip.ParseAddr(d); err == nil && x.Zone() == "" && !x.IsUnspecified() && !x.IsLoopback() && !slices.Contains(dns, d) && len(dns) < 3 {
			dns = append(dns, d)
		}
	}
	return
}

// LinkStatus beschreibt einen Anschluss für die Oberfläche.
type LinkStatus struct {
	Interface string   `json:"interface"`
	Device    string   `json:"device"`
	Mode      string   `json:"mode"`
	Up        bool     `json:"up"`
	Address   string   `json:"address"`
	Gateway   string   `json:"gateway"`
	DNS       []string `json:"dns"`
	Since     int64    `json:"since"`
	Error     string   `json:"error"`
}

type link struct {
	cfg     Link
	outer   bool
	metric  string
	proc    child
	st      LinkStatus
	checked time.Time
	applied string
	started bool
	held    bool // das Betriebssystem hat die Karte noch nicht abgegeben
	refused bool // zugeteiltes Netz überschneidet sich mit einem eigenen
}

func (k *link) leaseFile() string { return filepath.Join(linkRun, k.cfg.Interface+".lease") }

type links struct {
	mu      sync.Mutex
	list    []*link
	taken   string       // zuletzt gelungene Übergabe, leer: seit dem Start unbekannt
	owed    func() error // Übergabe, die noch nachzuholen ist
	tried   time.Time
	resolv  string
	ticking bool
	audit   func(user, event string)
	changed func()
}

func (l *links) status() []LinkStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []LinkStatus{}
	for _, k := range l.list {
		out = append(out, k.st)
	}
	return out
}

// online heißt: Mindestens ein eigener Internetanschluss steht.
func (l *links) online() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.list, func(k *link) bool { return k.outer && k.st.Up })
}

func (l *links) sync(c *Config) error {
	if os.Getenv("TIDEGATE_CONTAINER") != "" {
		if len(c.Links) > 0 {
			return errors.New("im Container verwaltet Docker die Netzwerkkarten")
		}
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	devs, names := c.linkDevs(), []string{}
	outer := map[string]bool{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			outer[i] = z.Masquerade
		}
	}
	for _, k := range c.Links {
		names = append(names, k.Interface)
	}
	slices.Sort(names)
	if len(c.Links) > 0 {
		if err := os.MkdirAll(linkRun, 0o755); err != nil {
			return err
		}
		os.Chmod(linkRun, 0o755)
	}
	want := make([]*link, len(c.Links))
	for n, k := range c.Links {
		want[n] = &link{cfg: k, outer: outer[k.Interface], metric: strconv.Itoa(20 + n), st: LinkStatus{Interface: k.Interface, Device: devs[k.Interface], Mode: k.Mode, DNS: []string{}}}
	}
	same := func(a, b *link) bool {
		x, _ := json.Marshal(a.cfg)
		y, _ := json.Marshal(b.cfg)
		return string(x) == string(y) && a.st.Device == b.st.Device && a.outer == b.outer && a.metric == b.metric
	}
	has := func(l []*link, k *link) bool { return slices.ContainsFunc(l, func(o *link) bool { return same(o, k) }) }
	var keep []*link
	for _, o := range l.list {
		if has(want, o) {
			keep = append(keep, o)
		} else {
			o.stop()
		}
	}
	l.list = keep
	// Erst jetzt gehören die Karten Tidegate, beziehungsweise wieder dem Betriebssystem.
	var errs []error
	dns := c.outerLinks()
	l.owed = nil
	if key := fmt.Sprint(names, dns); l.taken != key {
		l.taken = ""
		l.owed = func() error {
			err := takeOver(names, dns)
			if err == nil {
				l.taken = key
			}
			return err
		}
		l.tried = time.Now()
		if err := l.owed(); err != nil {
			errs = append(errs, err)
		} else {
			l.owed = nil
		}
	}
	for _, k := range want {
		if has(keep, k) {
			continue
		}
		if l.owed != nil { // Sonst verwalten zwei Programme dieselbe Karte.
			k.held = true
			k.st.Error = "Das Betriebssystem hat die Karte noch nicht abgegeben"
		} else if err := k.start(); err != nil {
			errs = append(errs, fmt.Errorf("Anschluss %s: %w", k.cfg.Interface, err))
		}
		l.list = append(l.list, k)
	}
	slices.SortFunc(l.list, func(a, b *link) int { return strings.Compare(a.metric, b.metric) })
	l.tick()
	if !l.ticking && (len(l.list) > 0 || l.owed != nil) {
		l.ticking = true
		go func() {
			for range time.Tick(time.Second) {
				l.mu.Lock()
				l.tick()
				l.mu.Unlock()
			}
		}()
	}
	return errors.Join(errs...)
}

func (k *link) start() error {
	if k.held { // gilt für jeden Weg hierher, auch für „Neu verbinden“
		return errors.New("das Betriebssystem hat die Karte noch nicht abgegeben")
	}
	k.checked = time.Now()
	err := k.launch()
	k.started = err == nil
	return err
}

func (k *link) launch() error {
	base := k.cfg.base()
	mtu := k.cfg.MTU
	if mtu == 0 || k.cfg.Mode == "pppoe" {
		mtu = 1500
	}
	if k.cfg.VLAN > 0 { // Die Karte darunter braucht mindestens dieselbe Größe.
		if _, err := run("", "ip", "link", "set", k.cfg.Interface, "up"); err != nil {
			return err
		}
	}
	if _, err := run("", "ip", "link", "set", base, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	if base != k.cfg.Interface || k.cfg.Mode == "pppoe" {
		if err := setAddr(k.cfg.Interface, ""); err != nil {
			return err
		}
	}
	os.Remove(k.leaseFile())
	self, err := os.Executable()
	if err != nil {
		return err
	}
	switch k.cfg.Mode {
	case "static":
		return nil // setzt tick
	case "dhcp":
		k.proc = child{name: "DHCP-Client", bin: "env", args: func(string) []string {
			return []string{"TIDEGATE_LINK=" + k.leaseFile(), "udhcpc", "-f", "-i", base, "-s", self, "-t", "4", "-T", "3", "-A", "8"}
		}}
		return k.proc.sync(filepath.Join(linkRun, k.cfg.Interface+".conf"), "# DHCP auf "+base+"\n")
	}
	k.proc = child{name: "PPPoE", bin: "pppd", args: func(p string) []string { return []string{"file", p} }}
	return k.proc.sync(filepath.Join(linkRun, k.cfg.Interface+".conf"), k.cfg.pppConf(k.st.Device, self, k.leaseFile()))
}

// stop räumt alles weg, was dieser Anschluss gesetzt hat.
func (k *link) stop() {
	if k.held { // Die Karte gehörte nie Tidegate, hier ist nichts aufzuräumen.
		return
	}
	k.proc.sync("", "")
	os.Remove(k.leaseFile())
	os.Remove(filepath.Join(linkRun, k.cfg.Interface+".conf"))
	if k.cfg.Mode != "pppoe" { // pppNNN verschwindet mit pppd
		run("", "ip", "-4", "route", "del", "default", "dev", k.st.Device, "proto", linkProto)
		run("", "ip", "-4", "addr", "flush", "dev", k.st.Device)
	}
	run("", "ip", "link", "set", k.cfg.Interface, "mtu", "1500")
}

// tick gleicht jede Sekunde ab, was sein soll und was ist. Befehle laufen nur bei Abweichungen
// und alle 15 Sekunden zur Sicherheit.
func (l *links) tick() {
	if l.owed != nil && time.Since(l.tried) > 30*time.Second {
		if err := l.owed(); err != nil {
			log.Printf("Übergabe der Netzwerkkarten: %v", err)
		} else {
			l.owed = nil
			for _, k := range l.list {
				k.held = false
			}
		}
		l.tried = time.Now()
	}
	if len(l.list) == 0 {
		l.resolv = ""
		return
	}
	addrs := localAddrs()
	var dns []string
	for _, k := range l.list {
		was, addr := k.st.Up, k.st.Address
		k.check(addrs)
		if k.outer {
			for _, d := range k.st.DNS {
				if !slices.Contains(dns, d) {
					dns = append(dns, d)
				}
			}
		}
		if k.st.Up == was && k.st.Address == addr {
			continue
		}
		if k.outer {
			if k.st.Up {
				l.audit("system", "Internet über "+k.cfg.Interface+" verbunden, Adresse "+k.st.Address)
			} else {
				l.audit("system", "Internet über "+k.cfg.Interface+" getrennt")
			}
		}
		l.changed()
	}
	var b strings.Builder
	b.WriteString("# von Tidegate\n")
	for _, d := range dns {
		b.WriteString("nameserver " + d + "\n")
	}
	if b.String() != l.resolv {
		if err := writeMode(linkResolv, []byte(b.String()), 0o644); err != nil {
			log.Printf("DNS-Server nicht gespeichert: %v", err)
			return
		}
		l.resolv = b.String()
	}
}

func (k *link) check(addrs map[string][]netip.Prefix) {
	down := func(msg string) {
		k.st.Up, k.st.Address, k.st.Gateway, k.st.DNS, k.st.Since, k.st.Error = false, "", "", []string{}, 0, msg
	}
	if k.held {
		return
	}
	if !k.started { // zum Beispiel eine Karte, die beim Start noch fehlte
		if time.Since(k.checked) < 5*time.Second {
			return
		}
		if err := k.start(); err != nil {
			down(err.Error())
			return
		}
	}
	var addr netip.Prefix
	var gw netip.Addr
	dns := []string{}
	if k.cfg.Mode == "static" {
		addr = netip.MustParsePrefix(k.cfg.Address)
		gw, _ = netip.ParseAddr(k.cfg.Gateway)
	} else {
		var got lease
		b, err := os.ReadFile(k.leaseFile())
		if err == nil {
			err = json.Unmarshal(b, &got)
		}
		if err != nil || got.Event != "bound" {
			// Beim Start räumt udhcpc auf. Eine alte Adresse darf bleiben, bis die neue da ist.
			if k.applied != "" {
				k.withdraw()
			}
			down(k.trouble(got.Event))
			return
		}
		if addr, gw, dns, err = got.parse(); err != nil {
			k.withdraw()
			down(err.Error())
			return
		}
	}
	if len(k.cfg.DNS) > 0 {
		dns = k.cfg.DNS
	}
	if k.cfg.Mode != "static" {
		o, q := overlap(k.st.Device, addr, addrs)
		if o == "" && gw.IsValid() {
			o, q = overlap(k.st.Device, netip.PrefixFrom(gw, 32), addrs)
		}
		if o != "" {
			k.withdraw()
			k.refused = true
			down(fmt.Sprintf("Die Gegenstelle vergibt %s mit Gateway %s. Das überschneidet sich mit %s an %s und wird nicht benutzt. Ändere eines der beiden Netze", addr, gw, q, o))
			return
		}
		if k.refused { // Der Konflikt ist weg, also noch einmal von vorn
			k.refused = false
			k.stop()
			if err := k.start(); err != nil {
				down(err.Error())
				return
			}
			down("")
			return
		}
	}
	have := slices.ContainsFunc(addrs[k.st.Device], func(p netip.Prefix) bool { return p.Addr() == addr.Addr() })
	if k.cfg.Mode == "pppoe" && !have { // pppd setzt und entfernt die Adresse selbst
		k.applied = ""
		down(k.trouble(""))
		return
	}
	want := fmt.Sprint(addr, gw)
	if !have || k.applied != want || time.Since(k.checked) > 15*time.Second {
		if err := k.configure(addr, gw); err != nil {
			down(err.Error())
			return
		}
		k.applied, k.checked = want, time.Now()
	}
	if !carrier(k.cfg.Interface) {
		down("Kein Kabel oder das Gerät am anderen Ende ist aus")
		return
	}
	g := ""
	if gw.IsValid() {
		g = gw.String()
	} else if k.outer {
		k.st.Error = "Der Anbieter hat kein Gateway genannt"
	}
	if !k.st.Up || k.st.Address != addr.String() {
		k.st.Since = time.Now().Unix()
	}
	k.st.Up, k.st.Address, k.st.Gateway, k.st.DNS = true, addr.String(), g, dns
	if g != "" || !k.outer {
		k.st.Error = ""
	}
}

// withdraw nimmt Adresse und Routen wirklich vom Gerät, nicht nur aus der Anzeige.
// Bleibt doch etwas hängen, wird die Karte abgeschaltet.
func (k *link) withdraw() {
	k.applied = ""
	dev := k.st.Device
	if _, err := os.Stat("/sys/class/net/" + dev); err != nil {
		return
	}
	run("", "ip", "-4", "route", "flush", "dev", dev, "proto", linkProto)
	_, err := run("", "ip", "-4", "addr", "flush", "dev", dev)
	if left := slices.ContainsFunc(localAddrs()[dev], func(p netip.Prefix) bool { return p.Addr().Is4() }); err != nil || left {
		log.Printf("Anschluss %s: Adresse ließ sich nicht entfernen, %s wird abgeschaltet: %v", k.cfg.Interface, dev, err)
		k.proc.sync("", "")
		if _, err := run("", "ip", "link", "set", dev, "down"); err != nil {
			log.Printf("Anschluss %s: %v", k.cfg.Interface, err)
		}
		k.started, k.checked = false, time.Now()
	}
}

func carrier(dev string) bool {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/carrier")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// configure setzt Adresse und Standardroute und entfernt Reste des Betriebssystems.
func (k *link) configure(addr netip.Prefix, gw netip.Addr) error {
	dev := k.st.Device
	if k.cfg.Mode != "pppoe" {
		if err := setAddr(dev, addr.String()); err != nil {
			return err
		}
		if _, err := run("", "ip", "link", "set", dev, "up"); err != nil {
			return err
		}
	}
	out, err := run("", "ip", "-N", "-4", "route", "show", "default", "dev", dev)
	if err != nil {
		return err
	}
	want := ""
	if gw.IsValid() {
		want = "default via " + gw.String() + " "
	}
	ok := false
	for _, r := range strings.Split(strings.TrimSpace(out), "\n") {
		if r == "" || strings.Contains(r, "proto "+ownProto+" ") { // gehört SD-WAN
			continue
		}
		if want != "" && strings.HasPrefix(r, want) && strings.Contains(r, "proto "+linkProto+" ") {
			ok = true
			continue
		}
		f := strings.Fields(strings.NewReplacer(" onlink", "", " linkdown", "").Replace(r))
		run("", "ip", append(append([]string{"-4", "route", "del"}, f...), "dev", dev)...)
	}
	if want == "" || ok {
		return nil
	}
	_, err = run("", "ip", "-4", "route", "replace", "default", "via", gw.String(), "dev", dev, "onlink", "proto", linkProto, "metric", k.metric)
	return err
}

var reAuthFail = regexp.MustCompile(`(?i)(PAP|CHAP|EAP) authentication failed|authentication failure`)

// trouble übersetzt die häufigsten Fehler. Entscheidend ist die letzte Meldung.
func (k *link) trouble(event string) string {
	if !carrier(k.cfg.Interface) {
		return "Kein Kabel oder das Gerät am anderen Ende ist aus"
	}
	if k.cfg.Mode == "dhcp" {
		if event == "leasefail" {
			return "Es antwortet kein DHCP-Server"
		}
		return ""
	}
	lines := strings.Split(k.proc.output(), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		s := lines[i]
		switch {
		case reAuthFail.MatchString(s):
			return "Der Anbieter lehnt die Anmeldung ab. Benutzername oder Passwort stimmen nicht"
		case strings.Contains(s, "PADO") || strings.Contains(s, "Unable to complete PPPoE Discovery"):
			return "Es antwortet kein Anbieter. Prüfe Modem, Kabel und VLAN-ID"
		case strings.Contains(s, "PADS"):
			return "Der Anbieter nimmt gerade keine Verbindung an"
		case strings.Contains(s, "local  IP address"):
			return ""
		}
	}
	return ""
}

// reconnect baut einen Anschluss neu auf.
func (l *links) reconnect(name string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range l.list {
		if k.cfg.Interface == name && k.cfg.Mode != "static" {
			if k.held {
				return errors.New("das Betriebssystem hat die Karte noch nicht abgegeben")
			}
			k.stop()
			k.applied = ""
			k.check(localAddrs())
			return k.start()
		}
	}
	return errors.New("diesen Anschluss gibt es nicht oder er hat eine feste Adresse")
}
