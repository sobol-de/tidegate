package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SD-WAN: mehrere Internetanschlüsse überwachen, umschalten und Verkehr gezielt lenken.
//
// Jeder Anschluss hat eine Markierung und eine Routing-Tabelle. Eine Verbindung merkt
// sich ihren Anschluss (ct mark) und bleibt dort, bis er ausfällt. Fällt er aus, werden
// seine Tabelle geleert und seine Verbindungen verworfen, damit sie sich neu aufbauen.
type SDWAN struct {
	Enabled  bool     `json:"enabled"`
	Mode     string   `json:"mode"`   // failover, balance
	Checks   []string `json:"checks"` // Testadressen im Internet
	Uplinks  []Uplink `json:"uplinks"`
	Policies []Policy `json:"policies"`
}

type Uplink struct {
	Name      string `json:"name"`
	Interface string `json:"interface"`
	Gateway   string `json:"gateway"` // leer: vom System (DHCP)
	Weight    int    `json:"weight"`
}

type Policy struct {
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	Name        string `json:"name"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Ports       string `json:"ports"`
	Uplink      string `json:"uplink"` // Schnittstelle oder best
}

const (
	markMask  = 0xff00
	markBest  = 0x0f00
	tableUp   = 100 // + Nummer: nur gefüllt, solange der Anschluss funktioniert
	tableBest = 199
	tableTest = 200 // + Nummer: immer gefüllt, für die Prüfung
	prefTest  = 9000
	prefMain  = 9999
	prefMark  = 10000
)

func upMark(i int) int { return (i + 1) << 8 }

func (s SDWAN) checks() []string {
	if len(s.Checks) == 0 {
		return []string{"1.1.1.1", "9.9.9.9"}
	}
	return s.Checks
}

func (c *Config) validateSDWAN() error {
	s := c.SDWAN
	if !s.Enabled && len(s.Uplinks) == 0 {
		return nil
	}
	if s.Mode != "failover" && s.Mode != "balance" {
		return errors.New("SD-WAN: unbekannte Betriebsart")
	}
	if len(s.Uplinks) == 0 || len(s.Uplinks) > 8 {
		return errors.New("SD-WAN braucht einen bis acht Internetanschlüsse")
	}
	masq := map[string]bool{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			masq[i] = z.Masquerade
		}
	}
	ups := map[string]bool{"best": true}
	for _, u := range s.Uplinks {
		if ups[u.Interface] {
			return fmt.Errorf("SD-WAN: %q ist doppelt", u.Interface)
		}
		if !masq[u.Interface] {
			return fmt.Errorf("SD-WAN: %q muss in einer Zone mit NAT nach außen sein", u.Interface)
		}
		ups[u.Interface] = true
		if u.Gateway != "" {
			if _, err := ipv4(u.Gateway); err != nil {
				return fmt.Errorf("SD-WAN %s: Gateway %w", u.Interface, err)
			}
		}
		if u.Weight < 1 || u.Weight > 100 {
			return fmt.Errorf("SD-WAN %s: Das Gewicht muss zwischen 1 und 100 liegen", u.Interface)
		}
	}
	for _, x := range s.Checks {
		if _, err := ipv4(x); err != nil {
			return fmt.Errorf("SD-WAN: Testadresse %w", err)
		}
	}
	ids := map[string]bool{}
	for _, p := range s.Policies {
		fail := func(err error) error { return fmt.Errorf("SD-WAN-Regel %q: %w", p.Name, err) }
		if !reID.MatchString(p.ID) || ids[p.ID] {
			return fail(errors.New("ID ungültig oder doppelt"))
		}
		ids[p.ID] = true
		if !ups[p.Uplink] {
			return fail(fmt.Errorf("unbekannter Anschluss %q", p.Uplink))
		}
		if _, ok := protoMatch[p.Protocol]; !ok {
			return fail(fmt.Errorf("unbekanntes Protokoll %q", p.Protocol))
		}
		if strings.TrimSpace(p.Ports) != "" && (p.Protocol == "any" || p.Protocol == "icmp") {
			return fail(errors.New("Ports gehen nur mit TCP oder UDP"))
		}
		if _, err := parsePorts(p.Ports); err != nil {
			return fail(err)
		}
		if _, err := c.families(p.Source, p.Destination); err != nil {
			return fail(err)
		}
	}
	return nil
}

func (c *Config) sdwanChains() (string, error) {
	s := c.SDWAN
	if !s.Enabled {
		return "", nil
	}
	var in, pol, post strings.Builder
	var names []string
	mark := map[string]int{"best": markBest}
	for i, u := range s.Uplinks {
		names = append(names, u.Interface)
		mark[u.Interface] = upMark(i)
		fmt.Fprintf(&in, "\t\tiifname \"%s\" ct state new ct mark set %#x\n", u.Interface, upMark(i))
		fmt.Fprintf(&post, "\t\toifname \"%s\" ct state new ct mark set %#x\n", u.Interface, upMark(i))
	}
	for _, p := range s.Policies {
		if !p.Enabled {
			continue
		}
		fams, err := c.families(p.Source, p.Destination)
		if err != nil {
			return "", err
		}
		ports, err := parsePorts(p.Ports)
		if err != nil {
			return "", err
		}
		m := protoMatch[p.Protocol]
		if ports != nil {
			m += "th dport " + portset(ports) + " "
		}
		for _, f := range fams {
			fmt.Fprintf(&pol, "\t\t%s%smeta mark set %#x accept\n", f, m, mark[p.Uplink])
		}
	}
	return "\tchain sdwan_in {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n" + in.String() +
		"\t\tiifname " + ifset(names) + " accept\n\t\tct mark != 0 meta mark set ct mark accept\n\t\tct state != new accept\n" + pol.String() +
		"\t}\n\tchain sdwan_local {\n\t\ttype route hook output priority mangle; policy accept;\n\t\tct mark != 0 meta mark set ct mark\n\t}\n" +
		"\tchain sdwan_out {\n\t\ttype filter hook postrouting priority mangle; policy accept;\n" + post.String() + "\t}\n", nil
}

type UplinkStatus struct {
	Interface string  `json:"interface"`
	Up        bool    `json:"up"`
	Active    bool    `json:"active"` // trägt gerade die Standardroute
	Best      bool    `json:"best"`
	Gateway   string  `json:"gateway"`
	Latency   float64 `json:"latency"` // Millisekunden
	Loss      int     `json:"loss"`    // Prozent der letzten Prüfungen
	fails     int
	oks       int
	history   []bool
	ip        netip.Addr
}

type sdwan struct {
	mu    sync.Mutex
	cfg   SDWAN
	key   string
	st    []UplinkStatus
	best  int
	have  map[string]string // zuletzt gesetzte Routen
	stop  chan struct{}
	audit func(user, event string)
}

func (s *sdwan) status() []UplinkStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]UplinkStatus{}, s.st...)
}

// forget lässt alle Routen neu setzen, nachdem ein Anschluss weg war: Der Kernel hat sie dann verworfen.
func (s *sdwan) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.have = map[string]string{}
}

func (s *sdwan) sync(cfg SDWAN) error {
	j, _ := json.Marshal(cfg)
	s.mu.Lock()
	defer s.mu.Unlock()
	if string(j) == s.key {
		return nil
	}
	if s.stop != nil {
		close(s.stop)
		s.stop = nil
	}
	s.key = ""
	if err := sdwanClear(); err != nil {
		return err
	}
	s.cfg, s.st, s.best, s.have = cfg, nil, -1, map[string]string{}
	if !cfg.Enabled {
		s.key = string(j)
		return nil
	}
	rules := [][]string{{"pref", strconv.Itoa(prefMain), "lookup", "main", "suppress_prefixlength", "0"},
		{"pref", strconv.Itoa(prefMark + 15), "fwmark", fmt.Sprintf("%#x/%#x", markBest, markMask), "lookup", strconv.Itoa(tableBest)}}
	for i, u := range cfg.Uplinks {
		s.st = append(s.st, UplinkStatus{Interface: u.Interface, Up: true})
		rules = append(rules,
			[]string{"pref", strconv.Itoa(prefTest + i), "oif", u.Interface, "lookup", strconv.Itoa(tableTest + i)},
			[]string{"pref", strconv.Itoa(prefMark + i), "fwmark", fmt.Sprintf("%#x/%#x", upMark(i), markMask), "lookup", strconv.Itoa(tableUp + i)})
	}
	for _, r := range rules {
		if _, err := run("", "ip", append([]string{"-4", "rule", "add"}, r...)...); err != nil {
			sdwanClear()
			return fmt.Errorf("SD-WAN: %w", err)
		}
	}
	if cfg.Mode == "balance" {
		// nach Verbindungen verteilen, nicht nur nach Adressen
		sysctl("ipv4/fib_multipath_hash_policy", "1")
	}
	for i := range s.st {
		s.refresh(i)
	}
	s.routes()
	s.key = string(j)
	s.stop = make(chan struct{})
	go s.loop(s.stop, cfg)
	return nil
}

var reRulePref = regexp.MustCompile(`(?m)^(\d+):`)

// sdwanClear entfernt alles, was SD-WAN je angelegt hat, auch nach einem Absturz.
func sdwanClear() error {
	r, err := run("", "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	for _, m := range reRulePref.FindAllStringSubmatch(r, -1) {
		n, _ := strconv.Atoi(m[1])
		if n >= prefTest && n < prefTest+16 || n >= prefMain && n < prefMark+16 {
			if _, err := run("", "ip", "-4", "rule", "del", "pref", m[1]); err != nil {
				return err
			}
			if n >= prefTest && n < prefTest+16 {
				run("", "ip", "-4", "route", "flush", "table", strconv.Itoa(tableTest+n-prefTest))
				run("", "ip", "-4", "route", "flush", "table", strconv.Itoa(tableUp+n-prefTest))
			}
		}
	}
	run("", "ip", "-4", "route", "flush", "table", strconv.Itoa(tableBest))
	run("", "ip", "-4", "route", "del", "default", "proto", ownProto, "metric", "5")
	return nil
}

var reVia = regexp.MustCompile(`via ([0-9.]+)`)

// refresh liest Gateway und Adresse eines Anschlusses, beides kann sich per DHCP ändern.
func (s *sdwan) refresh(i int) {
	u, st := s.cfg.Uplinks[i], &s.st[i]
	gw := u.Gateway
	if gw == "" {
		out, _ := run("", "ip", "-N", "-4", "route", "show", "default", "dev", u.Interface) // -N: sonst steht da isis statt 187
		for _, l := range strings.Split(out, "\n") {
			if m := reVia.FindStringSubmatch(l); m != nil && !strings.Contains(l, "proto "+ownProto) {
				gw = m[1]
				break
			}
		}
	}
	if a := localAddrs()[u.Interface]; len(a) > 0 {
		if st.ip.IsValid() && st.ip != a[0].Addr() {
			dropFlows(st.ip)
		}
		st.ip = a[0].Addr()
	} else {
		gw = ""
	}
	st.Gateway = gw
	s.set(tableTest+i, i, gw != "")
}

func (s *sdwan) set(table, i int, on bool) {
	t, want := strconv.Itoa(table), ""
	if on {
		want = "via " + s.st[i].Gateway + " dev " + s.st[i].Interface
	}
	s.route(t, want, "table", t)
}

func (s *sdwan) route(key, want string, where ...string) {
	if old, ok := s.have[key]; ok && old == want {
		return
	}
	var err error
	if want == "" {
		run("", "ip", append([]string{"-4", "route", "del", "default"}, where...)...)
	} else {
		a := append([]string{"-4", "route", "replace", "default"}, where...)
		_, err = run("", "ip", append(a, strings.Fields(want)...)...)
	}
	if err == nil {
		s.have[key] = want
	} else {
		delete(s.have, key) // nächste Runde erneut versuchen
	}
}

// routes setzt Standardroute und Tabellen passend zum Zustand der Anschlüsse.
func (s *sdwan) routes() {
	var use []int
	for i, u := range s.st {
		ok := u.Up && u.Gateway != ""
		s.set(tableUp+i, i, ok)
		if ok {
			use = append(use, i)
		}
	}
	if len(use) == 0 { // alles ausgefallen: beim ersten Anschluss mit Gateway bleiben
		for i, u := range s.st {
			if u.Gateway != "" {
				use = []int{i}
				break
			}
		}
	}
	main := ""
	if s.cfg.Mode != "balance" && len(use) > 0 {
		use = use[:1]
	}
	for _, i := range use {
		hop := "via " + s.st[i].Gateway + " dev " + s.st[i].Interface
		if len(use) == 1 {
			main = hop
		} else {
			main += fmt.Sprintf(" nexthop %s weight %d", hop, s.cfg.Uplinks[i].Weight)
		}
	}
	s.route("main", strings.TrimSpace(main), "proto", ownProto, "metric", "5")
	// Bester Anschluss: erst bei deutlichem Vorsprung wechseln, sonst flattert es.
	b := s.best
	if b >= 0 && (!s.st[b].Up || s.st[b].Gateway == "") {
		b = -1
	}
	for i, u := range s.st {
		if u.Up && u.Gateway != "" && u.Latency > 0 && (b < 0 || s.score(i) < s.score(b)*0.8-2) {
			b = i
		}
	}
	s.best = b
	if b >= 0 {
		s.set(tableBest, b, true)
	} else {
		s.route(strconv.Itoa(tableBest), "", "table", strconv.Itoa(tableBest))
	}
	for i := range s.st {
		s.st[i].Active, s.st[i].Best = false, i == b
	}
	for _, i := range use {
		s.st[i].Active = true
	}
}

// score bewertet einen Anschluss, Paketverlust wiegt schwer.
func (s *sdwan) score(i int) float64 { return s.st[i].Latency + 10*float64(s.st[i].Loss) }

func dropFlows(ip netip.Addr) {
	run("", "conntrack", "-D", "-f", "ipv4", "--reply-dst", ip.String())
}

var rePing = regexp.MustCompile(`time[=<]([0-9.]+) ms`)

func probe(dev string, hosts []string, round int) (float64, bool) {
	for i := range hosts {
		out, err := run("", "ping", "-n", "-c", "1", "-W", "1", "-I", dev, hosts[(round+i)%len(hosts)])
		if m := rePing.FindStringSubmatch(out); err == nil && m != nil {
			ms, _ := strconv.ParseFloat(m[1], 64)
			return ms, true
		}
	}
	return 0, false
}

func (s *sdwan) loop(stop chan struct{}, cfg SDWAN) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for round := 0; ; round++ {
		res := make([]struct {
			ms float64
			ok bool
		}, len(cfg.Uplinks))
		var wg sync.WaitGroup
		for i, u := range cfg.Uplinks {
			wg.Go(func() { res[i].ms, res[i].ok = probe(u.Interface, cfg.checks(), round) })
		}
		wg.Wait()
		s.mu.Lock()
		select {
		case <-stop:
			s.mu.Unlock()
			return
		default:
		}
		for i := range s.st {
			s.refresh(i)
			s.note(i, res[i].ms, res[i].ok)
		}
		s.routes()
		s.mu.Unlock()
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}

// note wertet eine Prüfung aus: nach 3 Fehlern gilt ein Anschluss als aus, nach 5 Erfolgen wieder als an.
func (s *sdwan) note(i int, ms float64, ok bool) {
	st := &s.st[i]
	st.history = append(st.history, ok)
	if len(st.history) > 30 {
		st.history = st.history[1:]
	}
	lost := 0
	for _, h := range st.history {
		if !h {
			lost++
		}
	}
	st.Loss = lost * 100 / len(st.history)
	name := s.cfg.Uplinks[i].Name
	if name == "" {
		name = st.Interface
	}
	if ok {
		st.fails = 0
		st.oks++
		if st.Latency == 0 {
			st.Latency = ms
		} else {
			st.Latency = st.Latency*0.8 + ms*0.2
		}
		if !st.Up && st.oks >= 5 {
			st.Up = true
			s.audit("system", "Internetanschluss "+name+" ist wieder da")
		}
		return
	}
	st.oks = 0
	st.fails++
	if st.Up && st.fails >= 3 {
		st.Up = false
		s.audit("system", "Internetanschluss "+name+" ist ausgefallen")
		s.routes()
		if st.ip.IsValid() {
			dropFlows(st.ip)
		}
	}
}
