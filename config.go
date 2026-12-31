package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Config ist die vollständige Konfiguration der Firewall.
type Config struct {
	Zones        []Zone        `json:"zones"`
	VLANs        []VLAN        `json:"vlans"`
	Links        []Link        `json:"links"`
	Aliases      []Alias       `json:"aliases"`
	Rules        []Rule        `json:"rules"`
	PortForwards []PortForward `json:"portForwards"`
	Services     []Service     `json:"services"`
	Hosts        []Host        `json:"hosts"`
	DNS          DNS           `json:"dns"`
	WireGuard    WireGuard     `json:"wireguard"`
	OpenVPN      OpenVPN       `json:"openvpn"`
	Sites        []Site        `json:"sites"`
	SitePort     int           `json:"sitePort"`
	SDWAN        SDWAN         `json:"sdwan"`
	IPv6         IPv6          `json:"ipv6"`
}

type Zone struct {
	Name       string   `json:"name"`
	Interfaces []string `json:"interfaces"`
	Management bool     `json:"management"` // Weboberfläche, SSH und Ping erlaubt
	Masquerade bool     `json:"masquerade"` // Quell-NAT für ausgehenden Verkehr
}

type VLAN struct {
	Parent  string `json:"parent"`
	ID      int    `json:"id"`
	Address string `json:"address"` // z. B. 192.168.20.1/24
	link    bool   // gehört zu einem Internetanschluss, der die Adresse setzt
}

func (v VLAN) Name() string { return fmt.Sprintf("%s.%d", v.Parent, v.ID) }

type Alias struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

type Rule struct {
	ID          string `json:"id"`
	Enabled     bool   `json:"enabled"`
	Action      string `json:"action"` // accept, drop, reject
	From        string `json:"from"`   // Zone oder any
	To          string `json:"to"`     // Zone, any oder firewall
	Source      string `json:"source"` // leer, Adresse, Netz oder Alias
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"` // any, tcp, udp, tcp+udp, icmp
	Ports       string `json:"ports"`    // z. B. 80,443,8000-8100
	Log         bool   `json:"log"`
	Comment     string `json:"comment"`
}

type PortForward struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	From       string `json:"from"`
	Source     string `json:"source"`
	Protocol   string `json:"protocol"` // tcp, udp
	Port       int    `json:"port"`
	TargetIP   string `json:"targetIP"`
	TargetPort int    `json:"targetPort"`
	Comment    string `json:"comment"`
}

// Diese Muster verhindern auch, dass Eingaben nft-Syntax einschleusen.
var (
	reName  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,23}$`)
	reIface = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
	reID    = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
)

func parseConfig(r io.Reader) (*Config, error) {
	c, err := decodeConfig(r)
	if err != nil {
		return nil, err
	}
	return c, c.Validate()
}

func decodeConfig(r io.Reader) (*Config, error) {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	c := &Config{}
	if err := d.Decode(c); err != nil {
		return nil, fmt.Errorf("Konfiguration nicht lesbar: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("Konfiguration enthält Daten nach dem Ende")
	}
	return c, nil
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfig(bytes.NewReader(b))
}

func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q ist keine gültige Adresse und kein Netz", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// resolve löst eine Adresse oder einen Alias getrennt nach IPv4 und IPv6 auf.
func (c *Config) resolve(s string) (v4, v6 []netip.Prefix, err error) {
	list := []string{s}
	for _, a := range c.Aliases {
		if a.Name == s {
			list = a.Addresses
		}
	}
	for _, x := range list {
		p, err := parsePrefix(x)
		if err != nil {
			return nil, nil, err
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return compact(v4), compact(v6), nil
}

// compact entfernt Netze, die in anderen enthalten sind (nft lehnt Überlappungen ab).
func compact(in []netip.Prefix) (out []netip.Prefix) {
	sort.Slice(in, func(i, j int) bool { return in[i].Bits() < in[j].Bits() })
next:
	for _, p := range in {
		for _, o := range out {
			if o.Contains(p.Addr()) {
				continue next
			}
		}
		out = append(out, p)
	}
	return
}

// parsePorts liest "80,443,8000-8100" und fasst Überlappungen zusammen.
func parsePorts(s string) ([][2]int, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var r [][2]int
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		if !isRange {
			hi = lo
		}
		a, e1 := strconv.Atoi(lo)
		b, e2 := strconv.Atoi(hi)
		if e1 != nil || e2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("ungültige Portangabe %q", part)
		}
		r = append(r, [2]int{a, b})
	}
	sort.Slice(r, func(i, j int) bool { return r[i][0] < r[j][0] })
	out := r[:1]
	for _, p := range r[1:] {
		last := &out[len(out)-1]
		if p[0] <= last[1]+1 {
			last[1] = max(last[1], p[1])
		} else {
			out = append(out, p)
		}
	}
	return out, nil
}

func (c *Config) Validate() error {
	zones, ifaces, ids, aliases := map[string]bool{}, map[string]string{}, map[string]bool{}, map[string]bool{}
	mgmt := false
	for _, z := range c.Zones {
		if !reName.MatchString(z.Name) || z.Name == "any" || z.Name == "firewall" {
			return fmt.Errorf("ungültiger Zonenname %q (Kleinbuchstaben, Ziffern, - und _)", z.Name)
		}
		if zones[z.Name] {
			return fmt.Errorf("Zone %q ist doppelt", z.Name)
		}
		zones[z.Name] = true
		if len(z.Interfaces) == 0 {
			return fmt.Errorf("Zone %q hat keine Schnittstelle", z.Name)
		}
		for _, i := range z.Interfaces {
			if !reIface.MatchString(i) {
				return fmt.Errorf("ungültiger Schnittstellenname %q", i)
			}
			if o, ok := ifaces[i]; ok {
				return fmt.Errorf("Schnittstelle %q steht in Zone %q und %q", i, o, z.Name)
			}
			ifaces[i] = z.Name
		}
		mgmt = mgmt || z.Management
	}
	if !mgmt {
		return errors.New("mindestens eine Zone muss die Verwaltung erlauben, sonst sperrst du dich aus")
	}
	seen := map[string]bool{}
	for _, v := range c.VLANs {
		if !reIface.MatchString(v.Parent) || !reIface.MatchString(v.Name()) {
			return fmt.Errorf("VLAN-Schnittstelle %q ist ungültig oder länger als 15 Zeichen", v.Name())
		}
		if v.ID < 1 || v.ID > 4094 {
			return fmt.Errorf("VLAN-ID %d liegt nicht zwischen 1 und 4094", v.ID)
		}
		if seen[v.Name()] {
			return fmt.Errorf("VLAN %q ist doppelt", v.Name())
		}
		seen[v.Name()] = true
		if v.Address != "" {
			if p, err := netip.ParsePrefix(v.Address); err != nil || !p.Addr().Is4() {
				return fmt.Errorf("VLAN %q braucht eine IPv4-Adresse wie 192.168.20.1/24", v.Name())
			}
		}
	}
	for _, a := range c.Aliases {
		if !reName.MatchString(a.Name) || aliases[a.Name] {
			return fmt.Errorf("Alias %q ist ungültig oder doppelt", a.Name)
		}
		aliases[a.Name] = true
		if len(a.Addresses) == 0 {
			return fmt.Errorf("Alias %q ist leer", a.Name)
		}
		if _, _, err := c.resolve(a.Name); err != nil {
			return fmt.Errorf("Alias %q: %w", a.Name, err)
		}
	}
	checkID := func(id string) error {
		if !reID.MatchString(id) || ids[id] {
			return fmt.Errorf("Regel-ID %q ist ungültig oder doppelt", id)
		}
		ids[id] = true
		return nil
	}
	for n, r := range c.Rules {
		fail := func(err error) error { return fmt.Errorf("Regel %d (%s): %w", n+1, r.Comment, err) }
		if err := checkID(r.ID); err != nil {
			return fail(err)
		}
		if r.Action != "accept" && r.Action != "drop" && r.Action != "reject" {
			return fail(fmt.Errorf("unbekannte Aktion %q", r.Action))
		}
		if r.From != "any" && !zones[r.From] {
			return fail(fmt.Errorf("unbekannte Quellzone %q", r.From))
		}
		if r.To != "any" && r.To != "firewall" && !zones[r.To] {
			return fail(fmt.Errorf("unbekannte Zielzone %q", r.To))
		}
		switch r.Protocol {
		case "tcp", "udp", "tcp+udp":
		case "any", "icmp":
			if strings.TrimSpace(r.Ports) != "" {
				return fail(errors.New("Ports gehen nur mit TCP oder UDP"))
			}
		default:
			return fail(fmt.Errorf("unbekanntes Protokoll %q", r.Protocol))
		}
		if _, err := parsePorts(r.Ports); err != nil {
			return fail(err)
		}
		if _, err := c.families(r.Source, r.Destination); err != nil {
			return fail(err)
		}
	}
	taken := map[string]bool{}
	for n, p := range c.PortForwards {
		fail := func(s string) error { return fmt.Errorf("Portfreigabe %d (%s): %s", n+1, p.Comment, s) }
		if err := checkID(p.ID); err != nil {
			return fail(err.Error())
		}
		if !zones[p.From] {
			return fail(fmt.Sprintf("unbekannte Zone %q", p.From))
		}
		if p.Protocol != "tcp" && p.Protocol != "udp" {
			return fail("Protokoll muss tcp oder udp sein")
		}
		if p.Port < 1 || p.Port > 65535 || p.TargetPort < 1 || p.TargetPort > 65535 {
			return fail("Port muss zwischen 1 und 65535 liegen")
		}
		if a, err := netip.ParseAddr(p.TargetIP); err != nil || !a.Is4() {
			return fail("Ziel muss eine IPv4-Adresse sein")
		}
		if p.Source != "" {
			v4, _, err := c.resolve(p.Source)
			if err != nil {
				return fail(err.Error())
			}
			if len(v4) == 0 {
				return fail("Quelle enthält keine IPv4-Adresse")
			}
		}
		if p.Enabled {
			k := fmt.Sprint(p.From, p.Protocol, p.Port, p.Source)
			if taken[k] {
				return fail("Port ist schon vergeben")
			}
			taken[k] = true
		}
	}
	return c.validateServices()
}

// writeAtomic ersetzt eine Datei so, dass nie ein halber Stand liegen bleibt.
func writeAtomic(path string, data []byte) error { return writeMode(path, data, 0o600) }

// writeMode setzt die Rechte vor dem Umbenennen, sonst liest ein anderer Dienst die Datei zu früh.
func writeMode(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // Rechte 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (c *Config) save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'))
}
