package main

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Standorte: Tunnel zu anderen Firewalls, per WireGuard (wg1) oder IPsec (ipsec0).
const (
	siteIface  = "wg1"
	ipsecIface = "ipsec0"
	ipsecIfID  = 42
	defaultDir = "/etc/tidegate"
	ownProto   = "187" // Kennung für Routen, die Tidegate anlegt
)

type Site struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Enabled       bool     `json:"enabled"`
	Type          string   `json:"type"`          // wireguard, ipsec
	Endpoint      string   `json:"endpoint"`      // leer: Die Gegenstelle baut auf
	Networks      []string `json:"networks"`      // Netze der Gegenstelle
	LocalNetworks []string `json:"localNetworks"` // eigene Netze (IPsec)
	PublicKey     string   `json:"publicKey"`     // WireGuard
	LocalID       string   `json:"localID"`       // IPsec
	RemoteID      string   `json:"remoteID"`      // IPsec
	PSK           string   `json:"psk"`           // IPsec, wird nie an den Browser geschickt
}

var reIKEID = regexp.MustCompile(`^[A-Za-z0-9.@_-]{1,100}$`)

func (c *Config) sitePort() int {
	if c.SitePort == 0 {
		return 51821
	}
	return c.SitePort
}

func (c *Config) activeSites(typ string) (out []Site) {
	for _, s := range c.Sites {
		if s.Enabled && s.Type == typ {
			out = append(out, s)
		}
	}
	return
}

func (c *Config) validateSites() error {
	if c.SitePort < 0 || c.SitePort > 65535 {
		return errors.New("Standorte: Der Port ist ungültig")
	}
	if c.WireGuard.Enabled && c.sitePort() == c.WireGuard.Port {
		return errors.New("Standorte und VPN-Geräte brauchen verschiedene Ports")
	}
	ids := map[string]bool{}
	var nets []netip.Prefix
	for _, s := range c.Sites {
		fail := func(m string) error { return fmt.Errorf("Standort %q: %s", s.Name, m) }
		if !reID.MatchString(s.ID) || ids[s.ID] {
			return fail("ID ungültig oder doppelt")
		}
		ids[s.ID] = true
		if s.Endpoint != "" && !reEndpoint.MatchString(s.Endpoint) {
			return fail("Die Adresse der Gegenstelle ist ungültig")
		}
		if len(s.Networks) == 0 {
			return fail("Es fehlen die Netze der Gegenstelle")
		}
		for _, n := range s.Networks {
			p, err := netip.ParsePrefix(n)
			if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
				return fail(fmt.Sprintf("%q ist kein IPv4-Netz wie 192.168.50.0/24", n))
			}
			if s.Enabled {
				for _, o := range nets {
					if o.Overlaps(p) {
						return fail(fmt.Sprintf("Das Netz %s überschneidet sich mit einem anderen Standort", n))
					}
				}
				nets = append(nets, p)
			}
		}
		switch s.Type {
		case "wireguard":
			if !validKey(s.PublicKey) {
				return fail("Der öffentliche Schlüssel ist ungültig")
			}
		case "ipsec":
			if strings.Contains(s.Endpoint, ":") {
				return fail("IPsec nutzt feste Ports, trage die Adresse ohne Port ein")
			}
			if !reIKEID.MatchString(s.LocalID) || !reIKEID.MatchString(s.RemoteID) {
				return fail("Eigene Kennung und Kennung der Gegenstelle fehlen oder sind ungültig")
			}
			if s.Enabled && len(s.PSK) < 16 {
				return fail("Der gemeinsame Schlüssel braucht mindestens 16 Zeichen")
			}
			if len(s.LocalNetworks) == 0 {
				return fail("Es fehlen die eigenen Netze")
			}
			for _, n := range s.LocalNetworks {
				if p, err := netip.ParsePrefix(n); err != nil || !p.Addr().Is4() || p != p.Masked() {
					return fail(fmt.Sprintf("%q ist kein IPv4-Netz", n))
				}
			}
		default:
			return fail("unbekannter Typ")
		}
	}
	return nil
}

// redacted entfernt Geheimnisse, bevor die Konfiguration zum Browser geht.
func (c *Config) redacted() *Config {
	d := *c
	d.Sites = append([]Site{}, c.Sites...)
	for i := range d.Sites {
		d.Sites[i].PSK = ""
	}
	d.Links = append([]Link{}, c.Links...)
	for i := range d.Links {
		d.Links[i].Password = ""
	}
	return &d
}

// keepSecrets übernimmt leere Geheimnisse aus der aktiven Konfiguration.
func (c *Config) keepSecrets(old *Config) {
	for i := range c.Sites {
		for _, o := range old.Sites {
			if c.Sites[i].PSK == "" && o.ID == c.Sites[i].ID {
				c.Sites[i].PSK = o.PSK
			}
		}
	}
	for i, k := range c.Links {
		for _, o := range old.Links {
			if k.Mode == "pppoe" && k.Password == "" && o.Interface == k.Interface && o.User == k.User {
				c.Links[i].Password = o.Password
			}
		}
	}
}

func (c *Config) siteWGConf(key string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", key, c.sitePort())
	for _, s := range c.activeSites("wireguard") {
		fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", s.PublicKey, strings.Join(s.Networks, ", "))
		if s.Endpoint != "" {
			ep := s.Endpoint
			if !strings.Contains(ep, ":") {
				ep += ":51821"
			}
			fmt.Fprintf(&b, "Endpoint = %s\n", ep)
		}
	}
	return b.String()
}

func (c *Config) swanctlConf() string {
	sites := c.activeSites("ipsec")
	if len(sites) == 0 {
		return ""
	}
	var conns, secrets strings.Builder
	for _, s := range sites {
		remote, start := "%any", "none"
		if s.Endpoint != "" {
			remote, start = s.Endpoint, "start"
		}
		fmt.Fprintf(&conns, `  site-%s {
    version = 2
    mobike = no
    proposals = aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256,aes256-sha256-ecp256,aes256-sha256-modp2048
    remote_addrs = %s
    dpd_delay = 30s
    keyingtries = 0
    local {
      auth = psk
      id = "%s"
    }
    remote {
      auth = psk
      id = "%s"
    }
    children {
      net {
        local_ts = %s
        remote_ts = %s
        if_id_in = %d
        if_id_out = %d
        esp_proposals = aes256gcm16-ecp384,aes256gcm16-ecp256,aes256gcm16,aes256-sha256-modp2048,aes256-sha256
        start_action = %s
        dpd_action = restart
        close_action = %s
      }
    }
  }
`, s.ID, remote, s.LocalID, s.RemoteID, strings.Join(s.LocalNetworks, ","), strings.Join(s.Networks, ","), ipsecIfID, ipsecIfID, start, start)
		// base64, damit Sonderzeichen im Schlüssel nichts kaputtmachen
		fmt.Fprintf(&secrets, "  ike-%s {\n    id-1 = \"%s\"\n    id-2 = \"%s\"\n    secret = 0s%s\n  }\n", s.ID, s.LocalID, s.RemoteID, b64([]byte(s.PSK)))
	}
	return "connections {\n" + conns.String() + "}\nsecrets {\n" + secrets.String() + "}\n"
}

// syncRoutes hält die Routen zu den Standorten auf einer Schnittstelle aktuell.
func syncRoutes(dev string, sites []Site) error {
	want := map[string]bool{}
	for _, s := range sites {
		for _, n := range s.Networks {
			want[n] = true
			if _, err := run("", "ip", "-4", "route", "replace", n, "dev", dev, "proto", ownProto); err != nil {
				return err
			}
		}
	}
	cur, err := run("", "ip", "-4", "route", "show", "dev", dev, "proto", ownProto)
	if err != nil {
		return err
	}
	for _, l := range strings.Split(cur, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		n := f[0]
		if !strings.Contains(n, "/") {
			n += "/32"
		}
		if !want[n] {
			if _, err := run("", "ip", "-4", "route", "del", n, "dev", dev, "proto", ownProto); err != nil {
				return err
			}
		}
	}
	return nil
}

func (l *linux) syncWGSites(c *Config) error {
	sites := c.activeSites("wireguard")
	if len(sites) == 0 {
		return delOwned(siteIface)
	}
	key, err := wgKey(l.dir)
	if err != nil {
		return err
	}
	if err := l.syncWG(siteIface, c.siteWGConf(b64(key.Bytes()))); err != nil {
		return err
	}
	return syncRoutes(siteIface, sites)
}

func (l *linux) syncIPsec(c *Config) error {
	conf := c.swanctlConf()
	if conf == l.ipsecConf {
		return nil
	}
	if conf != "" {
		if err := ensureLink(ipsecIface, func() error {
			_, err := run("", "ip", "link", "add", ipsecIface, "type", "xfrm", "if_id", fmt.Sprint(ipsecIfID))
			return err
		}); err != nil {
			return fmt.Errorf("IPsec: %w", err)
		}
		if _, err := run("", "ip", "link", "set", ipsecIface, "mtu", "1400", "up"); err != nil {
			return err
		}
		if err := syncRoutes(ipsecIface, c.activeSites("ipsec")); err != nil {
			return err
		}
	}
	for _, id := range l.ipsecIDs { // alte Tunnel beenden, ein Fehler heißt nur: war nicht verbunden
		run("", "swanctl", "--terminate", "--ike", "site-"+id, "--timeout", "3")
	}
	// AppArmor erlaubt swanctl nur Dateien unter /etc/swanctl. Dort lädt sie
	// strongSwan nach einem Neustart auch selbst wieder.
	path, args := "/etc/swanctl/conf.d/tidegate.conf", []string{"--load-all", "--noprompt"}
	if l.dir != defaultDir {
		path = filepath.Join(l.dir, "swanctl.conf")
		args = append(args, "--file", path)
	}
	if err := writeAtomic(path, []byte(conf)); err != nil {
		return err
	}
	if _, err := run("", "swanctl", args...); err != nil {
		return fmt.Errorf("IPsec-Dienst nimmt die Konfiguration nicht an (läuft strongswan?): %w", err)
	}
	l.ipsecConf, l.ipsecIDs = conf, nil
	for _, s := range c.activeSites("ipsec") {
		l.ipsecIDs = append(l.ipsecIDs, s.ID)
	}
	if conf == "" {
		return delOwned(ipsecIface)
	}
	return nil
}

// maintain versucht fehlgeschlagene Tunnel erneut und löst Namen neu auf,
// wenn ein Standort länger nicht erreichbar war (dynamische Adressen).
func (l *linux) maintain() {
	for range time.Tick(30 * time.Second) {
		l.mu.Lock()
		if c := l.vpnCfg; c != nil {
			if l.vpnRetry {
				if err := l.syncVPN(c); err == nil {
					l.vpnRetry = false
					log.Print("VPN: ausstehende Tunnel sind eingerichtet")
				}
			} else if sites := c.activeSites("wireguard"); len(sites) > 0 {
				d, _ := run("", "wg", "show", siteIface, "dump")
				st := parseWGDump(d)
				for _, s := range sites {
					if s.Endpoint != "" && time.Now().Unix()-st[s.PublicKey].Handshake > 180 {
						l.syncWGSites(c)
						break
					}
				}
			}
		}
		l.mu.Unlock()
	}
}

type SiteStatus struct {
	Up       bool   `json:"up"`
	Endpoint string `json:"endpoint"`
	Received uint64 `json:"received"`
	Sent     uint64 `json:"sent"`
}

var (
	reSA    = regexp.MustCompile(`^site-([a-z0-9]+): #\d+, (\w+)`)
	reChild = regexp.MustCompile(`^\s+net: #\d+, reqid \d+, (\w+)`)
	reBytes = regexp.MustCompile(`^\s+(in|out)\s+\S+.*?(\d+) bytes`)
	reAt    = regexp.MustCompile(`^\s+remote\s+.* @ ([0-9.]+)`)
)

func parseSAs(s string) map[string]SiteStatus {
	out, id := map[string]SiteStatus{}, ""
	for _, l := range strings.Split(s, "\n") {
		if m := reSA.FindStringSubmatch(l); m != nil {
			id = m[1]
			if _, ok := out[id]; !ok {
				out[id] = SiteStatus{}
			}
			continue
		}
		e := out[id]
		if m := reChild.FindStringSubmatch(l); m != nil && m[1] == "INSTALLED" {
			e.Up = true
		} else if m := reBytes.FindStringSubmatch(l); m != nil {
			n, _ := strconv.ParseUint(m[2], 10, 64)
			if m[1] == "in" {
				e.Received += n
			} else {
				e.Sent += n
			}
		} else if m := reAt.FindStringSubmatch(l); m != nil {
			e.Endpoint = m[1]
		}
		if id != "" {
			out[id] = e
		}
	}
	return out
}

func siteStatus(c *Config) map[string]SiteStatus {
	out := map[string]SiteStatus{}
	if len(c.activeSites("ipsec")) > 0 {
		if s, err := run("", "swanctl", "--list-sas"); err == nil {
			out = parseSAs(s)
		}
	}
	if w := c.activeSites("wireguard"); len(w) > 0 {
		d, _ := run("", "wg", "show", siteIface, "dump")
		st := parseWGDump(d)
		for _, s := range w {
			p := st[s.PublicKey]
			out[s.ID] = SiteStatus{time.Now().Unix()-p.Handshake < 180, p.Endpoint, p.Received, p.Sent}
		}
	}
	return out
}

// ensureLink legt eine Schnittstelle an und markiert sie als eigene.
func ensureLink(name string, add func() error) error {
	exists, owned := ifalias(name)
	if exists && !owned {
		return fmt.Errorf("%s gibt es schon und gehört nicht zu Tidegate", name)
	}
	if exists {
		return nil
	}
	if err := add(); err != nil {
		return err
	}
	_, err := run("", "ip", "link", "set", name, "alias", vlanMark)
	return err
}

func delOwned(name string) error {
	if _, owned := ifalias(name); !owned {
		return nil
	}
	_, err := run("", "ip", "link", "del", name)
	return err
}

func removeStale(dir string, keep map[string]string) error {
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		if _, ok := keep[f.Name()]; !ok {
			if err := os.Remove(filepath.Join(dir, f.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
