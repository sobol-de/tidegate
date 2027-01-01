package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// System kapselt alles, was den Kernel verändert (in Tests ersetzbar).
type System interface {
	Check(script string) error
	Load(script string) error
	SyncVLANs(v []VLAN) error
	SyncLinks(c *Config) error
	Links() []LinkStatus
	Reconnect(iface string) error
	SyncVPN(c *Config) error
	SyncServices(c *Config) error
	EnableForwarding() error
	DisableForwarding() error
	Counters() map[string]Counter
	Uplinks() []UplinkStatus
	Block() BlockStatus
	Health(c *Config) []ServiceState
}

type Counter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

type linux struct {
	dir       string
	dns, ovpn child
	wan       sdwan
	links     links
	mu        sync.Mutex // schützt die VPN-Felder
	vpnCfg    *Config
	vpnRetry  bool
	ipsecConf string
	ipsecIDs  []string
	dnsMu     sync.Mutex // eine DNS-Änderung nach der anderen
	blockMu   sync.Mutex // schützt block und svcCfg
	block     BlockStatus
	svcCfg    *Config
	fetch     chan struct{}
	addr6     map[string]string
}

const sigterm = syscall.SIGTERM

func run(stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	b, err := cmd.CombinedOutput()
	if err != nil {
		return string(b), fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

func (l *linux) Check(s string) error { _, err := run(s, "nft", "-c", "-f", "-"); return err }
func (l *linux) Load(s string) error  { _, err := run(s, "nft", "-f", "-"); return err }

func (l *linux) EnableForwarding() error {
	return sysctl("ipv4/ip_forward", "1")
}

// DisableForwarding ist der Notnagel ohne nftables. Ob es gewirkt hat, sagt der Kernel selbst.
func (l *linux) DisableForwarding() error {
	var errs []error
	for _, n := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		p := "/proc/sys/net/" + n
		if _, err := os.Stat(p); err != nil { // IPv6 kann im Kernel fehlen
			continue
		}
		if err := sysctl(n, "0"); err != nil {
			errs = append(errs, err)
		} else if b, err := os.ReadFile(p); err != nil || strings.TrimSpace(string(b)) != "0" {
			errs = append(errs, fmt.Errorf("%s ist noch eingeschaltet", n))
		}
	}
	return errors.Join(errs...)
}

const vlanMark = "tidegate" // ifalias: nur selbst angelegte VLANs werden entfernt

// setAddr ändert die Adresse nur, wenn sie nicht schon stimmt.
func setAddr(n, addr string) error {
	cur, err := run("", "ip", "-4", "-o", "addr", "show", "dev", n)
	if err != nil {
		return err
	}
	if addr != "" && strings.Count(cur, " inet ") == 1 && strings.Contains(cur, " "+addr+" ") {
		return nil
	}
	if _, err := run("", "ip", "-4", "addr", "flush", "dev", n); err != nil || addr == "" {
		return err
	}
	_, err = run("", "ip", "addr", "add", addr, "dev", n)
	return err
}

func ifalias(n string) (exists, owned bool) {
	if _, err := os.Stat("/sys/class/net/" + n); err != nil {
		return false, false
	}
	b, _ := os.ReadFile("/sys/class/net/" + n + "/ifalias")
	return true, strings.TrimSpace(string(b)) == vlanMark
}

func newLinux(dir string, audit func(user, event string)) *linux {
	l := &linux{dir: dir, fetch: make(chan struct{}, 1), addr6: map[string]string{}}
	l.dns = child{name: "DHCP/DNS", bin: "dnsmasq",
		args: func(p string) []string { return []string{"--keep-in-foreground", "--conf-file=" + p} },
		test: func(p string) error { _, err := run("", "dnsmasq", "--test", "--conf-file="+p); return err }}
	l.ovpn = child{name: "OpenVPN", bin: "openvpn", args: func(p string) []string { return []string{"--config", p} }}
	l.wan.audit, l.links.audit, l.links.changed = audit, audit, l.wan.forget
	go l.maintain()
	go l.updateLists()
	return l
}

func (l *linux) SyncVPN(c *Config) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.syncVPN(c)
	l.vpnCfg, l.vpnRetry = c, err != nil
	return err
}

func (l *linux) syncVPN(c *Config) error {
	// Ein kaputter Tunnel soll die anderen nicht aufhalten.
	return errors.Join(l.syncWGClients(c.WireGuard), l.syncWGSites(c), l.syncIPsec(c), l.syncOpenVPN(c))
}

func (l *linux) syncWGClients(w WireGuard) error {
	if !w.Enabled {
		return delOwned(wgIface)
	}
	key, err := wgKey(l.dir)
	if err != nil {
		return fmt.Errorf("VPN-Schlüssel: %w", err)
	}
	if err := l.syncWG(wgIface, w.conf(b64(key.Bytes()))); err != nil {
		return err
	}
	return setAddr(wgIface, w.Address)
}

func (l *linux) syncWG(name, conf string) error {
	if err := ensureLink(name, func() error {
		_, err := run("", "ip", "link", "add", name, "type", "wireguard")
		// Ohne Kernelmodul hilft wireguard-go, falls es installiert ist.
		if err != nil && exec.Command("wireguard-go", name).Run() == nil {
			return nil
		}
		return err
	}); err != nil {
		return fmt.Errorf("WireGuard: %w", err)
	}
	if _, err := run(conf, "wg", "syncconf", name, "/dev/stdin"); err != nil {
		return err
	}
	_, err := run("", "ip", "link", "set", name, "up")
	return err
}

func (l *linux) SyncServices(c *Config) error {
	return errors.Join(l.syncIPv6(c), l.syncDNS(c), l.wan.sync(c.effective().SDWAN))
}

// sysctl schreibt nur bei Bedarf. Im Container ist /proc/sys schreibgeschützt,
// dort setzt Docker die Werte vorher.
func sysctl(path, val string) error {
	if b, err := os.ReadFile("/proc/sys/net/" + path); err == nil && strings.TrimSpace(string(b)) == val {
		return nil
	}
	return os.WriteFile("/proc/sys/net/"+path, []byte(val+"\n"), 0o644)
}

// syncIPv6 schaltet die Weiterleitung und setzt die eigenen Adressen in den inneren Netzen.
func (l *linux) syncIPv6(c *Config) error {
	want := map[string]string{}
	if c.IPv6.Enabled {
		for _, z := range c.effective().Zones {
			for _, i := range z.Interfaces {
				if z.Masquerade { // sonst ignoriert der Kernel als Router die Ankündigungen des Anbieters
					sysctl("ipv6/conf/"+i+"/accept_ra", "2")
				}
			}
		}
		for _, s := range c.Services {
			if s.Address6 != "" {
				want[s.Interface] = s.Address6
			}
		}
	}
	for i, a := range l.addr6 {
		if want[i] != a {
			run("", "ip", "-6", "addr", "del", a, "dev", i) // Schnittstelle kann schon weg sein
			delete(l.addr6, i)
		}
	}
	for i, a := range want {
		if err := sysctl("ipv6/conf/"+i+"/disable_ipv6", "0"); err != nil {
			return fmt.Errorf("IPv6 auf %s: %w", i, err)
		}
		if _, err := run("", "ip", "-6", "addr", "replace", a, "dev", i, "nodad"); err != nil {
			return err
		}
		l.addr6[i] = a
	}
	if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil {
		if c.IPv6.Enabled {
			return errors.New("dieses System hat kein IPv6")
		}
		return nil
	}
	return sysctl("ipv6/conf/all/forwarding", map[bool]string{true: "1", false: "0"}[c.IPv6.Enabled])
}

// Uplinks nennt die Karte, auch wenn der Verkehr über ppp0 läuft.
func (l *linux) Uplinks() []UplinkStatus {
	out := l.wan.status()
	for _, k := range l.links.status() {
		for i := range out {
			if out[i].Interface == k.Device {
				out[i].Interface = k.Interface
			}
		}
	}
	return out
}

func (l *linux) SyncLinks(c *Config) error    { return l.links.sync(c) }
func (l *linux) Links() []LinkStatus          { return l.links.status() }
func (l *linux) Reconnect(iface string) error { return l.links.reconnect(iface) }

func (l *linux) SyncVLANs(want []VLAN) error {
	keep := map[string]bool{}
	for _, v := range want {
		keep[v.Name()] = true
	}
	owned := map[string]bool{}
	files, _ := filepath.Glob("/sys/class/net/*/ifalias")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if strings.TrimSpace(string(b)) != vlanMark {
			continue
		}
		name := filepath.Base(filepath.Dir(f))
		if name == wgIface || name == siteIface || name == ipsecIface {
			continue
		}
		if keep[name] {
			owned[name] = true
			continue
		}
		if _, err := run("", "ip", "link", "del", name); err != nil {
			return err
		}
	}
	for _, v := range want {
		n := v.Name()
		if !owned[n] {
			if _, err := os.Stat("/sys/class/net/" + n); err == nil {
				return fmt.Errorf("Schnittstelle %s gibt es schon und sie gehört nicht zu Tidegate", n)
			}
			if _, err := run("", "ip", "link", "add", "link", v.Parent, "name", n, "type", "vlan", "id", fmt.Sprint(v.ID)); err != nil {
				return err
			}
			if _, err := run("", "ip", "link", "set", n, "alias", vlanMark); err != nil {
				return err
			}
		}
		if !v.link {
			if err := setAddr(n, v.Address); err != nil {
				return err
			}
		}
		if _, err := run("", "ip", "link", "set", n, "up"); err != nil {
			return err
		}
	}
	return nil
}

func (l *linux) Counters() map[string]Counter {
	out := map[string]Counter{}
	s, err := run("", "nft", "-j", "list", "counters", "table", "inet", "tidegate")
	if err != nil {
		return out
	}
	var d struct {
		Nftables []struct {
			Counter *struct {
				Name string `json:"name"`
				Counter
			} `json:"counter"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(s), &d) != nil {
		return out
	}
	for _, e := range d.Nftables {
		if e.Counter != nil {
			out[strings.TrimPrefix(e.Counter.Name, "r_")] = e.Counter.Counter
		}
	}
	return out
}
