package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Übergabe der Netzwerkkarten zwischen Betriebssystem und Tidegate.
//
// Der Kern darf außerhalb seiner Ordner nichts schreiben. Deshalb legt er nur einen Auftrag
// ab, tidegate-net.path startet damit "tidegate net-handover". Das kennt genau eine Aufgabe:
// NetworkManager, ifupdown und systemd-networkd sagen, welche Karten sie in Ruhe lassen.
type netOrder struct {
	ID         string   `json:"id"`
	Interfaces []string `json:"interfaces"`
	DNS        bool     `json:"dns"` // /etc/resolv.conf kommt von Tidegate
	Error      string   `json:"error"`
}

const (
	netUnit   = "/etc/systemd/system/tidegate-net.path"
	netState  = "/var/lib/tidegate/net.json" // was gerade Tidegate gehört
	nmConf    = "/etc/NetworkManager/conf.d/90-tidegate.conf"
	ifupConf  = "/etc/systemd/system/networking.service.d/tidegate.conf"
	networkd  = "/etc/systemd/network/00-tidegate.network"
	resolv    = "/etc/resolv.conf"
	resolvOld = "/etc/resolv.conf.vor-tidegate"
)

func readOrder(path string) (o netOrder, err error) {
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &o)
	}
	return
}

// takeOver erteilt den Auftrag und wartet auf das Ergebnis.
func takeOver(ifaces []string, dns bool) error {
	if os.Getenv("INVOCATION_ID") == "" { // nicht unter systemd: niemand sonst verwaltet die Karten
		return nil
	}
	if _, err := os.Stat(netUnit); err != nil {
		return nil
	}
	if _, err := os.Stat(netState); len(ifaces) == 0 && errors.Is(err, fs.ErrNotExist) {
		return nil // nie etwas übernommen
	}
	if err := os.MkdirAll(linkRun, 0o755); err != nil {
		return err
	}
	done := filepath.Join(linkRun, "done")
	os.Remove(done)
	o := netOrder{ID: fmt.Sprint(time.Now().UnixNano()), Interfaces: ifaces, DNS: dns}
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(linkRun, "request"), b); err != nil {
		return err
	}
	for range 450 {
		time.Sleep(100 * time.Millisecond)
		if r, err := readOrder(done); err == nil && r.ID == o.ID {
			if r.Error != "" {
				return errors.New(r.Error)
			}
			return nil
		}
	}
	os.Remove(filepath.Join(linkRun, "request"))
	return errors.New("die Netzwerkkarten ließen sich nicht übernehmen. Protokoll: journalctl -u tidegate-net")
}

// handover führt den Auftrag aus, als root außerhalb der Abschottung des Kerns.
func handover() error {
	req := filepath.Join(linkRun, "request")
	o, err := readOrder(req)
	os.Remove(req)
	if err != nil {
		return err
	}
	for _, i := range o.Interfaces {
		if !reIface.MatchString(i) || tunnel[i] {
			err = fmt.Errorf("ungültiger Name %q", i)
		}
	}
	if err == nil {
		old, _ := readOrder(netState)
		// Erst notieren, was angefasst wird. Bricht hier etwas ab, weiß der nächste Auftrag davon.
		both := netOrder{Interfaces: slices.Clone(old.Interfaces), DNS: old.DNS || o.DNS}
		for _, i := range o.Interfaces {
			if !slices.Contains(both.Interfaces, i) {
				both.Interfaces = append(both.Interfaces, i)
			}
		}
		if b, e := json.Marshal(both); e == nil && len(both.Interfaces) > 0 {
			err = writeAtomic(netState, b)
		}
		if err == nil {
			if err = swap(old, o); err != nil {
				if e := swap(both, old); e != nil {
					err = errors.Join(err, fmt.Errorf("auch der alte Zustand ließ sich nicht herstellen: %w", e))
				}
				o.Interfaces, o.DNS = old.Interfaces, old.DNS
				if b, e := json.Marshal(old); e == nil && len(old.Interfaces) > 0 {
					writeAtomic(netState, b)
				}
			}
		}
		if err == nil && len(o.Interfaces) > 0 {
			var b []byte
			if b, err = json.Marshal(o); err == nil {
				err = writeAtomic(netState, b)
			}
		} else if err == nil {
			err = os.Remove(netState)
			if errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
		}
	}
	r := netOrder{ID: o.ID}
	if err != nil {
		r.Error = err.Error()
	}
	b, _ := json.Marshal(r)
	return errors.Join(err, writeAtomic(filepath.Join(linkRun, "done"), b))
}

// setFile schreibt oder löscht eine Datei und meldet, ob sich etwas geändert hat.
func setFile(path, text string) (bool, error) {
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if string(old) == text {
		return false, nil
	}
	if text == "" {
		return true, os.Remove(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	return true, writeMode(path, []byte(text), 0o644)
}

func active(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

func swap(old, now netOrder) error {
	var back []string
	for _, i := range old.Interfaces {
		if !slices.Contains(now.Interfaces, i) {
			back = append(back, i)
		}
	}
	some := len(now.Interfaces) > 0
	text := func(s string) string {
		if some {
			return "# Von Tidegate angelegt, nicht ändern\n" + s
		}
		return ""
	}
	// Erst die Namensauflösung, sonst leert ein anderer Dienst sie beim Abgeben der Karte.
	if err := swapResolv(now.DNS && some); err != nil {
		return err
	}
	if _, err := os.Stat("/etc/NetworkManager"); err == nil {
		s := "[keyfile]\nunmanaged-devices+="
		for _, i := range now.Interfaces {
			s += "interface-name:=" + i + ";"
		}
		if s += "\n"; now.DNS {
			s += "[main]\ndns=none\nrc-manager=unmanaged\n"
		}
		if _, err := setFile(nmConf, text(s)); err != nil {
			return err
		}
		if active("NetworkManager.service") {
			run("", "nmcli", "general", "reload", "conf")
			for _, i := range now.Interfaces {
				if _, err := os.Stat("/sys/class/net/" + i); err == nil {
					if _, err := run("", "nmcli", "device", "set", i, "managed", "no"); err != nil {
						return err
					}
				}
			}
			for _, i := range back {
				// Ist die Karte noch aktiv, hält NetworkManager sie für fremd eingerichtet und tut nichts.
				run("", "ip", "addr", "flush", "dev", i)
				run("", "ip", "link", "set", i, "down")
				run("", "nmcli", "device", "set", i, "managed", "yes")
				time.Sleep(time.Second)
				run("", "ip", "link", "set", i, "up")
			}
		}
	}
	if _, err := exec.LookPath("ifquery"); err == nil {
		changed, err := setFile(ifupConf, text("[Service]\nEnvironment=\"EXCLUDE_INTERFACES="+strings.Join(now.Interfaces, " ")+"\"\n"))
		if err != nil {
			return err
		}
		if changed {
			run("", "systemctl", "daemon-reload")
		}
		for _, i := range now.Interfaces {
			if s, _ := run("", "ifquery", "--state", i); strings.TrimSpace(s) != "" {
				if _, err := run("", "ifdown", "--force", i); err != nil {
					return err
				}
			}
		}
		for _, i := range back {
			if _, err := run("", "ifquery", i); err == nil {
				// Ohne zu warten: Ohne Kabel sucht ifup minutenlang nach einer Adresse.
				up := exec.Command("ifup", "--force", i)
				up.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
				if err := up.Start(); err != nil {
					return err
				}
			}
		}
	}
	if active("systemd-networkd.service") {
		changed, err := setFile(networkd, text("[Match]\nName="+strings.Join(now.Interfaces, " ")+"\n[Link]\nUnmanaged=yes\n"))
		if err != nil {
			return err
		}
		if changed {
			if _, err := run("", "networkctl", "reload"); err != nil {
				return err
			}
			for _, i := range append(back, now.Interfaces...) {
				run("", "networkctl", "reconfigure", i)
			}
		}
	}
	return nil
}

// swapResolv lässt auch die Firewall selbst die DNS-Server des Anschlusses benutzen.
func swapResolv(ours bool) error {
	to, _ := os.Readlink(resolv)
	if ours == (to == linkResolv) {
		return nil
	}
	if ours {
		if err := os.Rename(resolv, resolvOld); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return os.Symlink(linkResolv, resolv)
	}
	if err := os.Remove(resolv); err != nil {
		return err
	}
	if err := os.Rename(resolvOld, resolv); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
