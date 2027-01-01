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
		if err = note(both); err == nil {
			err = swap(old, o)
			// Rückabgewickelt wird nur eine Übernahme. Scheitert eine Rückgabe, bleibt die Notiz
			// stehen, und der Kern versucht es erneut. Sonst holte sich Tidegate die Karte zurück.
			if err != nil && len(both.Interfaces) > len(old.Interfaces) {
				// Nur wenn die Rückgabe gelingt, darf die Notiz schrumpfen. Sonst wüsste später
				// niemand mehr, welche Karten noch zurückzugeben sind.
				if e := swap(both, old); e != nil {
					err = errors.Join(err, fmt.Errorf("auch der alte Zustand ließ sich nicht herstellen: %w", e))
				} else if e := note(old); e != nil {
					err = errors.Join(err, e)
				}
			}
		}
		if err == nil {
			err = note(o)
		}
	}
	r := netOrder{ID: o.ID}
	if err != nil {
		r.Error = err.Error()
	}
	b, _ := json.Marshal(r)
	return errors.Join(err, writeAtomic(filepath.Join(linkRun, "done"), b))
}

// note hält fest, welche Karten gerade Tidegate gehören.
func note(o netOrder) error {
	if len(o.Interfaces) == 0 {
		if err := os.Remove(netState); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return writeAtomic(netState, b)
}

func exists(iface string) bool {
	_, err := os.Stat("/sys/class/net/" + iface)
	return err == nil
}

// steps führt Befehle der Reihe nach aus und hält beim ersten Fehler an.
func steps(l ...[]string) error {
	for _, c := range l {
		if _, err := run("", c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func ifupUnit(i string) string { return "tidegate-ifup-" + strings.ReplaceAll(i, ".", "_") }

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
			if err := steps([]string{"nmcli", "general", "reload", "conf"}); err != nil {
				return err
			}
			for _, i := range now.Interfaces {
				if !exists(i) {
					continue
				}
				if err := steps([]string{"nmcli", "device", "set", i, "managed", "no"}); err != nil {
					return err
				}
				if s, err := run("", "nmcli", "-g", "GENERAL.STATE", "device", "show", i); err != nil || !strings.HasPrefix(s, "10 ") {
					return fmt.Errorf("NetworkManager gibt %s nicht ab, Zustand %s: %v", i, strings.TrimSpace(s), err)
				}
			}
			for _, i := range back {
				// Ist die Karte noch aktiv, hält NetworkManager sie für fremd eingerichtet und tut nichts.
				if !exists(i) {
					continue
				}
				if err := steps([]string{"ip", "addr", "flush", "dev", i}, []string{"ip", "link", "set", i, "down"}, []string{"nmcli", "device", "set", i, "managed", "yes"}); err != nil {
					return err
				}
				time.Sleep(time.Second)
				if err := steps([]string{"ip", "link", "set", i, "up"}); err != nil {
					return err
				}
			}
		}
	}
	if _, err := exec.LookPath("ifquery"); err == nil {
		changed, err := setFile(ifupConf, text("[Service]\nEnvironment=\"EXCLUDE_INTERFACES="+strings.Join(now.Interfaces, " ")+"\"\n"))
		if err != nil {
			return err
		}
		if changed {
			if err := steps([]string{"systemctl", "daemon-reload"}); err != nil {
				return err
			}
		}
		for _, i := range now.Interfaces {
			// Ein ifup von einer früheren Rückgabe darf nicht mehr dazwischenfunken.
			run("", "systemctl", "stop", ifupUnit(i))
			if s, _ := run("", "ifquery", "--state", i); strings.TrimSpace(s) != "" {
				if _, err := run("", "ifdown", "--force", i); err != nil {
					return err
				}
			}
		}
		for _, i := range back {
			if _, err := run("", "ifquery", i); err == nil {
				// Als eigener Dienst und ohne zu warten: Ohne Kabel sucht ifup minutenlang nach
				// einer Adresse. Der DHCP-Client läuft darin weiter und lässt sich wieder beenden.
				run("", "systemctl", "stop", ifupUnit(i))
				if err := steps([]string{"systemd-run", "--quiet", "--no-block", "--collect", "--unit=" + ifupUnit(i), "--property=Type=oneshot", "--property=RemainAfterExit=yes", "ifup", "--force", i}); err != nil {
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
				if !exists(i) {
					continue
				}
				if err := steps([]string{"networkctl", "reconfigure", i}); err != nil {
					return err
				}
			}
			for _, i := range now.Interfaces {
				if exists(i) && !unmanaged(i) {
					return fmt.Errorf("systemd-networkd gibt %s nicht ab", i)
				}
			}
		}
	}
	return nil
}

// unmanaged fragt systemd-networkd, mit etwas Geduld.
func unmanaged(i string) bool {
	for range 20 {
		s, _ := run("", "networkctl", "--no-legend", "list", i)
		if f := strings.Fields(s); len(f) > 0 && f[len(f)-1] == "unmanaged" {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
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
