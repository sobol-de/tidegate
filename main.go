// Tidegate ist eine kleine zonenbasierte Firewall auf Basis von nftables.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const usage = `tidegate [-dir /etc/tidegate] BEFEHL

  init WAN LAN   Startkonfiguration mit zwei Schnittstellen anlegen
  passwd         Passwort der Weboberfläche setzen (liest eine Zeile von stdin)
  2fa-off        zweiten Faktor ausschalten (Handy verloren)
  check          Konfiguration prüfen
  render         erzeugte nftables-Regeln ausgeben
  boot           nur die Regeln laden (früh beim Systemstart)
  serve          Kern starten (als root)
  web            Weboberfläche starten (als tidegate-web)
  trust          Schlüssel für signierte Updates anzeigen
  trust add KEY  Schlüssel hinzufügen
  trust remove X Schlüssel entfernen (Fingerabdruck oder Name)
  verify A S     Archiv und Unterschrift prüfen
`

func main() {
	log.SetFlags(0)
	if p := os.Getenv("TIDEGATE_LINK"); p != "" { // von pppd oder udhcpc aufgerufen
		if err := linkHook(p); err != nil {
			log.Fatal("Anschluss: ", err)
		}
		return
	}
	dir := flag.String("dir", defaultDir, "Konfigurationsordner")
	addr := flag.String("listen", fmt.Sprintf(":%d", webPort), "Adresse der Weboberfläche")
	sock := flag.String("sock", defaultSock, "Verbindung zwischen Kern und Weboberfläche")
	web := flag.String("webdir", defaultWeb, "Ordner des Webprozesses (Zertifikat)")
	timeout := flag.Duration("confirm", 60*time.Second, "Zeit bis zum automatischen Zurückrollen")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	path := filepath.Join(*dir, "config.json")
	if err := command(*dir, path, *addr, *sock, *web, *timeout); err != nil {
		log.Fatal("Fehler: ", err)
	}
}

func command(dir, path, addr, sock, web string, timeout time.Duration) error {
	switch flag.Arg(0) {
	case "init":
		f := flag.NewFlagSet("init", flag.ExitOnError)
		lanAddr := f.String("lan", "", "Adresse im LAN, z. B. 10.10.10.1/24 (für -dhcp)")
		dhcp := f.Bool("dhcp", false, "DHCP und DNS im LAN einschalten")
		admin := f.String("admin", "", "diese Adresse darf Tidegate auch vom WAN aus verwalten")
		f.Parse(flag.Args()[1:])
		if f.NArg() != 2 {
			return fmt.Errorf("Aufruf: tidegate init [-lan ADRESSE] [-dhcp] [-admin IP] WAN LAN")
		}
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s gibt es schon", path)
		}
		c := starter(f.Arg(0), f.Arg(1))
		if *admin != "" {
			c.Rules = append([]Rule{{ID: "admin", Enabled: true, Action: "accept", From: "wan", To: "firewall", Source: *admin, Protocol: "tcp", Ports: fmt.Sprintf("22,%d", webPort), Comment: "Verwaltung vom WAN"}}, c.Rules...)
		}
		if *dhcp {
			start, end, err := dhcpRange(*lanAddr)
			if err != nil {
				return err
			}
			c.Services = []Service{{Interface: f.Arg(1), DHCP: true, Start: start, End: end, Hours: 12}}
		}
		if err := c.Validate(); err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return c.save(path)
	case "passwd":
		fmt.Fprint(os.Stderr, "Neues Passwort (mindestens 12 Zeichen): ")
		// Am Terminal nicht mitlesen lassen. Ohne Terminal schlägt stty fehl, das ist in Ordnung.
		tty := func(a string) {
			c := exec.Command("stty", a)
			c.Stdin = os.Stdin
			c.Run()
		}
		tty("-echo")
		l, err := bufio.NewReader(os.Stdin).ReadString('\n')
		tty("echo")
		fmt.Fprintln(os.Stderr)
		if l == "" && err != nil {
			return err
		}
		return setPassword(dir, strings.TrimRight(l, "\r\n"))
	case "health":
		c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // nur der eigene Rechner
		if flag.Arg(1) == "-wait" {
			return waitHealth(c, 60*time.Second)
		}
		return checkHealth(c)
	case "trust":
		return trustCommand(dir, flag.Args()[1:])
	case "verify":
		if flag.NArg() != 3 {
			return fmt.Errorf("Aufruf: tidegate verify ARCHIV SIGNATUR")
		}
		b, err := os.ReadFile(flag.Arg(1))
		if err != nil {
			return err
		}
		if err := verifySig(dir, b, flag.Arg(2)); err != nil {
			return err
		}
		v, err := archiveVersion(b)
		if err == nil {
			fmt.Println(v)
		}
		return err
	case "cert": // zum Vergleich, bevor jemand dem Zertifikat vertraut
		_, a := os.Stat(filepath.Join(web, "ca.pem"))
		_, b := os.Stat(filepath.Join(web, "tls.crt"))
		if a != nil && b != nil { // nicht hier anlegen: Die Datei gehört dem Webbenutzer.
			return errors.New("noch kein Zertifikat, starte zuerst die Weboberfläche")
		}
		c, err := newCerts(web)
		if err != nil {
			return err
		}
		fmt.Println(c.fingerprint())
		return nil
	case "web":
		return serveWeb(addr, sock, web)
	case "version":
		fmt.Println(version)
		return nil
	case "2fa-off":
		a, err := readAuth(dir)
		if err != nil {
			return err
		}
		a.TOTP, a.LastStep = nil, 0
		return a.save(dir)
	case "check", "render":
		c, err := loadConfig(path)
		if err != nil {
			return err
		}
		s, err := c.Render()
		if err != nil {
			return err
		}
		if flag.Arg(0) == "render" {
			fmt.Print(s)
			return nil
		}
		return (&linux{}).Check(s)
	case "ipsec": // für Tests und zur Fehlersuche, zeigt den Schlüssel
		c, err := loadConfig(path)
		if err == nil {
			fmt.Print(c.swanctlConf())
		}
		return err
	case "net-handover": // von tidegate-net.service gestartet
		return handover()
	case "lock": // alles sperren, bis die Regeln geladen sind
		return (&linux{}).Load(lockdown)
	case "boot":
		c, err := loadConfig(path)
		if err == nil {
			var s string
			if s, err = c.Render(); err == nil {
				err = (&linux{}).Load(s)
			}
		}
		if err != nil {
			if e := (&linux{}).Load(lockdown); e != nil {
				return e
			}
			return fmt.Errorf("alles gesperrt: %w", err)
		}
		return nil
	case "serve":
		s := &Server{dir: dir, sessions: map[string]*session{}}
		s.m = &Manager{sys: newLinux(dir, s.audit), path: path, timeout: timeout, audit: s.audit}
		s.metrics.dir = filepath.Join(stateDir(dir), "verlauf")
		s.metrics.load()
		s.notify.init(dir, func(e string) { s.audit("system", e) })
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
		go func() {
			<-stop
			s.metrics.save(true)
			os.Exit(0) // Regeln und Tunnel bleiben im Kernel
		}()
		go s.live.run()
		go s.metrics.run(func() uint64 { return s.m.sys.Counters()["d_drop"].Packets })
		if err := s.m.Start(); err != nil {
			return err
		}
		go s.notify.run(s)
		return s.listenCore(sock)
	}
	flag.Usage()
	os.Exit(2)
	return nil
}

// dhcpRange schlägt einen Bereich vor, der die eigene Adresse nicht enthält.
func dhcpRange(lan string) (string, string, error) {
	p, err := netip.ParsePrefix(lan)
	if err != nil || !p.Addr().Is4() || p.Bits() > 28 {
		return "", "", fmt.Errorf("DHCP braucht eine LAN-Adresse wie 10.10.10.1/24")
	}
	b := p.Masked().Addr().As4()
	base, size := binary.BigEndian.Uint32(b[:]), uint32(1)<<(32-p.Bits())
	lo, hi := base+100, base+200
	if size < 256 {
		lo, hi = base+size/2, base+size-2
	}
	at := func(n uint32) netip.Addr { return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, n))) }
	if own := p.Addr(); !own.Less(at(lo)) && !at(hi).Less(own) { // Adresse liegt mitten drin
		o := own.As4()
		if n := binary.BigEndian.Uint32(o[:]); n-lo > hi-n {
			hi = n - 1
		} else {
			lo = n + 1
		}
	}
	return at(lo).String(), at(hi).String(), nil
}

func starter(wan, lan string) *Config {
	return &Config{
		Zones: []Zone{
			{Name: "wan", Interfaces: []string{wan}, Masquerade: true},
			{Name: "lan", Interfaces: []string{lan}, Management: true},
		},
		VLANs: []VLAN{}, Aliases: []Alias{}, PortForwards: []PortForward{},
		Services: []Service{}, Hosts: []Host{},
		Rules: []Rule{{ID: "lanout", Enabled: true, Action: "accept", From: "lan", To: "wan", Protocol: "any", Comment: "LAN ins Internet"}},
	}
}
