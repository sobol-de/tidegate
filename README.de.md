<picture><source media="(prefers-color-scheme: dark)" srcset="docs/tidegate-logo-dunkel.svg"><img src="docs/tidegate-logo-hell.svg" alt="Tidegate" width="300"></picture>

# Tidegate

[English](README.md)

Kleine zonenbasierte Firewall für virtuelle Maschinen. Tidegate übersetzt Zonen, Regeln und Portfreigaben in nftables und bringt eine Weboberfläche mit. Ein einziges Go-Programm, keine Go-Abhängigkeiten.

**Status: Beta, nur zum Testen.** Eine unabhängige Sicherheitsprüfung gab es noch nicht, nur eine [interne](docs/sicherheitspruefung.md). Nicht als einzigen Schutz direkt am Internet einsetzen. Automatische Tests mit echtem Verkehr besteht er, Erfahrung im Dauerbetrieb fehlt noch.

## Funktionen

- Zonen, VLANs, Aliase, Regeln (erste passende gilt, Rest wird verworfen)
- NAT nach außen und Portfreigaben, auch aus dem LAN über die öffentliche Adresse
- Übersicht mit Durchsatz (1 Stunde bis 1 Jahr), Netzplan, Dienste- und Systemstatus
- Benachrichtigungen per E-Mail und Webhook (ntfy oder JSON) bei Störungen, mit Bremse bei wackeligen Leitungen
- Live-Ansicht gesperrter Verbindungen, daraus direkt Regeln erstellen
- Zwei-Faktor-Anmeldung, verschlüsseltes Backup, die letzten 30 Versionen
- DNS-Blocklisten mit Ausnahmen, täglich aktualisiert
- Neue Regeln müssen innerhalb von 60 Sekunden bestätigt werden, sonst kommen die alten zurück
- Internetzugang mit Zugangsdaten (PPPoE), fester Adresse oder DHCP, auf Wunsch mit VLAN-ID. Für PPPoE steht ein Modem oder ein Router im Modem-Betrieb davor.
- DHCP und DNS für innere Netze (dnsmasq), feste Zuordnungen, Geräteliste
- VPN für Geräte: WireGuard (QR-Code) und OpenVPN (Datei mit eigenem Zertifikat)
- VPN für Standorte: WireGuard und IPsec (IKEv2, strongSwan)
- SD-WAN: mehrere Internetanschlüsse mit Überwachung, Umschalten, Lastverteilung und Verkehrslenkung
- Trefferzähler, Änderungsprotokoll, optionale Protokollierung pro Regel (`journalctl -k -g tidegate`)
- Bei kaputter Konfiguration wird alles gesperrt

## Installation

Frische Debian-VM mit zwei Netzwerkkarten, amd64. Die Adressen beider Karten vorher in Debian einrichten, die LAN-Karte fest. Später lassen sie sich unter „Internet“ in der Oberfläche ändern.

    ip -br link                          # Namen der Karten
    sudo ./deploy/install.sh ens18 ens19 # WAN LAN

Nach der Installation sind Weboberfläche (Port 8443) und SSH nur aus dem LAN erreichbar. Halte die VM-Konsole offen. Der Browser warnt beim ersten Mal. Unter System → Zertifikat lädst du die eigene Zertifizierungsstelle der Firewall herunter und hinterlegst sie, danach ist die Warnung weg. Vergleiche vorher den Fingerabdruck mit `sudo tidegate cert` an der Konsole.

## Eigene Installations-ISO

    apt-get install -y xorriso
    ./deploy/build-iso.sh debian-13.x.x-amd64-netinst.iso tidegate.iso   # oder /dev/sr0

Die ISO installiert Debian und Tidegate fast ohne Fragen. Sie braucht während der Installation Internet über die erste Netzwerkkarte mit Verbindung. Beim ersten Start fragt ein Assistent auf der Konsole nach WAN, LAN und Passwort. Bis dahin ist jeder Zugriff aus dem Netz gesperrt.

## Docker

Tidegate läuft auch als Container mit eigenen Netzwerkkarten, siehe [DOCKER.md](DOCKER.md).

## Aktualisieren

In der Oberfläche unter System, Update: **Nach Updates suchen**, dann **Installieren**. Gesucht wird nur auf Knopfdruck, dabei sieht GitHub die öffentliche Adresse der Firewall. Antwortet die neue Version nicht, kommt die alte samt Konfiguration von selbst zurück. Ältere Versionen werden abgelehnt.

Jedes Archiv ist unterschrieben, Tidegate prüft das vor dem Einspielen zweimal. Die Schlüssel des Projekts sind ab Werk hinterlegt, sie liegen im Ordner `keys`. Verwalten kannst du sie als root an der Konsole:

    tidegate trust                       # anzeigen
    tidegate trust add "ssh-ed25519 ..." # hinzufügen
    tidegate trust remove SHA256:...     # entfernen, geht auch mit dem Namen

Einen entfernten Projektschlüssel trägt kein Update wieder ein. Ein Update läuft mit Root-Rechten, vertraue also nur Schlüsseln von Leuten, denen du voll vertraust.

Ohne Internet: `tidegate.tar.gz` und `tidegate.tar.gz.sig` von der Seite der Version laden und unter **Aus Datei** hochladen.

### Debian aktuell halten

Tidegate aktualisiert nur sich selbst. Sicherheitsupdates für Debian, also auch für OpenVPN, strongSwan und den Kernel, holt `unattended-upgrades`. ISOs ab 1.1.1 richten das ein, sonst einmalig:

    sudo apt install unattended-upgrades
    sudo dpkg-reconfigure -plow unattended-upgrades

### Von Hand

Neues Archiv entpacken und `sudo ./deploy/install.sh` ausführen. Konfiguration und Passwort bleiben erhalten, die Regeln gelten währenddessen weiter.

## Ausgesperrt?

An der VM-Konsole `/etc/tidegate/config.json` korrigieren, `tidegate check` ausführen, dann `systemctl restart tidegate`. Protokoll: `journalctl -u tidegate -u tidegate-web`. Neues Passwort: `tidegate passwd`. Handy mit dem zweiten Faktor verloren: `tidegate 2fa-off`.

## Bekannte Grenzen

- IPv6 ist experimentell und ab Werk aus. Es gibt keine Präfix-Delegation (DHCPv6-PD), kein IPv6 im VPN und in SD-WAN.
- Blocklisten wirken nur, wenn Geräte Tidegate als DNS-Server nutzen. Browser mit eigenem DNS (DoH) umgehen sie.
- Neue Sperrregeln trennen bestehende Verbindungen nicht (Live, Verbindungen trennen).
- Kein IDS.
- IPsec: nur IKEv2 mit gemeinsamem Schlüssel. Getestet mit strongSwan als Gegenstelle, mit anderen Herstellern noch nicht.
- SD-WAN lenkt nach Adressen und Ports, erkennt aber keine Anwendungen. Bei einem Ausfall bauen sich Verbindungen neu auf.
- PPPoE ist gegen einen nachgestellten Anbieter getestet, nicht an einem echten Anschluss. Es geht nur IPv4 über PPPoE, MTU höchstens 1492.
- Karten ohne Eintrag unter „Internet“ verwaltet das Betriebssystem (NetworkManager oder ifupdown). Mit systemd-networkd ist die Übernahme noch ungetestet. Im Container gibt es die Seite nicht.
- Der Verlauf wird alle 15 Minuten gespeichert. Nach einem Stromausfall fehlt höchstens das Stück seit dem letzten Speichern.
- Fällt die ganze Firewall aus, kann sie nichts melden. Dafür brauchst du eine Überwachung von außen. Wartende Meldungen gehen bei einem Neustart verloren.
- Ein Administrator, keine Rollen.
- Backups enthalten das Passwort der Oberfläche nicht.
- Tidegate direkt im System und Docker auf derselben VM vertragen sich nicht. Für Docker-Hosts gibt es den Container.

## Sicherheitsaufbau

- **Kern** (`tidegate serve`, root mit wenigen Rechten): Regeln, Dienste, Schlüssel, Anmeldung und Sitzungen. Nur über einen Unix-Socket erreichbar, den ausschließlich root und `tidegate-web` nutzen dürfen.
- **Weboberfläche** (`tidegate web`, Benutzer `tidegate-web`, keine Rechte, kein Zugriff auf `/etc/tidegate`): TLS, HTTP, statische Dateien. Leitet nur Anfragen mit Sitzung weiter, der Kern prüft sie noch einmal.
- **Updates** (`deploy/update.sh`): eigener Dienst, prüft die Unterschrift selbst.
- **Grenze der Trennung:** Wer den Webprozess übernimmt, sieht eingegebene Passwörter und Sitzungen von Administratoren, die sich danach anmelden. Er bekommt aber keine Root-Rechte und kommt nicht an die Schlüssel.

## Neue Version veröffentlichen

1. `VERSION`, `version` in `metrics.go`, `compose.yaml` und `CHANGELOG.md` anpassen und nach `main` bringen.
2. Auf GitHub unter Actions, Veröffentlichen, **Run workflow** starten und die Freigabe bestätigen.

GitHub testet, baut, unterschreibt und veröffentlicht. Der Schlüssel liegt als Secret `UPDATE_KEY` in der Umgebung `release`, sein öffentlicher Teil in `keys/github.pub`.

## Entwicklung

    CGO_ENABLED=0 go build -trimpath -o tidegate .   # Go 1.25 oder neuer
    go test ./...                                    # braucht ssh-keygen
    ./deploy/package.sh                              # Archiv für eine Veröffentlichung
    sudo python3 tests/netns.py                      # echter Verkehr in Namespaces

`config.go` prüft Eingaben, `ruleset.go` erzeugt die Regeln, `system.go` verändert den Kernel, `services.go` kümmert sich um DHCP, DNS und VPN, `auth.go`, `backup.go`, `live.go`, `blocklist.go`, `openvpn.go`, `sites.go` und `sdwan.go` um die gleichnamigen Teile, `qr.go` um QR-Codes, `manager.go` steuert Bestätigen und Zurückrollen, `split.go` trennt Kern und Webprozess, `update.go`, `release.go` und `trust.go` kümmern sich um Updates, `web.go` und `ui.html` sind die Oberfläche.

Lizenz: MIT. Die Schrift Archivo (`font.woff2`) steht unter der SIL Open Font License, siehe `FONT-LICENSE.txt`.
