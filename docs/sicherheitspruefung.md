# Sicherheitsprüfungen

## Durchsicht durch einen Dritten, Januar 2027

Ein Dritter hat den Code von 1.2.0 gelesen und zwölf Punkte gemeldet, danach die Korrekturen in 1.2.1 noch einmal. Dabei fiel auf, dass eine davon selbst einen Fehler hatte. Der aktuelle Stand steckt in 1.2.2, siehe CHANGELOG.

**Gelesen, nicht angegriffen.** Es wurde nichts ausgeführt, kein Build, kein Test und kein Angriff auf eine laufende Firewall. Ein Penetrationstest steht weiter aus, Tidegate bleibt eine Beta.

Bewusst so geblieben:

- **Verwaltung, DNS und VPN-Ports** sind vor den eigenen Regeln erlaubt, damit eine falsche Regel niemanden aussperrt. Die Seite Regeln zeigt das jetzt an. Wer die Verwaltung enger fassen will, schaltet sie an der Zone aus und legt eigene Regeln an.
- **PPPoE prüft den Anbieter nicht.** Das sieht kaum ein Anbieter vor. Wer die Leitung zwischen Modem und Firewall kontrolliert, kann sich als Anbieter ausgeben, wie bei jedem Router.
- **Die eigene Zertifizierungsstelle** liegt beim Webdienst der Firewall. Sie darf nur die Namen und privaten Adressen dieser Firewall beglaubigen. Ob Browser diese Grenze beachten, hängt vom Browser ab. Wer das nicht will, legt eigene Dateien `tls.crt` und `tls.key` nach `/var/lib/tidegate-web`.
- **Im Notfall bleibt die Firewall selbst erreichbar wie zuvor**, wenn weder Regeln noch Sperre laden. Ausgeschaltet wird dann nur die Weiterleitung zwischen den Netzen.

## Interne Prüfung, Dezember 2026

Geprüft wurde Version 1.1.0, die Korrekturen stecken in 1.1.1.

**Das ist keine unabhängige Prüfung.** Der Code entstand mit Hilfe der KI Claude, und dieselbe KI hat ihn geprüft. Wer seinen eigenen Code prüft, übersieht leicht dieselben Denkfehler ein zweites Mal. Tidegate bleibt deshalb eine Beta.

## Was geprüft wurde

- Durchsicht des Go-Codes, der Skripte und der GitHub-Abläufe mit Blick auf Sicherheit
- Einschleusen von Schadtext in alle 85 Textfelder der Konfiguration (4.845 Versuche)
- Alle 25 API-Adressen ohne und mit falscher Anmeldung
- Fünf Parser mit Zufallsdaten, je 40 Sekunden
- Angriffe auf die laufende Firewall in Netzwerk-Namespaces: gefälschte Absender, Dauerraten, gefälschte Kopfzeilen, fremder Benutzer am internen Socket
- Shellcheck für alle Skripte

## Gefunden und behoben

| Nr. | Schwere | Fund | Korrektur in 1.1.1 |
|---|---|---|---|
| 1 | Mittel | Eine offene Sitzung reichte, um ein Backup mit allen VPN-Schlüsseln und dem Mailpasswort herunterzuladen | Backup verlangt Passwort und zweiten Faktor |
| 2 | Mittel | Wer die Anmeldeseite erreicht, konnte durch Dauerraten alle anderen von der Anmeldung aussperren | Bremse je Adresse statt für alle |
| 3 | Mittel | Mit bekanntem Passwort ließ sich der zweite Faktor in einigen Tagen erraten | Höchstens 10 falsche Codes je Viertelstunde |
| 4 | Mittel | Pakete mit gefälschtem Absender passten auf Regeln, die nur die Quelladresse und nicht die Zone einschränken. Betrifft vor allem UDP | Gefälschte Absender werden vor allen eigenen Regeln verworfen |
| 5 | Mittel | OpenVPN verarbeitete Pakete aus dem Internet mit Root-Rechten | Läuft nach dem Start als `nobody` |
| 6 | Mittel | Die ISO richtete keine automatischen Sicherheitsupdates für Debian ein | Die Korrektur war wirkungslos, wirksam erst ab 1.2.1 |
| 7 | Niedrig | Im Container war die Weiterleitung kurz vor dem Laden der Regeln offen | Alles ist gesperrt, bis die Regeln stehen |
| 8 | Niedrig | Ein Gerät im LAN konnte der Firewall per IPv6 eine falsche Route unterschieben | Router-Ankündigungen gelten nur noch von außen |
| 9 | Niedrig | Das Protokoll wuchs unbegrenzt | Wechselt bei 2 MB, die vorige Datei bleibt |
| 10 | Niedrig | WireGuard-Schlüssel durften Zeilenumbrüche enthalten und so die Konfigurationsdatei beschädigen | Strenge Prüfung |
| 11 | Härtung | Der Kern durfte mehr Systemaufrufe als nötig | Engerer systemd-Rahmen |

Zu 1 bis 5 sowie 9 und 10 gibt es dauerhafte Tests. 6, 7 und 8 sind im Code geändert, aber nicht durch einen eigenen Angriffstest belegt.

## Bekannt und nicht behoben

- **Bestehende Verbindungen** laufen weiter, wenn eine neue Regel sie verbietet. Unter Live hilft „Verbindungen trennen“.
- **DNS-Rebinding** filtert Tidegate nicht, weil das interne Namen vorgelagerter Router stören würde.
- **Der Kern läuft als root**, mit eingeschränkten Rechten. Eine Lücke dort wäre schwerwiegend.
- **Wer eine Sitzung kapert**, kann Regeln ändern, solange die letzte Passworteingabe keine 15 Minuten her ist. Sitzungen enden nach 30 Minuten ohne Eingabe, spätestens nach 8 Stunden.
- **Keine Angriffserkennung** und keine Grenze für Verbindungen je Gerät.

## Nicht geprüft

- Abhängigkeiten auf bekannte Lücken mit `govulncheck`. Tidegate nutzt nur die Go-Standardbibliothek, der Ablauf „Test“ auf GitHub prüft sie ab 1.1.1 mit.
- nftables, dnsmasq, WireGuard, OpenVPN, strongSwan und der Linux-Kernel selbst
- Verhalten unter hoher Last und gegen gezielte Überlastungsangriffe
- Der komplette Installationsdurchlauf der ISO
