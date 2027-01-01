# Änderungen

## 1.2.2

Sicherheitsupdate nach einer zweiten Durchsicht des Codes. Bitte einspielen.

- „Andere abmelden“ verlängerte die eigene Sitzung und umging die erneute Passwortabfrage. Betrifft nur 1.2.1 und setzt eine gültige Sitzung voraus
- Lässt sich nicht einmal die Sperre laden, schaltet Tidegate die Weiterleitung im Kernel aus. Teilweise gescheitertes Zurückrollen wird angezeigt
- Ein gesperrtes OpenVPN-Zertifikat kann durch Zurückrollen nicht wieder gültig werden
- Die eigene Zertifizierungsstelle gilt nur noch für diese eine Firewall statt für alle privaten Netze. **Sie wird dabei ersetzt:** Wer die aus 1.2.1 schon hinterlegt hat, entfernt sie und hinterlegt die neue
- Übergabe der Netzwerkkarten: Jeder Schritt wird geprüft, „Neu verbinden“ umgeht keine Sperre mehr, systemd-networkd ist getestet
- Während eines Updates lassen sich keine Regeln ändern
- Der interne Socket wird nie mehr für alle geöffnet

Beta, nur zum Testen.

## 1.2.1

Sicherheitsupdate nach einer Durchsicht des Codes von 1.2.0 durch einen Dritten. Bitte einspielen.

- Scheitert das Zurückrollen, sperrt Tidegate alles, statt unbestätigte Regeln aktiv zu lassen, und versucht es alle 30 Sekunden erneut
- Die Schnittstelle einer PPPoE-Einwahl kann nicht mehr versehentlich in zwei Zonen landen
- Gibt das Betriebssystem eine Netzwerkkarte nicht ab, startet Tidegate dort nichts und stellt den alten Zustand wieder her
- Vergibt der Anbieter eine Adresse aus einem eigenen Netz, wird sie auch bei PPPoE abgelehnt und vom Gerät entfernt
- Anwenden, Backup einspielen, Updates, OpenVPN-Dateien und „Verbindungen trennen“ verlangen das Passwort, wenn die letzte Eingabe über 15 Minuten her ist
- Sitzungen enden nach 30 Minuten ohne Eingabe. Neu: „Andere abmelden“
- Neues Zertifikat für die Oberfläche, das zur Adresse passt. Unter System herunterladen und einmal hinterlegen, dann warnt der Browser nicht mehr
- Neue OpenVPN-Datei für ein Gerät ausstellen, die alte gilt dann sofort nicht mehr
- Die Seite Regeln zeigt, was automatisch vor den eigenen Regeln erlaubt ist
- Die ISO richtet automatische Sicherheitsupdates für Debian jetzt wirklich ein. Die Korrektur dazu in 1.1.1 war durch einen doppelten Eintrag wirkungslos
- Härtung: Skripte in der Oberfläche nur noch per Prüfsumme, nur ein Update gleichzeitig, engere Rechte am internen Socket

Nach dem Update warnt der Browser einmal wegen des neuen Zertifikats. Beta, nur zum Testen.

## 1.2.0

- Neue Seite „Internet“: Tidegate baut den Anschluss selbst auf, mit Zugangsdaten vom Anbieter (PPPoE), fester Adresse oder DHCP. Dazu VLAN-ID, MTU, eigene DNS-Server, Verbindungsstatus und „Neu verbinden“.
- Die LAN-Adresse lässt sich in der Oberfläche ändern, DHCP-Bereich und feste Geräte ziehen mit um
- Für solche Änderungen gibt es 5 statt 1 Minute zum Bestätigen, danach kommt die alte Einstellung zurück
- Meldung, wenn das Internet ausfällt, auch ohne SD-WAN
- SD-WAN erkennt eigene Routen jetzt auch, wenn das System ihnen einen Namen gibt

Nach dem Update bleibt alles, wie es war. Erst wenn du unter „Internet“ etwas einrichtest, übernimmt Tidegate die Netzwerkkarte vom Betriebssystem. PPPoE ist gegen einen nachgestellten Anbieter getestet, an einem echten Anschluss noch nicht. Beta, nur zum Testen.

## 1.1.1

Sicherheitsupdate nach einer internen Prüfung. Bitte einspielen.

- Backup verlangt jetzt das Passwort und den zweiten Faktor
- Rateversuche werden je Adresse gebremst, niemand kann mehr andere aussperren. Falsche 2FA-Codes sind begrenzt.
- Pakete mit gefälschtem Absender werden vor allen Regeln verworfen
- OpenVPN läuft ohne Root-Rechte, der Kern hat einen engeren Rahmen
- Container: Bis die Regeln stehen, ist alles gesperrt
- IPv6: Router-Ankündigungen gelten nur noch von außen
- Protokoll wächst nicht mehr unbegrenzt
- Neue ISOs holen Sicherheitsupdates für Debian von selbst

Alle Funde stehen in docs/sicherheitspruefung.md. Beta, nur zum Testen. Eine unabhängige Prüfung gab es noch nicht.

## 1.1.0

- Benachrichtigungen per E-Mail und Webhook (ntfy oder JSON): Dienste, Internetanschlüsse, VPN-Standorte, falsche Anmeldungen, volle Festplatte, Start und neue Versionen. Einrichten unter System.
- Der Verlauf übersteht Neustarts und reicht jetzt bis zu einem Jahr zurück
- Fertiges Docker-Abbild: ghcr.io/sobol-de/tidegate

Beta, nur zum Testen. Es gab noch kein Sicherheitsaudit.

## 1.0.1

- Updates per Klick: „Nach Updates suchen“ holt neue Versionen von GitHub und prüft ihre Unterschrift
- Die Schlüssel des Projekts sind ab Werk hinterlegt
- Neuer Name: Tidegate, vorher Heimwall

Beta, nur zum Testen. Es gab noch kein Sicherheitsaudit.
