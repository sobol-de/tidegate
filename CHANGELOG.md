# Änderungen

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
