# Änderungen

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
