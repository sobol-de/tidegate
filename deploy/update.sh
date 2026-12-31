#!/bin/sh
# Spielt ein signiertes Update ein, gestartet von tidegate-update.path.
# Prüft alles selbst noch einmal. Antwortet Tidegate danach nicht, kommt die alte Version zurück.
set -eu
umask 077
U=/var/lib/tidegate/update
OLD=/var/lib/tidegate/previous
MARK=/run/tidegate-update.running
UNITS="tidegate.service tidegate-boot.service tidegate-setup.service tidegate-web.service tidegate-update.service tidegate-update.path tidegate-net.service tidegate-net.path"
work=$(mktemp -d /var/lib/tidegate/work.XXXXXX)
trap 'rm -rf "$work" "$MARK"' EXIT

result() { # ok version Meldung
	printf '{"ok":%s,"version":"%s","time":%s,"error":"%s"}\n' "$1" "$2" "$(date +%s)" "$3" > "$U/result.tmp"
	mv "$U/result.tmp" "$U/result.json"
	echo "Update $2: ${3:-erfolgreich}"
}

mv "$U/update.tar.gz" "$U/update.tar.gz.sig" "$work/" 2>/dev/null || true
new=$(head -c 20 "$U/ready" | tr -cd '0-9.')
echo "$new" > "$MARK"
rm -f "$U/ready"
cd "$work"

# Geprüft wird die eigene Kopie, mit dem noch installierten Programm.
if ! v=$(tidegate verify update.tar.gz update.tar.gz.sig 2>/dev/null); then
	result false "$new" "Die Unterschrift ist ungültig."
	exit 1
fi
new=$(echo "$v" | tr -cd '0-9.')
cur=$(tidegate version)
if [ "$new" = "$cur" ] || [ "$(printf '%s\n%s\n' "$new" "$cur" | sort -V | tail -1)" != "$new" ]; then
	result false "$new" "Die Version ist nicht neuer als $cur."
	exit 1
fi
tar xzf update.tar.gz --no-same-owner

# Stand für den Rückweg
rm -rf "$OLD"
mkdir -p "$OLD/units" "$OLD/lib"
cp -p /usr/local/sbin/tidegate /usr/local/sbin/tidegate-setup "$OLD/"
cp -p /usr/local/lib/tidegate/* "$OLD/lib/"
for u in $UNITS; do cp -p "/etc/systemd/system/$u" "$OLD/units/" 2>/dev/null || true; done
cp -p /etc/tidegate/config.json /etc/tidegate/auth.json "$OLD/"

if sh tidegate/deploy/install.sh --update > "$U/log" 2>&1 && [ "$(tidegate version)" = "$new" ] && tidegate health -wait; then
	result true "$new" ""
	exit 0
fi

echo "Update fehlgeschlagen, Version $cur kommt zurück."
systemctl stop tidegate-web.service tidegate.service || true
install -m 0755 "$OLD/tidegate" /usr/local/sbin/tidegate
install -m 0755 "$OLD/tidegate-setup" /usr/local/sbin/tidegate-setup
cp -p "$OLD"/lib/* /usr/local/lib/tidegate/
cp -p "$OLD"/units/* /etc/systemd/system/
cp -p "$OLD/config.json" "$OLD/auth.json" /etc/tidegate/
systemctl daemon-reload
systemctl restart tidegate-boot.service tidegate.service tidegate-web.service || true
if tidegate health -wait; then
	result false "$new" "Die neue Version lief nicht. Version $cur ist wieder aktiv."
else
	result false "$new" "Weder die neue noch die alte Version antwortet. Bitte an der Konsole prüfen."
fi
exit 1
