#!/bin/sh
# Einrichtung beim ersten Start. Später von Hand: sudo tidegate-setup
# Bis hier fertig ist, sperrt tidegate-boot jeden Zugriff aus dem Netz.
set -eu
DIR=${TIDEGATE_DIR:-/etc/tidegate}
NETCONF=${TIDEGATE_NETCONF:-/etc/network/interfaces}
[ "$(id -u)" = 0 ] || { echo "Bitte mit sudo starten."; exit 1; }
[ ! -e "$DIR/config.json" ] || { echo "Tidegate ist schon eingerichtet. Alles Weitere geht in der Weboberfläche."; exit 1; }
trap 'stty echo 2>/dev/null || true' EXIT INT TERM

ask() { # Frage, Vorgabe -> $REPLY_
	if [ -n "$2" ]; then printf '%s [%s]: ' "$1" "$2"; else printf '%s: ' "$1"; fi
	read -r REPLY_ || { echo; echo "Abgebrochen."; exit 1; }
	[ -n "$REPLY_" ] || REPLY_=$2
}
secret() {
	printf '%s: ' "$1"
	stty -echo 2>/dev/null || true
	read -r REPLY_ || exit 1
	stty echo 2>/dev/null || true
	echo
}
yes_() { ask "$1 (j/n)" "$2"; case $REPLY_ in [jJyY]*) return 0 ;; esac; return 1; }
cidr() { echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$'; }
addr() { echo "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; }

nics=""
for d in /sys/class/net/*; do
	n=$(basename "$d")
	[ "$n" != lo ] && { [ -e "$d/device" ] || [ -n "${TIDEGATE_ANYNIC:-}" ]; } || continue
	ip link set "$n" up 2>/dev/null || true
	nics="$nics $n"
done
sleep 2
set -- $nics
echo
echo "=== Tidegate einrichten ==="
if [ $# -lt 2 ]; then
	echo "Tidegate braucht zwei Netzwerkkarten, gefunden: $#."
	echo "Schalte den Rechner aus, füge eine zweite Karte hinzu und starte neu."
	exit 1
fi

while :; do
	echo
	echo "Netzwerkkarten:"
	k=1
	for n in $nics; do
		link="kein Kabel"
		[ "$(cat "/sys/class/net/$n/carrier" 2>/dev/null || echo 0)" = 1 ] && link="verbunden"
		printf '  %d) %-10s %s  %s\n' $k "$n" "$(cat "/sys/class/net/$n/address")" "$link"
		k=$((k + 1))
	done
	pick() { # Frage, Vorgabe
		while :; do
			ask "$1" "$2"
			case $REPLY_ in '' | *[!0-9]*) ;; *) if [ "$REPLY_" -ge 1 ] && [ "$REPLY_" -le "$count" ]; then
				PICK=$(echo $nics | cut -d' ' -f"$REPLY_")
				return
			fi ;; esac
			echo "Bitte eine Nummer aus der Liste."
		done
	}
	count=$#
	echo
	pick "Welche Karte führt ins Internet (WAN)?" 1
	wan=$PICK
	pick "Welche Karte führt ins eigene Netz (LAN)?" 2
	lan=$PICK
	[ "$wan" != "$lan" ] || { echo "WAN und LAN müssen verschiedene Karten sein."; continue; }

	wanaddr=dhcp
	if yes_ "WAN-Adresse automatisch per DHCP?" j; then :
	elif ! yes_ "Feste WAN-Adresse jetzt eintragen? (n: Zugangsdaten vom Anbieter, später in der Weboberfläche unter Internet)" j; then
		wanaddr=web
	else
		while :; do ask "WAN-Adresse, z. B. 192.168.1.2/24" ""; cidr "$REPLY_" && break; done
		wanaddr=$REPLY_
		while :; do ask "Gateway" ""; addr "$REPLY_" && break; done
		wangw=$REPLY_
		while :; do ask "DNS-Server" "$wangw"; addr "$REPLY_" && break; done
		wandns=$REPLY_
	fi
	while :; do ask "LAN-Adresse der Firewall" 10.10.10.1/24; cidr "$REPLY_" && break; done
	lanaddr=$REPLY_
	dhcp=""
	if yes_ "Adressen im LAN automatisch vergeben (DHCP)? Nur, wenn dort kein anderer DHCP-Server läuft" j; then dhcp=-dhcp; fi
	echo "Die Weboberfläche ist nur aus dem LAN erreichbar. Auf Wunsch zusätzlich von einem Rechner auf der WAN-Seite."
	while :; do ask "Dessen IP-Adresse (leer: keiner)" ""; [ -z "$REPLY_" ] || addr "$REPLY_" || continue; break; done
	admin=$REPLY_

	echo
	echo "  WAN: $wan ($wanaddr)"
	echo "  LAN: $lan ($lanaddr)${dhcp:+, mit DHCP}"
	echo "  Verwaltung: LAN${admin:+ und $admin}"
	yes_ "Stimmt das?" j && break
done

while :; do
	echo
	secret "Passwort für die Weboberfläche (mindestens 12 Zeichen)"
	pw=$REPLY_
	secret "Noch einmal"
	[ "$pw" = "$REPLY_" ] || { echo "Die Eingaben sind verschieden."; continue; }
	install -d -m 0700 "$DIR"
	printf '%s\n' "$pw" | tidegate -dir "$DIR" passwd 2>/dev/null && break
	echo "Das Passwort ist zu kurz."
done
pw=""

{
	echo "# Von tidegate-setup angelegt"
	echo "source /etc/network/interfaces.d/*"
	echo
	echo "auto lo"
	echo "iface lo inet loopback"
	echo
	echo "auto $wan"
	if [ "$wanaddr" = dhcp ]; then
		echo "iface $wan inet dhcp"
	elif [ "$wanaddr" = web ]; then
		echo "iface $wan inet manual"
	else
		printf 'iface %s inet static\n\taddress %s\n\tgateway %s\n' "$wan" "$wanaddr" "$wangw"
	fi
	echo
	printf 'auto %s\niface %s inet static\n\taddress %s\n' "$lan" "$lan" "$lanaddr"
} > "$NETCONF.neu"
[ ! -e "$NETCONF" ] || cp "$NETCONF" "$NETCONF.vor-tidegate"
mv "$NETCONF.neu" "$NETCONF"
[ "$wanaddr" = dhcp ] || [ "$wanaddr" = web ] || echo "nameserver $wandns" > "${TIDEGATE_RESOLV:-/etc/resolv.conf}"

echo
echo "Netzwerk wird eingerichtet ..."
for n in $wan $lan; do ip addr flush dev "$n" 2>/dev/null || true; done
systemctl restart networking.service || echo "Das Netzwerk meldet einen Fehler, siehe: journalctl -u networking"
tidegate -dir "$DIR" init -lan "$lanaddr" $dhcp ${admin:+-admin "$admin"} "$wan" "$lan"
systemctl restart tidegate-boot.service
systemctl --no-block restart tidegate.service tidegate-web.service

echo
echo "Fertig. Tidegate läuft."
echo "  Aus dem LAN:  https://${lanaddr%/*}:8443"
if [ -n "$admin" ]; then
	w=$(ip -4 -o addr show dev "$wan" scope global | awk '{print $4; exit}')
	[ -z "$w" ] || echo "  Von $admin:  https://${w%/*}:8443"
fi
[ "$wanaddr" != web ] || echo "Die Zugangsdaten trägst du dort im Menü Internet ein."
echo "Der Browser warnt beim ersten Mal, weil das Zertifikat selbst erstellt ist."
echo
