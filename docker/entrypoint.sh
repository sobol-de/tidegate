#!/bin/sh
# Startet Tidegate im Container. WAN und LAN werden an ihren Adressen erkannt,
# weil Docker die Reihenfolge der Karten nicht garantiert.
set -eu
die() { echo "Tidegate: $*" >&2; exit 1; }
: "${WAN_ADDRESS:?fehlt, siehe .env}" "${LAN_ADDRESS:?fehlt, siehe .env}"

# Im Netz des Hosts würde Tidegate den Host aussperren.
if [ -d /sys/class/net/docker0 ]; then die "läuft im Netz des Hosts (network_mode: host). Das ist nicht erlaubt."; fi

# Docker schaltet die Weiterleitung vor dem Start ein. Bis die Regeln stehen, bleibt alles zu.
tidegate lock || die "Die Firewall-Regeln lassen sich nicht laden."

find_if() {
	i=$(ip -4 -o addr show | awk -v a="$1" '{split($4, x, "/"); if (x[1] == a) print $2}')
	[ -n "$i" ] || die "keine Netzwerkkarte mit $1. Stimmen die Werte in .env?"
	echo "$i"
}
wan=$(find_if "$WAN_ADDRESS")
lan=$(find_if "$LAN_ADDRESS")
[ "$wan" != "$lan" ] || die "WAN und LAN dürfen nicht im selben Netz sein."

# Feste Kartennamen, damit die Konfiguration nach einem Neustart noch passt.
rename() {
	[ "$1" = "$2" ] && return
	r=$(ip -4 route show dev "$1" | grep -v 'proto kernel' || true)
	ip link set "$1" down && ip link set "$1" name "$2" && ip link set "$2" up
	[ -z "$r" ] || echo "$r" | while read -r l; do ip route replace $l dev "$2" 2>/dev/null || true; done
}
if [ "$wan" != wan0 ] || [ "$lan" != lan0 ]; then
	rename "$wan" wan0
	rename "$lan" lan0
fi
# Docker setzt die Standardroute auf eines der Netze, sie muss ins WAN zeigen.
while ip route del default 2>/dev/null; do :; done
[ -z "${WAN_GATEWAY:-}" ] || ip route add default via "$WAN_GATEWAY" dev wan0

prefix=$(ip -4 -o addr show dev lan0 | awk '{print $4; exit}')
if [ ! -e /etc/tidegate/config.json ]; then
	dhcp=""
	case ${LAN_DHCP:-nein} in ja | yes | true | 1) dhcp=-dhcp ;; esac
	tidegate init -lan "$prefix" $dhcp ${ADMIN_IP:+-admin "$ADMIN_IP"} wan0 lan0
fi
tidegate boot || echo "Tidegate: Regeln fehlerhaft, alles bleibt gesperrt." >&2
if [ ! -e /etc/tidegate/auth.json ]; then
	echo "Noch kein Passwort. Setze es mit: docker compose exec tidegate tidegate passwd"
fi

# IPsec-Dienst: wartet untätig, bis ein IPsec-Standort eingerichtet ist.
charon-systemd >/dev/null 2>&1 &
n=0
while [ ! -S /var/run/charon.vici ] && [ $n -lt 20 ]; do sleep 0.2; n=$((n + 1)); done
# Weboberfläche ohne Rechte, wird bei einem Absturz neu gestartet
(while :; do
	setpriv --reuid=tidegate-web --regid=tidegate-web --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs tidegate web || true
	sleep 2
done) &
exec tidegate serve
