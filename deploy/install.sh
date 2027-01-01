#!/bin/sh
# Installiert oder aktualisiert Tidegate auf Debian.
#   sudo ./deploy/install.sh WAN LAN    neu installieren oder von Hand aktualisieren
#   sh deploy/install.sh --update       aktualisieren (ohne Rückfragen)
#   sh deploy/install.sh --image        aus dem Debian-Installer, eingerichtet wird beim ersten Start
set -eu
umask 022
[ "$(id -u)" = 0 ] || { echo "Bitte als root starten."; exit 1; }
mode=normal
case ${1:-} in
--image | --update) mode=${1#--} ;;
*)
	if [ ! -e /etc/tidegate/config.json ]; then
		[ $# = 2 ] || { echo "Aufruf: $0 WAN LAN   (Namen zeigt: ip -br link)"; exit 1; }
		for i in "$1" "$2"; do [ -e "/sys/class/net/$i" ] || { echo "Schnittstelle $i gibt es nicht."; exit 1; }; done
	fi
	;;
esac
cd "$(dirname "$0")/.."

missing=""
for p in $(cat deploy/packages); do
	dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing="$missing $p"
done
if [ -n "$missing" ]; then
	export DEBIAN_FRONTEND=noninteractive
	apt-get update
	# shellcheck disable=SC2086
	apt-get install -y $missing
fi
# Der Debian-Dienst würde beim Neuladen auch unsere Regeln löschen.
systemctl disable nftables.service 2>/dev/null || true
[ $mode = image ] || systemctl stop nftables.service 2>/dev/null || true

# Die Weboberfläche läuft als eigener Benutzer ohne Rechte.
id tidegate-web >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin tidegate-web
install -d -m 0700 /etc/tidegate /var/lib/tidegate
install -d -m 0700 -o tidegate-web -g tidegate-web /var/lib/tidegate-web
for f in tls.crt tls.key; do # bis 0.7 lag das Zertifikat beim Kern
	if [ -e "/etc/tidegate/$f" ]; then
		[ -e "/var/lib/tidegate-web/$f" ] || install -m 0600 -o tidegate-web -g tidegate-web "/etc/tidegate/$f" "/var/lib/tidegate-web/$f"
		rm -f "/etc/tidegate/$f"
	fi
done

install -m 0755 tidegate /usr/local/sbin/tidegate
install -m 0755 deploy/setup.sh /usr/local/sbin/tidegate-setup
install -d -m 0755 /usr/local/lib/tidegate
install -m 0755 deploy/update.sh /usr/local/lib/tidegate/update.sh
install -m 0644 deploy/*.service deploy/*.path /etc/systemd/system/
printf '8021q\nwireguard\ntun\nxfrm_interface\nnfnetlink_log\npppoe\n' > /etc/modules-load.d/tidegate.conf
units="tidegate-boot.service tidegate.service tidegate-web.service tidegate-update.path tidegate-net.path"
if [ $mode = image ]; then
	dpkg-query -W -f='${Status}' unattended-upgrades | grep -q 'install ok installed' || apt-get install -y unattended-upgrades
	printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
	systemctl enable strongswan.service $units tidegate-setup.service serial-getty@ttyS0.service
	exit 0
fi
modprobe -a 8021q wireguard tun xfrm_interface nfnetlink_log pppoe || echo "Hinweis: Nicht alle Kernelmodule ließen sich laden."
systemctl daemon-reload
systemctl enable --now strongswan.service
[ -e /etc/tidegate/config.json ] || tidegate init "$1" "$2"
[ -e /etc/tidegate/auth.json ] || [ $mode = update ] || tidegate passwd
tidegate trust project
systemctl enable $units
systemctl start tidegate-net.path
systemctl restart tidegate.service tidegate-web.service
systemctl start tidegate-update.path
if [ $mode = normal ]; then
	if tidegate health -wait; then
		echo "Fertig, Version $(tidegate version) läuft. Weboberfläche aus dem LAN: https://<LAN-Adresse>:8443"
	else
		echo "Tidegate antwortet nicht. Protokoll: journalctl -u tidegate -u tidegate-web -n 50"
		exit 1
	fi
fi
