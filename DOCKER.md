# Tidegate als Docker-Container

Der Container bekommt eigene Netzwerkkarten für WAN und LAN (macvlan). Der Docker-Host selbst wird nicht verändert und auch nicht geschützt. `network_mode: host` lehnt Tidegate ab, weil es den Host aussperren würde.

## Voraussetzungen

- Linux-Host mit Docker Engine und Compose. Docker Desktop unter Windows und macOS geht nicht.
- Zwei Netzwerkkarten per Kabel, eine Richtung Router, eine fürs LAN. macvlan geht nicht über WLAN.
- Ist der Host selbst eine VM, muss der Hypervisor zusätzliche MAC-Adressen erlauben. In Proxmox: MAC-Filter der VM-Firewall ausschalten, falls die Firewall für die VM aktiv ist. In VMware: „Promiscuous mode“ und „Forged transmits“ erlauben.

Kernelmodule auf dem Host einmalig laden, auch nach jedem Neustart:

    printf 'wireguard\ntun\nxfrm_interface\nnfnetlink_log\n8021q\nmacvlan\n' | sudo tee /etc/modules-load.d/tidegate-docker.conf
    sudo systemctl restart systemd-modules-load

Die LAN-Karte des Hosts braucht keine IP-Adresse. Hat sie eine, ist der Host von dort an Tidegate vorbei erreichbar.

## Starten

    tar xzf tidegate.tar.gz && cd tidegate
    cp .env.example .env          # und anpassen
    docker compose up -d
    docker compose exec tidegate tidegate passwd

Danach ist die Weboberfläche unter `https://LAN_ADDRESS:8443` erreichbar, aus dem WAN nur vom Rechner in `ADMIN_IP`.

**Nicht wundern:** Vom Docker-Host selbst erreichst du den Container nicht. Das ist bei macvlan so. Nimm einen anderen Rechner im LAN oder WAN.

`LAN_DHCP` und `ADMIN_IP` gelten nur beim ersten Start, danach zählt die Weboberfläche. Adressen von WAN und LAN änderst du in `.env`, gefolgt von `docker compose up -d`.

## Betrieb

    docker compose logs -f                              # Protokoll
    docker compose exec tidegate tidegate 2fa-off       # Handy verloren
    docker compose pull && docker compose up -d         # neue Version, siehe unten
    docker compose down                                 # anhalten, die Konfiguration bleibt

Zum Aktualisieren trägst du in `compose.yaml` bei `image` die neue Version ein und führst den Befehl oben aus. Welche es gibt, steht auf der Seite der [Versionen](https://github.com/sobol-de/tidegate/releases). Das Abbild gibt es für amd64. Du kannst es auch selbst bauen:

    docker compose -f compose.yaml -f compose.build.yaml up -d --build

Die Konfiguration liegt im Volume `config`, der Verlauf in `state`. `docker compose down -v` löscht beides. Steht der Container, haben die Geräte im LAN kein Internet, es wird also nichts ungeschützt weitergeleitet.

## Unterschiede zur VM

- Die WAN-Adresse muss fest sein, DHCP geht nicht.
- Regeln gelten nur für Verkehr durch den Container, nicht für andere Container auf dem Host.
- Weitere Karten, etwa für SD-WAN, ergänzt du in `compose.yaml` als zusätzliches Netz.
- IPv6 brauchst du zusätzlich als `sysctls` in `compose.yaml`: `net.ipv6.conf.all.forwarding: 1`.
- Prozessor, Speicher und Laufzeit in der Übersicht sind die Werte des Hosts.
