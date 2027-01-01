<picture><source media="(prefers-color-scheme: dark)" srcset="docs/tidegate-logo-dunkel.svg"><img src="docs/tidegate-logo-hell.svg" alt="Tidegate" width="300"></picture>

# Tidegate

[Deutsch](README.de.md)

A small zone-based firewall for virtual machines. Tidegate turns zones, rules and port forwards into nftables and comes with a web interface. One Go program, no Go dependencies.

**Status: beta, for testing only.** There has been no independent security audit, only an [internal review](docs/sicherheitspruefung.md) (in German). Do not use it as your only protection facing the internet. It has passed automated tests with real traffic, but no long-term use yet.

The web interface and most code comments are in German.

![Overview](docs/overview.png)

## Features

- Zones, VLANs, aliases and rules. The first match wins, everything else is dropped.
- Outbound NAT and port forwards, including hairpin NAT
- New rules must be confirmed within 60 seconds, otherwise the old ones come back
- Internet access via PPPoE, static address or DHCP, optional VLAN tag. PPPoE needs a modem or a router in bridge mode in front.
- DHCP and DNS (dnsmasq), fixed leases, DNS blocklists
- VPN for devices (WireGuard, OpenVPN) and sites (WireGuard, IPsec IKEv2)
- Multi-WAN with monitoring, failover, load balancing and policy routing
- Live view of blocked connections, throughput history up to one year, audit log
- Alerts by email and webhook (ntfy or JSON)
- Two-factor login, encrypted backups, the last 30 configurations
- One-click updates with signature checks and automatic rollback
- A broken configuration locks everything down

## Installation

You need a fresh Debian 13 VM (amd64) with two network cards. Configure both addresses in Debian first and give the LAN card a static one. You can switch to PPPoE or other addresses later on the “Internet” page. Download `tidegate.tar.gz` from the [latest release](https://github.com/sobol-de/tidegate/releases/latest), then:

    tar xzf tidegate.tar.gz
    ip -br link                                   # card names
    sudo ./tidegate/deploy/install.sh ens18 ens19 # WAN LAN

**Never run this on a hypervisor host.** It would lock you out and could cut off your other VMs.

Afterwards the web interface (`https://<LAN address>:8443`) and SSH are reachable from the LAN only, so keep the VM console open. The browser warns at first. Download the firewall's own certificate authority under System, compare the fingerprint with `sudo tidegate cert` on the console and trust it on your device to get rid of the warning.

You can also [build an installer ISO](README.de.md#eigene-installations-iso) or [run it in Docker](DOCKER.md) (both in German).

## Updates

System → Update → **Nach Updates suchen** (check for updates), then **Installieren** (install). Tidegate only checks when you press the button. Every archive is signed, and Tidegate verifies it against the keys in `keys/` before installing. If the new version does not respond, the old one is restored.

## Locked out?

On the VM console, fix `/etc/tidegate/config.json`, run `tidegate check`, then `systemctl restart tidegate`. Reset the password with `tidegate passwd`, turn off the second factor with `tidegate 2fa-off`.

## Design

- **Core** (`tidegate serve`): root with few capabilities. Handles rules, services, keys and logins. Reachable only through a Unix socket.
- **Web** (`tidegate web`): unprivileged user. Handles TLS and HTTP and cannot read `/etc/tidegate`.
- **Updater** (`deploy/update.sh`): a separate service that verifies the signature again.

## Development

    CGO_ENABLED=0 go build -trimpath -o tidegate .   # Go 1.25 or newer
    go test ./...                                    # needs ssh-keygen
    sudo python3 tests/netns.py                      # real traffic in network namespaces
    sudo python3 tests/links.py                      # PPPoE, DHCP and static addresses

Known limits and more details are in the [German README](README.de.md). Please report security problems privately, see [SECURITY.md](SECURITY.md).

License: MIT. The Archivo font (`font.woff2`) is under the SIL Open Font License, see `FONT-LICENSE.txt`.
