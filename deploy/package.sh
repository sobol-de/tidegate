#!/bin/sh
# Baut Tidegate und packt das Archiv für eine Veröffentlichung.
# Unterschreiben: ssh-keygen -Y sign -f SCHLÜSSEL -n tidegate-update tidegate.tar.gz
set -eu
cd "$(dirname "$0")/.."
chmod 755 deploy/*.sh docker/*.sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o tidegate .
[ "$(cat VERSION)" = "$(./tidegate version)" ] || { echo "VERSION und metrics.go nennen verschiedene Versionen."; exit 1; }
cd ..
tar czf tidegate.tar.gz --exclude=.git --exclude=.github --exclude=.env tidegate
sha256sum tidegate.tar.gz
