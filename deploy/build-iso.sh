#!/bin/sh
# Baut aus einer Debian-netinst-ISO (amd64) eine Tidegate-Installations-ISO.
#   ./deploy/build-iso.sh QUELLE [ZIEL]
# QUELLE ist eine ISO-Datei oder das CD-Laufwerk (/dev/sr0). Braucht xorriso.
set -eu
[ $# -ge 1 ] || { echo "Aufruf: $0 debian-13.x.x-amd64-netinst.iso [tidegate.iso]"; exit 1; }
src=$1
out=$(realpath -m "${2:-tidegate.iso}")
command -v xorriso >/dev/null || { echo "Es fehlt xorriso: apt-get install -y xorriso"; exit 1; }
[ -r "$src" ] || { echo "$src ist nicht lesbar."; exit 1; }
src=$(realpath "$src")
cd "$(dirname "$0")/.."
[ -x tidegate ] || { echo "Das Programm tidegate fehlt, bitte erst bauen."; exit 1; }
[ ! -e "$out" ] || { echo "$out gibt es schon."; exit 1; }
tmp=$(mktemp -d "$(dirname "$out")/.tidegate-iso.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
if [ -b "$src" ]; then
	echo "Lese $src ..."
	dd if="$src" of="$tmp/src.iso" bs=2M status=none
	src=$tmp/src.iso
fi

x() { xorriso -report_about SORRY "$@"; }
for f in /install.amd/vmlinuz /install.amd/initrd.gz /isolinux/isolinux.cfg /boot/grub/grub.cfg /md5sum.txt; do
	[ -n "$(x -indev "$src" -find "$f" -maxdepth 0 2>/dev/null)" ] || { echo "Das ist keine Debian-netinst-ISO für amd64, es fehlt $f."; exit 1; }
done

ver=$(./tidegate version)
args="auto=true priority=critical locale=de_DE.UTF-8 keyboard-configuration/xkb-keymap=de netcfg/choose_interface=auto file=/cdrom/preseed.cfg"
mkdir "$tmp/new"
sed "s/@PACKAGES@/$(cat deploy/packages)/" deploy/preseed.cfg > "$tmp/new/preseed.cfg"
cat > "$tmp/new/isolinux.cfg" <<EOF
ui vesamenu.c32
prompt 0
timeout 0
menu title Tidegate $ver
label tidegate
	menu label Tidegate installieren (loescht die Festplatte)
	menu default
	kernel /install.amd/vmlinuz
	append initrd=/install.amd/initrd.gz vga=788 $args ---
label debian
	menu label Nur Debian installieren
	kernel /install.amd/vmlinuz
	append initrd=/install.amd/initrd.gz vga=788 ---
label rescue
	menu label Rettungssystem
	kernel /install.amd/vmlinuz
	append initrd=/install.amd/initrd.gz vga=788 rescue/enable=true ---
EOF
cat > "$tmp/new/grub.cfg" <<EOF
set timeout=-1
set default=0
set menu_color_highlight=white/cyan
menuentry "Tidegate $ver installieren (loescht die Festplatte)" {
	linux /install.amd/vmlinuz vga=788 $args ---
	initrd /install.amd/initrd.gz
}
menuentry "Nur Debian installieren" {
	linux /install.amd/vmlinuz vga=788 ---
	initrd /install.amd/initrd.gz
}
menuentry "Rettungssystem" {
	linux /install.amd/vmlinuz vga=788 rescue/enable=true ---
	initrd /install.amd/initrd.gz
}
EOF
mkdir "$tmp/new/tidegate"
cp -r tidegate deploy VERSION LICENSE FONT-LICENSE.txt README.md "$tmp/new/tidegate/"

# Prüfsummen der geänderten Dateien nachziehen
x -osirrox on -indev "$src" -extract /md5sum.txt "$tmp/md5" 2>/dev/null
chmod u+w "$tmp/md5"
grep -vE ' \./(isolinux/isolinux\.cfg|boot/grub/grub\.cfg)$' "$tmp/md5" > "$tmp/new/md5sum.txt"
(cd "$tmp/new" && {
	md5sum isolinux.cfg | sed 's# .*#  ./isolinux/isolinux.cfg#'
	md5sum grub.cfg | sed 's# .*#  ./boot/grub/grub.cfg#'
	find ./preseed.cfg ./tidegate -type f -exec md5sum {} +
}) >> "$tmp/new/md5sum.txt"

echo "Schreibe $out ..."
# Startsektoren für BIOS und UEFI bleiben, wie Debian sie gebaut hat.
xorriso -report_about SORRY -indev "$src" -outdev "$tmp/out.iso" \
	-boot_image any replay \
	-map "$tmp/new/preseed.cfg" /preseed.cfg \
	-map "$tmp/new/tidegate" /tidegate \
	-map "$tmp/new/isolinux.cfg" /isolinux/isolinux.cfg \
	-map "$tmp/new/grub.cfg" /boot/grub/grub.cfg \
	-map "$tmp/new/md5sum.txt" /md5sum.txt \
	-chown_r 0 /tidegate /preseed.cfg -- -chgrp_r 0 /tidegate /preseed.cfg -- \
	-commit
mv "$tmp/out.iso" "$out"
echo "Fertig: $out ($(du -h "$out" | cut -f1))"
sha256sum "$out"
