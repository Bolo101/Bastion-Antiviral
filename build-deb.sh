#!/bin/bash
# À placer à la racine du dépôt (à côté de code/ et de pdf/)
set -e
cd "$(dirname "$0")"
VERSION=1.0.0
APP=bastion-antivirus
B=$(mktemp -d)
trap 'rm -rf "$B"' EXIT
chmod 755 "$B"
mkdir -p "$B/DEBIAN" "$B/usr/bin" "$B/usr/lib/$APP/code" "$B/usr/lib/$APP/pdf" \
         "$B/usr/share/applications"

install -m 644 code/*.py "$B/usr/lib/$APP/code/"
if compgen -G "pdf/*.pdf" > /dev/null; then
    install -m 644 pdf/*.pdf "$B/usr/lib/$APP/pdf/"
fi

if [ -f img/logo.png ]; then
    install -D -m 644 img/logo.png "$B/usr/lib/$APP/img/logo.png"
fi

printf '#!/bin/sh\nexec python3 -B /usr/lib/%s/code/main.py "$@"\n' "$APP" > "$B/usr/bin/$APP"
chmod 755 "$B/usr/bin/$APP"

cat > "$B/DEBIAN/control" << CTRL
Package: $APP
Version: $VERSION
Architecture: all
Maintainer: Votre Nom <vous@example.com>
Depends: python3, python3-tk, python3-yara, python3-seccomp, python3-pymupdf | python3-fitz, python3-pil, python3-pil.imagetk, bubblewrap, clamav, clamav-freshclam, util-linux, mount, udev, cron, sudo
Recommends: clamav-daemon, evince, chkrootkit, ntfs-3g
Description: Borne d'analyse antivirale de supports USB
CTRL

cat > "$B/usr/share/applications/$APP.desktop" << DESK
[Desktop Entry]
Type=Application
Name=Bastion Antivirus
Comment=Analyse antivirale de supports USB
Exec=sudo /usr/bin/$APP
Terminal=true
Categories=System;Security;
DESK

dpkg-deb --build --root-owner-group "$B" "${APP}_${VERSION}_all.deb"