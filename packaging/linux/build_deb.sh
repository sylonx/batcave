#!/bin/sh
# Batcave .deb paketini üretir (Debian 13 "trixie" / amd64 hedefli).
#   packaging/linux/build_deb.sh [--skip-pyinstaller]
# Gereken: python3 (3.12+), python3-venv, binutils, dpkg-dev.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
VERSION=$(python3 -c "import re;print(re.search(r'__version__ = \"(.+)\"', open('src/batcave/__init__.py').read()).group(1))")
ARCH=$(dpkg --print-architecture)
MAINTAINER=${BATCAVE_MAINTAINER:-"Özer Işıkhan"}
# Debian 13 paket adları. Qt (PySide6 içinde gelir) için gereken sistem kütüphaneleri.
DEPENDS="pkexec, nftables, libc6 (>= 2.36), libglib2.0-0t64, libdbus-1-3, libfontconfig1, libfreetype6, libxkbcommon0, libxkbcommon-x11-0, libegl1, libgl1, libopengl0, libx11-6, libx11-xcb1, libxcb1, libxcb-cursor0, libxcb-icccm4, libxcb-image0, libxcb-keysyms1, libxcb-randr0, libxcb-render-util0, libxcb-shape0, libxcb-xfixes0, libxcb-xkb1, libxcb-shm0, libxcb-sync1, libxcb-render0, libxcb-util1, libxcb-glx0, libwayland-client0, libwayland-cursor0, libwayland-egl1"

if [ "${1:-}" != "--skip-pyinstaller" ]; then
    python3 -m venv build/venv-pkg
    build/venv-pkg/bin/pip install --quiet --upgrade pip
    build/venv-pkg/bin/pip install --quiet . "pyinstaller>=6.10"
    build/venv-pkg/bin/pyinstaller --noconfirm --clean --distpath build/dist \
        --workpath build/pyi packaging/pyinstaller/batcave.spec
fi

PKG=build/deb/batcave_${VERSION}-1_${ARCH}
rm -rf "$PKG"
install -d "$PKG/DEBIAN" "$PKG/opt" "$PKG/usr/bin" "$PKG/usr/libexec/batcave" \
    "$PKG/usr/share/polkit-1/actions" "$PKG/usr/share/applications" \
    "$PKG/usr/share/icons/hicolor/512x512/apps" "$PKG/usr/share/doc/batcave"
cp -a build/dist/batcave "$PKG/opt/batcave"
ln -s /opt/batcave/batcave "$PKG/usr/bin/batcave"
ln -s /opt/batcave/batcave-cli "$PKG/usr/bin/batcave-cli"
install -m 0755 packaging/linux/batcave-helper "$PKG/usr/libexec/batcave/batcave-helper"
install -m 0644 packaging/linux/io.github.sylonx.batcave.policy "$PKG/usr/share/polkit-1/actions/"
install -m 0644 packaging/linux/batcave.desktop "$PKG/usr/share/applications/"
install -m 0644 src/batcave/gui/resources/branding/batcave-icon.png \
    "$PKG/usr/share/icons/hicolor/512x512/apps/batcave.png"
install -m 0644 README.md LICENSE "$PKG/usr/share/doc/batcave/"
install -m 0755 packaging/linux/debian/prerm "$PKG/DEBIAN/prerm"
# Root dışında kimse yazamasın (yardımcı süreç root olarak buradan çalışır).
chmod -R u+rwX,go+rX,go-w "$PKG/opt/batcave"
SIZE=$(du -sk "$PKG" | cut -f1)
sed -e "s|@VERSION@|${VERSION}-1|" -e "s|@ARCH@|$ARCH|" -e "s|@MAINTAINER@|$MAINTAINER|" \
    -e "s|@DEPENDS@|$DEPENDS|" -e "s|@SIZE@|$SIZE|" packaging/linux/debian/control.in \
    > "$PKG/DEBIAN/control"
dpkg-deb --root-owner-group -Zxz --build "$PKG" build/
echo "Paket: build/batcave_${VERSION}-1_${ARCH}.deb"
