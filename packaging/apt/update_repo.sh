#!/bin/sh
# Batcave apt deposunu günceller (GitHub Pages'te yayınlanan "gh-pages" dalı için).
#   update_repo.sh <depo-klasörü> <paket.deb>...
# Ortam: GPG_KEY_ID (imzalama anahtarı, gpg'ye önceden yüklenmiş), KEEP (paket başına
# saklanacak sürüm sayısı, varsayılan 3). Gerekenler: dpkg-dev (dpkg-scanpackages), gnupg.
set -eu
REPO=$1; shift
KEEP=${KEEP:-3}
: "${GPG_KEY_ID:?GPG_KEY_ID tanımlı değil}"
DIST=stable
POOL="$REPO/pool/main/b/batcave"
mkdir -p "$POOL" "$REPO/dists/$DIST/main/binary-amd64"

for deb in "$@"; do
    dpkg-deb --field "$deb" Package >/dev/null   # geçerli bir .deb mi
    cp "$deb" "$POOL/"
done
# En yeni KEEP sürüm kalsın (Pages boyut sınırı).
ls "$POOL"/batcave_*_amd64.deb | while read -r f; do
    printf '%s %s\n' "$(dpkg-deb --field "$f" Version)" "$f"
done | sort -k1,1 -V -r | tail -n +"$((KEEP + 1))" | cut -d' ' -f2- | xargs -r rm -f

cd "$REPO"
dpkg-scanpackages --arch amd64 --multiversion pool/main > dists/$DIST/main/binary-amd64/Packages
gzip -9nkf dists/$DIST/main/binary-amd64/Packages
{
    echo "Origin: Batcave"
    echo "Label: Batcave"
    echo "Suite: $DIST"
    echo "Codename: $DIST"
    echo "Date: $(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')"
    echo "Architectures: amd64"
    echo "Components: main"
    echo "Description: Batcave firewall paket deposu"
    echo "SHA256:"
    for f in main/binary-amd64/Packages main/binary-amd64/Packages.gz; do
        printf ' %s %16d %s\n' "$(sha256sum "dists/$DIST/$f" | cut -d' ' -f1)" \
            "$(stat -c %s "dists/$DIST/$f")" "$f"
    done
} > dists/$DIST/Release
rm -f dists/$DIST/InRelease dists/$DIST/Release.gpg
gpg --batch --yes --local-user "$GPG_KEY_ID" --clearsign -o dists/$DIST/InRelease dists/$DIST/Release
gpg --batch --yes --local-user "$GPG_KEY_ID" -abs -o dists/$DIST/Release.gpg dists/$DIST/Release
gpg --batch --yes --export "$GPG_KEY_ID" > batcave-archive-keyring.gpg
touch .nojekyll
echo "apt deposu güncellendi: $(ls pool/main/b/batcave | tr '\n' ' ')"
