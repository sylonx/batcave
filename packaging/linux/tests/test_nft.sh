# Konteyner testi: docker run -v <derleme klasörü>:/work python:3.13-trixie sh /work/test_deb.sh
set -u
cd /work/batcave/build
dpkg -i --force-depends batcave_*.deb >/dev/null 2>&1
printf '#!/bin/sh\nLD_LIBRARY_PATH=/work/nftlibs exec /work/nftlibs/nft.real "$@"\n' > /usr/sbin/nft; chmod 755 /usr/sbin/nft
export LD_LIBRARY_PATH=/work/hostlibs
H=/usr/libexec/batcave/batcave-helper
call() { echo "$1" | $H; echo; }
echo "== önce: sistem kuralı (başka tablo, dokunulmamalı)"
nft add table inet sistem; nft add chain inet sistem input '{ type filter hook input priority 0; }'; nft add rule inet sistem input tcp dport 9999 drop
echo "== kural ekle (paketlenmiş yardımcı süreç, root)"
OUT=$(call '{"version":1,"operation":"linux.add_rule","params":{"rule":{"name":"SSH engelle","direction":"inbound","action":"block","protocol":"tcp","local_ports":"22","source":"203.0.113.0/24"}}}')
echo "$OUT"
ID=$(echo "$OUT" | sed -n 's/.*"id": "\([0-9a-f]*\)".*/\1/p')
nft list table inet batcave | grep -E "dport|comment" 
echo "== yedek dosyaları"; ls -l /var/lib/batcave/backups/ | tail -3; stat -c '%a %n' /var/lib/batcave/backups
echo "== snapshot"; call '{"version":1,"operation":"linux.snapshot","params":{}}' | cut -c1-200
echo "== kaldır"; call "{\"version\":1,\"operation\":\"linux.remove_rule\",\"params\":{\"id\":\"$ID\"}}" | cut -c1-200
nft list table inet batcave | grep -c dport || true
echo "== sistem tablosu hâlâ yerinde mi"; nft list table inet sistem | grep 9999
