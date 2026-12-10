# Konteyner testi: docker run -v <derleme klasörü>:/work python:3.13-trixie sh /work/test_deb.sh
set -u
cd /work/batcave/build
echo "== Debian sürümü"; cat /etc/debian_version; ldd --version | head -1
echo "== dpkg -i (bağımlılıklar ağ kısıtı yüzünden kurulamıyor, --force-depends)"
dpkg -i --force-depends batcave_*.deb 2>&1 | tail -3
echo "== eksik bağımlılıklar (dpkg)"; dpkg --audit 2>&1 | head -5
echo "== izinler"
stat -c '%U:%G %a %n' /usr/libexec/batcave/batcave-helper /opt/batcave /opt/batcave/batcave /opt/batcave/batcave-cli /usr/share/polkit-1/actions/io.github.sylonx.batcave.policy
echo "root dışı yazılabilir dosya sayısı: $(find /opt/batcave /usr/libexec/batcave \( -perm -g+w -o -perm -o+w \) ! -type l | wc -l)"
ls -l /usr/bin/batcave /usr/bin/batcave-cli
export LD_LIBRARY_PATH=/work/hostlibs
useradd -m kullanici
echo "== yardımcı süreç (root, sarmalayıcı) ping"
echo '{"version":1,"operation":"ping","params":{}}' | /usr/libexec/batcave/batcave-helper; echo " rc=$?"
echo "== yardımcı süreç whitelist dışı işlem"
echo '{"version":1,"operation":"shell","params":{"cmd":"id"}}' | /usr/libexec/batcave/batcave-helper; echo " rc=$?"
echo "== CLI (standart kullanıcı)"
su kullanici -c "LD_LIBRARY_PATH=/work/hostlibs batcave-cli status" 2>&1 | tail -4; echo "rc=$?"
su kullanici -c "LD_LIBRARY_PATH=/work/hostlibs batcave-cli --help" 2>&1 | head -5
echo "== GUI (ekransız, 15 sn)"
su kullanici -c "LD_LIBRARY_PATH=/work/hostlibs QT_QPA_PLATFORM=offscreen timeout 15 batcave" > /tmp/gui.out 2>&1; echo "rc=$? (124 = zaman aşımına kadar çalıştı)"
tail -5 /tmp/gui.out
find /home/kullanici -name "*.log" -exec tail -5 {} \;
echo "== ldd: sistemde eksik kütüphaneler (Depends ile gelecek)"
for f in $(find /opt/batcave -name "*.so*"); do ldd "$f" 2>/dev/null | grep "not found"; done | awk '{print $1}' | sort -u | tr '\n' ' '

echo; echo "== paketlenmiş uygulama yardımcı süreci hangi yoldan çağırıyor (sahte pkexec)"
printf '#!/bin/sh\necho "$@" > /tmp/pkexec-argv\nexec "$@"\n' > /usr/bin/pkexec; chmod 755 /usr/bin/pkexec
su kullanici -c "LD_LIBRARY_PATH=/work/hostlibs batcave-cli status" 2>&1 | tail -2
echo "pkexec argv: $(cat /tmp/pkexec-argv)"
echo "== paket içeriği özet"; dpkg -L batcave | grep -v "^/opt/batcave/_internal" 
dpkg -s batcave | grep -E "Version|Depends|Installed-Size" | cut -c1-200
