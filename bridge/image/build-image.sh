#!/bin/bash
# Build a ready-to-flash Raspberry Pi OS Lite (32-bit) image with the air bridge
# in it: the patched rtw88 driver for every kernel in the image (Pi Zero/1, 2/3,
# 4/5), the ldn library, the bridge, its boot services and a hardware watchdog.
# No keys go in the image: after flashing, put prod.keys in the "nxmesh" folder
# of the boot partition (any PC can open it).
#
#   sudo bridge/image/build-image.sh --server HOST:11453 --lobby NAME [--out FILE.img] [--base FILE.img.xz]
#
# Everything is cross-built on the host, nothing is compiled inside the image.
# Host: Ubuntu 24.04 x86-64 with root and loop devices. The script installs
# what it needs: gcc-14 cross compilers, qemu-user-static (runs the kernel's
# ARM build helpers), mtools, kmod, and ziglang from PyPI (static armv6 build
# of the bridge). It puts kernel headers in /usr/src and switches the
# /usr/lib/linux-kbuild-* link, so use a throwaway build machine.
# Network: downloads.raspberrypi.com, archive.raspberrypi.com, github.com,
# pypi.org, ports.ubuntu.com.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
SERVER= LOBBY= OUT=nxmesh-bridge.img BASE=
while [ $# -gt 0 ]; do
    case "$1" in
        --server) SERVER=$2; shift 2 ;;
        --lobby) LOBBY=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --base) BASE=$2; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
[ -n "$SERVER" ] && [ -n "$LOBBY" ] || { echo "need --server and --lobby" >&2; exit 2; }
WORK=${WORK:-/var/tmp/nxmesh-image}
RPI=https://archive.raspberrypi.com/debian
RTW88_COMMIT=f1dd7c3
mkdir -p "$WORK"

echo "== host tools"
if ! command -v arm-linux-gnueabihf-gcc-14 >/dev/null || ! command -v aarch64-linux-gnu-gcc-14 >/dev/null ||
   ! command -v qemu-aarch64-static >/dev/null || ! command -v mcopy >/dev/null || ! command -v zerofree >/dev/null || ! command -v depmod >/dev/null; then
    dpkg --add-architecture armhf; dpkg --add-architecture arm64
    if ! grep -rqs ports.ubuntu.com /etc/apt/sources.list /etc/apt/sources.list.d/; then
        grep -q '^Architectures' /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null ||
            sed -i '/^Types: deb/a Architectures: amd64' /etc/apt/sources.list.d/ubuntu.sources
        cat > /etc/apt/sources.list.d/nxmesh-ports.sources <<'SRC'
Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports/
Suites: noble noble-updates noble-security
Components: main universe
Architectures: armhf arm64
SRC
    fi
    apt-get update
    apt-get install -y gcc-14-arm-linux-gnueabihf gcc-14-aarch64-linux-gnu qemu-user-static \
        mtools zerofree fdisk e2fsprogs xz-utils kmod make bison flex python3-venv git curl \
        libelf1t64:armhf libssl3t64:armhf zlib1g:armhf libelf1t64:arm64 libssl3t64:arm64 zlib1g:arm64
fi
# run ARM build helpers (the kernel's fixdep/modpost) through qemu
mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
[ -e /proc/sys/fs/binfmt_misc/qemu-arm ] ||
    echo ':qemu-arm:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-arm-static:F' > /proc/sys/fs/binfmt_misc/register
[ -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ] ||
    echo ':qemu-aarch64:M::\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-aarch64-static:F' > /proc/sys/fs/binfmt_misc/register
[ -x "$WORK/venv/bin/python" ] || python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q ziglang

echo "== base image"
if [ -z "$BASE" ]; then
    BASE=$WORK/raspios_lite_armhf.img.xz
    [ -s "$BASE" ] || curl -fL -o "$BASE" https://downloads.raspberrypi.com/raspios_lite_armhf_latest
fi
xz -dc "$BASE" > "$OUT"
truncate -s +512M "$OUT"
sfdisk -N 2 "$OUT" <<< ", +" >/dev/null

# one loop device per partition (containers often lack the pN device nodes)
part() { sfdisk -J "$OUT" | python3 -c "import json,sys; p=json.load(sys.stdin)['partitiontable']['partitions'][$1]; print(p['start']*512, p['size']*512)"; }
read -r O1 S1 < <(part 0); read -r O2 S2 < <(part 1)
LOOP1=$(losetup -f --show -o "$O1" --sizelimit "$S1" "$OUT")
LOOP2=$(losetup -f --show -o "$O2" --sizelimit "$S2" "$OUT")
ROOT=$WORK/root
cleanup() {
    set +e
    for m in dev proc; do umount "$ROOT/$m" 2>/dev/null; done
    umount "$ROOT" 2>/dev/null
    losetup -d "$LOOP1" "$LOOP2" 2>/dev/null
}
trap cleanup EXIT
e2fsck -fp "$LOOP2" >/dev/null || true
resize2fs "$LOOP2" >/dev/null
mkdir -p "$ROOT"
mount "$LOOP2" "$ROOT"
mount --bind /dev "$ROOT/dev"; mount -t proc proc "$ROOT/proc"

echo "== rtw88 with dual_sta and sw_crypto, for every kernel in the image"
RTW=$WORK/rtw88
[ -d "$RTW/.git" ] || git clone -q https://github.com/lwfinger/rtw88 "$RTW"
git -C "$RTW" checkout -q -f "$RTW88_COMMIT"
git -C "$RTW" apply "$REPO/bridge/rtw88-dual-sta.patch"
for a in armhf arm64; do
    [ -s "$WORK/Packages.$a" ] || curl -fsS "$RPI/dists/trixie/main/binary-$a/Packages.gz" | gunzip > "$WORK/Packages.$a"
done
deb_get() {  # deb_get ARCH PACKAGE [DIR]: download one package and unpack it into DIR (default /)
    local f
    f=$(awk -v RS= -v p="Package: $2" 'index($0, p "\n") == 1' "$WORK/Packages.$1" | sed -n 's/^Filename: //p' | head -1)
    [ -n "$f" ] || return 1
    [ -s "$WORK/debs/${f##*/}" ] || curl -fsSL --create-dirs -o "$WORK/debs/${f##*/}" "$RPI/$f"
    dpkg-deb -x "$WORK/debs/${f##*/}" "${3:-/}"
}
built=0
for k in "$ROOT"/lib/modules/*; do
    v=$(basename "$k")
    case "$v" in *-rpi-v6|*-rpi-v7|*-rpi-v7l) arch=armhf ;; *-rpi-v8|*-rpi-2712) arch=arm64 ;; *) continue ;; esac
    base=${v%-rpi-*}                     # e.g. 6.18.65+rpt
    deb_get armhf "linux-headers-$base-common-rpi"
    deb_get $arch "linux-headers-$v" || { echo "no headers for $v, skipped"; continue; }
    rm -rf "$WORK/kbuild-$arch"; mkdir -p "$WORK/kbuild-$arch"
    deb_get $arch "linux-kbuild-$base" "$WORK/kbuild-$arch"
    ln -sfn "$WORK/kbuild-$arch/usr/lib/linux-kbuild-$base" "/usr/lib/linux-kbuild-$base"
    echo "-- $v"
    make -C "/usr/src/linux-headers-$v" M="$RTW" clean >/dev/null 2>&1 || true
    make -j"$(nproc)" -C "/usr/src/linux-headers-$v" M="$RTW" KCFLAGS="-include $REPO/bridge/compat61.h" \
         rtw_core.ko rtw_usb.ko rtw_88xxa.ko rtw_8812a.ko rtw_8812au.ko >/dev/null
    install -d "$k/updates/rtw88"
    install -m 644 "$RTW"/rtw_*.ko "$k/updates/rtw88/"
    depmod -b "$ROOT" "$v"
    built=$((built + 1))
done
[ $built -gt 0 ] || { echo "driver built for no kernel" >&2; exit 1; }
install -d "$ROOT/lib/firmware/rtw88"
install -m 644 "$RTW/firmware/rtw8812a_fw.bin" "$ROOT/lib/firmware/rtw88/"
# the kernel's own rtw88 8812au driver must not grab the adapter first
echo "blacklist rtw88_8812au" > "$ROOT/etc/modprobe.d/nxmesh-rtw88.conf"
# load the adapter in two-station mode from boot, so ldn-mode.sh never has to
# reload the driver (a reload re-applies Wi-Fi regulatory rules, which can
# knock the Pi's own Wi-Fi off its network)
echo "options rtw_core dual_sta=1 sw_crypto=1" > "$ROOT/etc/modprobe.d/nxmesh-dualsta.conf"

echo "== bridge (static, ARMv6)"
"$WORK/venv/bin/python" -m ziglang cc -target arm-linux-musleabihf -mcpu=arm1176jzf_s -static -O2 \
    -std=c99 -Wall -Wextra -Werror -pedantic -D_DEFAULT_SOURCE -I"$REPO/core/include" -I"$REPO/node" -I"$REPO/bridge" \
    -o "$WORK/nxmesh-bridge" "$REPO/bridge/nxmesh-bridge.c" "$REPO/bridge/air_frame.c" "$REPO/core/src/client.c"
install -d "$ROOT/opt/nxmesh-bridge" "$ROOT/etc/nxmesh"
install -m 755 "$WORK/nxmesh-bridge" "$REPO/bridge/ldn-mode.sh" "$REPO/bridge/normal-mode.sh" \
    "$REPO/bridge/image/nxmesh-import.sh" "$REPO/bridge/image/nxmesh-diag.sh" "$ROOT/opt/nxmesh-bridge/"
install -m 644 "$REPO/bridge/ldn_air.py" "$REPO/bridge/image/nxmesh-wifi.py" "$ROOT/opt/nxmesh-bridge/"

echo "== ldn library"
# all pure Python; the AES it needs comes from the image's own pycryptodomex
LIB=$ROOT/opt/ldn-venv/lib
rm -rf "$ROOT/opt/ldn-venv"
"$WORK/venv/bin/pip" install -q --no-compile --target "$LIB" ldn==0.0.22
rm -rf "$LIB/bin" "$LIB"/Crypto "$LIB"/pycryptodome*
if find "$LIB" -name '*.so' | grep -q .; then echo "unexpected native code in the ldn libraries" >&2; exit 1; fi
mkdir -p "$LIB/Crypto/Cipher"
echo '# ldn imports Crypto (pycryptodome); the image has the same code as Cryptodome' > "$LIB/Crypto/__init__.py"
cat > "$LIB/Crypto/Cipher/__init__.py" <<'PY'
import sys
from Cryptodome.Cipher import AES
sys.modules[__name__ + ".AES"] = AES
PY
install -d "$ROOT/opt/ldn-venv/bin"
printf '#!/bin/sh\nPYTHONPATH=/opt/ldn-venv/lib exec /usr/bin/python3 "$@"\n' > "$ROOT/opt/ldn-venv/bin/python"
chmod 755 "$ROOT/opt/ldn-venv/bin/python"
# run the image's Python as a Pi Zero CPU would
QEMU_CPU=arm1176 chroot "$ROOT" /opt/ldn-venv/bin/python -c 'import ldn, trio, netlink; from Crypto.Cipher import AES; AES.new(bytes(16), AES.MODE_GCM, nonce=bytes(12)).encrypt_and_digest(b"x"); print("ldn imports fine")'

echo "== services and settings"
install -m 644 "$REPO/bridge/nxmesh-bridge.service" "$REPO/bridge/image/nxmesh-import.service" \
    "$REPO/bridge/image/nxmesh-diag.service" "$REPO/bridge/image/nxmesh-diag.timer" "$ROOT/etc/systemd/system/"
install -d "$ROOT/etc/systemd/system/multi-user.target.wants" "$ROOT/etc/systemd/system/timers.target.wants"
for s in nxmesh-import nxmesh-bridge; do
    ln -sfn "/etc/systemd/system/$s.service" "$ROOT/etc/systemd/system/multi-user.target.wants/$s.service"
done
# status.txt on the boot partition: the bridge's state, readable on any PC
ln -sfn /etc/systemd/system/nxmesh-diag.timer "$ROOT/etc/systemd/system/timers.target.wants/nxmesh-diag.timer"
# logs survive a reboot or a pulled plug (Raspberry Pi OS keeps them in RAM)
install -d "$ROOT/etc/systemd/journald.conf.d"
install -m 644 "$REPO/bridge/image/journald-persistent.conf" "$ROOT/etc/systemd/journald.conf.d/50-nxmesh-persistent.conf"
# SSH on from the first boot, whatever Imager's settings did (the base image
# has it off and relies on Imager's cloud-init step, which can fail), and host
# keys made whenever they are missing, not only on a first boot that finished
ln -sfn /usr/lib/systemd/system/ssh.service "$ROOT/etc/systemd/system/multi-user.target.wants/ssh.service"
ln -sfn /usr/lib/systemd/system/ssh.service "$ROOT/etc/systemd/system/sshd.service"
install -d "$ROOT/etc/systemd/system/ssh.service.d"
install -m 644 "$REPO/bridge/image/ssh-hostkeys.conf" "$ROOT/etc/systemd/system/ssh.service.d/nxmesh-hostkeys.conf"
# the Pi's own network manager stays off the adapter and its station
# interfaces (else it may join the home Wi-Fi on the adapter, not the Pi's own)
install -d "$ROOT/etc/NetworkManager/conf.d"
printf '[keyfile]\nunmanaged-devices=interface-name:ldn*;driver:rtw_8812au\n' > "$ROOT/etc/NetworkManager/conf.d/nxmesh-ldn.conf"
# a hung Pi reboots itself
install -d "$ROOT/etc/systemd/system.conf.d"
printf '[Manager]\nRuntimeWatchdogSec=15s\n' > "$ROOT/etc/systemd/system.conf.d/nxmesh-watchdog.conf"
# the driver is built for these kernels: an upgrade must not replace them
chroot "$ROOT" sh -c 'apt-mark hold $(dpkg-query -W -f "\${Package}\n" "linux-image-*" "linux-headers-*" 2>/dev/null) >/dev/null'

# slim down: downloaded package files, package lists (apt update restores
# them), and firmware for Wi-Fi chips this Pi never uses
rm -rf "$ROOT"/var/cache/apt/archives/*.deb "$ROOT"/var/cache/apt/*.bin "$ROOT"/var/lib/apt/lists/*_*
chroot "$ROOT" dpkg --purge firmware-atheros firmware-mediatek mkvtoolnix >/dev/null 2>&1 || true

# settings on the boot partition, editable from any PC
BOOTDIR=$WORK/bootfiles; rm -rf "$BOOTDIR"; mkdir -p "$BOOTDIR/nxmesh"
cat > "$BOOTDIR/nxmesh/bridge.conf" <<CONF
# nxmesh air bridge settings. Edit from any PC; read at every boot.
# Use the server's PUBLIC address: this Pi runs in someone else's home.
SERVER=$SERVER
LOBBY=$LOBBY
KEYS=/etc/nxmesh/prod.keys
PYTHON=/opt/ldn-venv/bin/python
MAX_STATIONS=2
# Status LED: the green ACT LED flashes fast for 2 s once the server answers,
# then blinks three times every 3 s while connected. LED_OPTS="--led off"
# turns that off; add --led-invert if it is lit when it should be dark.
LED_OPTS=""
CONF
cat > "$BOOTDIR/nxmesh/README.txt" <<'TXT'
Put prod.keys (from your own Switch, dumped with Lockpick_RCM) in this folder
before the first boot. The Pi moves it somewhere only it can read and deletes
it from here. Settings are in bridge.conf.

Status: status.txt in this folder shows what the Pi is doing (network, SSH,
bridge log, adapter). The Pi rewrites it 2 minutes after boot and every 10
minutes. Unplug the Pi, put the card in a PC and open it.

Wi-Fi: the Pi uses what you set in Raspberry Pi Imager. To change it later,
create wifi.txt in this folder with these lines, then reboot the Pi:
  SSID=network name
  PASSWORD=network password
  COUNTRY=US
TXT
sed -i 's/$/\r/' "$BOOTDIR/nxmesh/"*
tr -d '\r' < "$BOOTDIR/nxmesh/bridge.conf" > "$ROOT/etc/nxmesh/bridge.conf"
mcopy -s -o -i "$LOOP1" "$BOOTDIR/nxmesh" ::/

sync
cleanup
trap - EXIT
echo "== compressing"
# zero the free blocks so they compress to nothing
L=$(losetup -f --show -o "$O2" --sizelimit "$S2" "$OUT"); zerofree "$L"; losetup -d "$L"
xz -T0 -9 -f "$OUT"
ls -l "$OUT.xz"
