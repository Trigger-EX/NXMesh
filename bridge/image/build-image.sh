#!/bin/bash
# Build a ready-to-flash Raspberry Pi OS Lite image with the air bridge in it:
# patched rtw88 driver for every kernel in the image, the ldn library, the
# bridge, the boot services and a hardware watchdog. No keys go in the image:
# after flashing, put prod.keys in the "nxmesh" folder of the boot partition.
#
#   sudo bridge/image/build-image.sh --server HOST:11453 --lobby NAME [--out FILE] [--base FILE.img.xz]
#
# Needs: a Linux x86 host with root, loop devices, qemu-user-static, and
# network access to downloads/archive/raspbian.raspberrypi.com.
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
mkdir -p "$WORK"

if [ -z "$BASE" ]; then
    URL=https://downloads.raspberrypi.com/raspios_lite_armhf_latest
    BASE=$WORK/raspios_lite_armhf.img.xz
    [ -s "$BASE" ] || curl -fL -o "$BASE" "$URL"
fi
echo "== base image: $BASE"
xz -dc "$BASE" > "$OUT"
truncate -s +2500M "$OUT"
sfdisk -N 2 "$OUT" <<< ", +" >/dev/null

LOOP=$(losetup -fP --show "$OUT")
ROOT=$WORK/root
cleanup() {
    set +e
    for m in boot/firmware dev/pts dev proc sys run; do umount "$ROOT/$m" 2>/dev/null; done
    umount "$ROOT" 2>/dev/null
    losetup -d "$LOOP" 2>/dev/null
}
trap cleanup EXIT
e2fsck -fp "${LOOP}p2" >/dev/null || true
resize2fs "${LOOP}p2" >/dev/null
mkdir -p "$ROOT"
mount "${LOOP}p2" "$ROOT"
mkdir -p "$ROOT/boot/firmware"
mount "${LOOP}p1" "$ROOT/boot/firmware"
mount --bind /dev "$ROOT/dev"; mount --bind /dev/pts "$ROOT/dev/pts"
mount -t proc proc "$ROOT/proc"; mount -t sysfs sys "$ROOT/sys"; mount -t tmpfs tmpfs "$ROOT/run"

# run the image's own ARM binaries through qemu, as an ARMv6 CPU, so that
# everything compiled or downloaded here also runs on a Pi Zero
if [ ! -e /proc/sys/fs/binfmt_misc/qemu-arm ]; then
    mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
    echo ':qemu-arm:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-arm-static:F' \
        > /proc/sys/fs/binfmt_misc/register
fi
export QEMU_CPU=arm1176

# the nxmesh sources, minus build output
mkdir -p "$ROOT/opt/nxmesh-src"
tar -C "$REPO" --exclude=./build --exclude=./.git -cf - . | tar -C "$ROOT/opt/nxmesh-src" -xf -
cp /etc/resolv.conf "$ROOT/etc/resolv.conf.nxmesh"
mv "$ROOT/etc/resolv.conf" "$ROOT/etc/resolv.conf.orig" 2>/dev/null || true
cp "$ROOT/etc/resolv.conf.nxmesh" "$ROOT/etc/resolv.conf"

cat > "$ROOT/tmp/inside.sh" <<'INSIDE'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive PIP_CONFIG_FILE=/dev/null LC_ALL=C
python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' || { echo "image Python too old for ldn" >&2; exit 1; }
# no service may start inside the build
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d

echo "== packages"
apt-get update
apt-get install -y git build-essential bc iw iptables python3-venv python3-dev libffi-dev
# headers for every kernel flavour in the image, at the same version
for k in /lib/modules/*; do
    v=$(basename "$k")
    apt-get install -y "linux-headers-$v" || echo "no headers for $v, skipped"
done

echo "== rtw88 with dual_sta and sw_crypto"
git clone https://github.com/lwfinger/rtw88 /usr/local/src/rtw88
cd /usr/local/src/rtw88
git checkout -f f1dd7c3
git apply /opt/nxmesh-src/bridge/rtw88-dual-sta.patch
built=0
for k in /lib/modules/*; do
    v=$(basename "$k")
    [ -d "$k/build" ] || continue
    echo "-- $v"
    make -C "$k/build" M="$PWD" clean >/dev/null 2>&1 || true
    make -j"$(nproc)" -C "$k/build" M="$PWD" KCFLAGS="-include /opt/nxmesh-src/bridge/compat61.h" \
         rtw_core.ko rtw_usb.ko rtw_88xxa.ko rtw_8812a.ko rtw_8812au.ko
    install -d "$k/updates/rtw88"
    install -m 644 rtw_*.ko "$k/updates/rtw88/"
    depmod -a "$v"
    built=$((built + 1))
done
[ $built -gt 0 ] || { echo "driver built for no kernel" >&2; exit 1; }
install -d /lib/firmware/rtw88
install -m 644 firmware/rtw8812a_fw.bin /lib/firmware/rtw88/
echo "blacklist rtw88_8812au" > /etc/modprobe.d/nxmesh-rtw88.conf

echo "== ldn"
python3 -m venv /opt/ldn-venv
/opt/ldn-venv/bin/pip install ldn==0.0.22
/opt/ldn-venv/bin/python -c "import ldn"

echo "== bridge"
cd /opt/nxmesh-src
make build/nxmesh-bridge
install -d /opt/nxmesh-bridge /etc/nxmesh
install -m 755 build/nxmesh-bridge bridge/ldn-mode.sh bridge/normal-mode.sh bridge/image/nxmesh-import.sh /opt/nxmesh-bridge/
install -m 644 bridge/ldn_air.py /opt/nxmesh-bridge/
install -m 644 bridge/nxmesh-bridge.service bridge/image/nxmesh-import.service /etc/systemd/system/
systemctl enable nxmesh-import.service nxmesh-bridge.service

# the Pi's own network manager stays off the station interfaces
install -d /etc/NetworkManager/conf.d
printf '[keyfile]\nunmanaged-devices=interface-name:ldn*\n' > /etc/NetworkManager/conf.d/nxmesh-ldn.conf
[ -f /etc/dhcpcd.conf ] && echo 'denyinterfaces ldn*' >> /etc/dhcpcd.conf
# a hung Pi reboots itself
install -d /etc/systemd/system.conf.d
printf '[Manager]\nRuntimeWatchdogSec=15s\n' > /etc/systemd/system.conf.d/nxmesh-watchdog.conf
# the driver is built for these kernels: keep them
apt-mark hold $(dpkg-query -W -f '${Package}\n' 'linux-image-*' 'linux-headers-*' 'raspberrypi-kernel*' 2>/dev/null) >/dev/null || true

apt-get clean
rm -f /usr/sbin/policy-rc.d
INSIDE
chmod +x "$ROOT/tmp/inside.sh"
chroot "$ROOT" /tmp/inside.sh
rm -f "$ROOT/tmp/inside.sh"
mv "$ROOT/etc/resolv.conf.orig" "$ROOT/etc/resolv.conf" 2>/dev/null || rm -f "$ROOT/etc/resolv.conf"
rm -f "$ROOT/etc/resolv.conf.nxmesh"

# settings on the boot partition, editable from any PC
mkdir -p "$ROOT/boot/firmware/nxmesh"
cat > "$ROOT/boot/firmware/nxmesh/bridge.conf" <<CONF
# nxmesh air bridge settings. Edit from any PC; read at every boot.
# Use the server's PUBLIC address: this Pi runs in someone else's home.
SERVER=$SERVER
LOBBY=$LOBBY
KEYS=/etc/nxmesh/prod.keys
PYTHON=/opt/ldn-venv/bin/python
MAX_STATIONS=2
CONF
cat > "$ROOT/boot/firmware/nxmesh/README.txt" <<'TXT'
Put prod.keys (from your own Switch, dumped with Lockpick_RCM) in this folder
before the first boot. The Pi moves it somewhere only it can read and deletes
it from here. Settings are in bridge.conf.
TXT
cp "$ROOT/boot/firmware/nxmesh/bridge.conf" "$ROOT/etc/nxmesh/bridge.conf"

sync
cleanup
trap - EXIT
echo "== compressing"
xz -T0 -6 -f "$OUT"
ls -l "$OUT.xz"
