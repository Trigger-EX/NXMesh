#!/bin/sh
# Turn a freshly flashed Raspberry Pi OS Lite into a plug-in air bridge, in one
# go: patched rtw88 driver, the ldn library, the bridge, and the boot service.
# Run it on the Pi itself, on Ethernet, from a clone of this repo:
#
#   sudo apt install -y git
#   git clone -b claude/project-thread-8d2mhb https://github.com/Trigger-EX/NXMesh ~/nxmesh
#   sudo ~/nxmesh/bridge/setup-pi.sh --server 38.133.206.231:11453 --lobby MyLobby \
#        --keys ~/prod.keys
#
# Use Raspberry Pi OS Lite based on Debian 13 "trixie" or newer (Python 3.12+).
# A Pi Zero takes 30 to 60 minutes, mostly building the driver. If the kernel
# headers for the running kernel are gone from the archive, the script updates
# the kernel and asks you to reboot and run it again; it picks up where it was.
set -e
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
REPO=$(cd "$(dirname "$0")/.." && pwd)
ARGS="$*"
case " $ARGS " in *" --server "*) ;; *) echo "need --server, --lobby and --keys (see the top of this file)" >&2; exit 2 ;; esac

say() { printf '\n== %s\n' "$*"; }

python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' || {
    echo "Python $(python3 -V 2>&1) is too old: ldn needs 3.12+. Flash Raspberry Pi OS Lite based on trixie." >&2
    exit 1
}

say "packages"
apt-get update
apt-get install -y git build-essential bc iw iptables python3-venv python3-dev libffi-dev
KVER=$(uname -r)
if [ ! -d /lib/modules/$KVER/build ]; then
    if ! apt-get install -y "linux-headers-$KVER" 2>/dev/null &&
       ! apt-get install -y raspberrypi-kernel-headers 2>/dev/null; then
        say "no headers for kernel $KVER in the archive: updating the kernel"
        apt-get install -y --only-upgrade 'linux-image-rpi-*' 'linux-headers-rpi-*' 2>/dev/null ||
            apt-get full-upgrade -y
        apt-get install -y $(dpkg-query -W -f '${Package}\n' 'linux-image-rpi-*' 2>/dev/null |
                             sed 's/linux-image/linux-headers/') 2>/dev/null || true
        echo
        echo "Kernel updated. Reboot, then run the same command again:"
        echo "  sudo reboot"
        echo "  sudo $REPO/bridge/setup-pi.sh $ARGS"
        exit 0
    fi
fi
[ -d /lib/modules/$KVER/build ] || { echo "kernel headers for $KVER still missing" >&2; exit 1; }

say "rtw88 driver with dual_sta and sw_crypto (this is the long part)"
SRC=/usr/local/src/rtw88
if [ ! -f /lib/modules/$KVER/updates/rtw88/rtw_8812au.ko ]; then
    [ -d $SRC/.git ] || git clone https://github.com/lwfinger/rtw88 $SRC
    cd $SRC
    git checkout -f f1dd7c3
    git apply "$REPO/bridge/rtw88-dual-sta.patch"
    # the shim only does something on kernels older than 6.12
    make -C /lib/modules/$KVER/build M=$SRC KCFLAGS="-include $REPO/bridge/compat61.h" \
         rtw_core.ko rtw_usb.ko rtw_88xxa.ko rtw_8812a.ko rtw_8812au.ko
    install -d /lib/modules/$KVER/updates/rtw88 /lib/firmware/rtw88
    install -m 644 rtw_*.ko /lib/modules/$KVER/updates/rtw88/
    install -m 644 firmware/rtw8812a_fw.bin /lib/firmware/rtw88/
    depmod -a "$KVER"
    cd "$REPO"
else
    echo "already built for $KVER"
fi
# a newer kernel's own rtw88 8812au driver must not grab the adapter first
echo "blacklist rtw88_8812au" > /etc/modprobe.d/nxmesh-rtw88.conf
# two-station mode from boot: ldn-mode.sh then never reloads the driver
echo "options rtw_core dual_sta=1 sw_crypto=1" > /etc/modprobe.d/nxmesh-dualsta.conf

say "ldn library"
[ -x /opt/ldn-venv/bin/python ] || python3 -m venv /opt/ldn-venv
/opt/ldn-venv/bin/pip install --upgrade pip
/opt/ldn-venv/bin/pip install ldn==0.0.22

say "watchdog"
# a hung Pi reboots itself instead of waiting for someone to pull the plug
install -d /etc/systemd/system.conf.d
printf '[Manager]\nRuntimeWatchdogSec=15s\n' > /etc/systemd/system.conf.d/nxmesh-watchdog.conf
systemctl daemon-reexec

say "bridge service"
# shellcheck disable=SC2086
"$REPO/bridge/install.sh" --python /opt/ldn-venv/bin/python $ARGS

say "done"
echo "Check it with: journalctl -u nxmesh-bridge -f"
echo "Then open a local wireless arena on the unmodded Switch: the log shows"
echo "'console session found' and 'bridged room open'."
