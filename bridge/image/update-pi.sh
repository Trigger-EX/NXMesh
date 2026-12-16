#!/bin/sh
# Update a Pi flashed from the bridge image to the files next to this script,
# without reflashing. Unpack the update kit anywhere on the Pi and run:
#   sudo sh update-pi.sh
# then reboot. Also run by apply-fixes.sh (card updated from a PC).
#
# Installs whichever of these sit next to this script:
#   nxmesh-bridge, nxmesh-bridge.service, ldn_air.py, ldn-mode.sh, normal-mode.sh
#   nxmesh-diag.sh, nxmesh-diag.service, nxmesh-diag.timer   (nxmesh/status.txt)
#   journald-persistent.conf   (logs kept across reboots)
#   ssh-hostkeys.conf          (sshd makes missing host keys)
# and always: SSH on, the adapter's two-station mode from boot (no driver
# reload at startup), no hang watchdog, the bridge enabled at boot.
set -u
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")" && pwd)

inst() {  # inst MODE NAME DEST: install SRC/NAME if present; text files lose \r
    [ -f "$SRC/$2" ] || return 1
    case "$2" in
        nxmesh-bridge) install -m "$1" "$SRC/$2" "$3.new" ;;
        *) tr -d '\r' < "$SRC/$2" > "$3.new" && chmod "$1" "$3.new" ;;
    esac
    mv -f "$3.new" "$3" && echo "installed $3"
}

echo "-- bridge"
install -d /opt/nxmesh-bridge /etc/systemd/system/multi-user.target.wants
inst 755 nxmesh-bridge /opt/nxmesh-bridge/nxmesh-bridge
for f in ldn-mode.sh normal-mode.sh; do inst 755 $f /opt/nxmesh-bridge/$f; done
inst 644 ldn_air.py /opt/nxmesh-bridge/ldn_air.py
inst 644 nxmesh-bridge.service /etc/systemd/system/nxmesh-bridge.service
ln -sfn /etc/systemd/system/nxmesh-bridge.service /etc/systemd/system/multi-user.target.wants/nxmesh-bridge.service
# load the adapter in two-station mode from boot: ldn-mode.sh then never
# reloads the driver, which can knock the Pi's own Wi-Fi off its network
echo "options rtw_core dual_sta=1 sw_crypto=1" > /etc/modprobe.d/nxmesh-dualsta.conf
echo "installed /etc/modprobe.d/nxmesh-dualsta.conf"
# the 15 s hang watchdog is a suspect in a boot loop on a Pi Zero: off
if [ -f /etc/systemd/system.conf.d/nxmesh-watchdog.conf ]; then
    rm -f /etc/systemd/system.conf.d/nxmesh-watchdog.conf && echo "removed the hang watchdog"
fi

echo "-- status.txt writer"
inst 755 nxmesh-diag.sh /opt/nxmesh-bridge/nxmesh-diag.sh
inst 644 nxmesh-diag.service /etc/systemd/system/nxmesh-diag.service
if inst 644 nxmesh-diag.timer /etc/systemd/system/nxmesh-diag.timer; then
    install -d /etc/systemd/system/timers.target.wants
    ln -sfn /etc/systemd/system/nxmesh-diag.timer /etc/systemd/system/timers.target.wants/nxmesh-diag.timer
fi

echo "-- logs kept across reboots"
install -d /etc/systemd/journald.conf.d
inst 644 journald-persistent.conf /etc/systemd/journald.conf.d/50-nxmesh-persistent.conf &&
    install -d /var/log/journal

echo "-- ssh"
install -d /etc/systemd/system/ssh.service.d
inst 644 ssh-hostkeys.conf /etc/systemd/system/ssh.service.d/nxmesh-hostkeys.conf
/usr/bin/ssh-keygen -A
ln -sfn /usr/lib/systemd/system/ssh.service /etc/systemd/system/multi-user.target.wants/ssh.service
ln -sfn /usr/lib/systemd/system/ssh.service /etc/systemd/system/sshd.service

sync
echo "done. Reboot to use it: sudo reboot"
exit 0
