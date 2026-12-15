#!/bin/sh
# Update an already-flashed bridge card from a PC, without reflashing and
# without SSH: copy this script and a "fixes" folder into the card's nxmesh
# folder, then add this to the end of the single line in cmdline.txt:
#
#   systemd.run=/boot/firmware/nxmesh/apply-fixes.sh systemd.run_success_action=reboot systemd.unit=kernel-command-line.target
#
# At the next boot the Pi runs only this script (the same way Raspberry Pi
# Imager's firstrun.sh works), takes the line back out of cmdline.txt, installs
# what is in nxmesh/fixes, writes nxmesh/apply-fixes.log and reboots normally.
#
# nxmesh/fixes may hold (each optional):
#   nxmesh-bridge, nxmesh-bridge.service      the bridge and its unit
#   nxmesh-diag.sh, nxmesh-diag.service, nxmesh-diag.timer   status.txt writer
#   journald-persistent.conf                  keep logs across reboots
#   ssh-hostkeys.conf                         make missing SSH host keys
# SSH is always switched on and missing host keys are made.
BOOT=/boot/firmware
[ -d $BOOT/nxmesh ] || BOOT=/boot
FIX=$BOOT/nxmesh/fixes
LOG=$BOOT/nxmesh/apply-fixes.log
exec >> $LOG 2>&1
echo "== $(date '+%Y-%m-%d %H:%M:%S') apply-fixes"

# first take ourselves out of cmdline.txt, so a failure below can't loop
sed -i 's# *systemd\.run=[^ ]*apply-fixes\.sh##; s# *systemd\.run_success_action=[^ ]*##; s# *systemd\.unit=kernel-command-line\.target##' $BOOT/cmdline.txt
echo "cmdline.txt now: $(cat $BOOT/cmdline.txt)"

mount -o remount,rw / 2>/dev/null
step() { echo "-- $*"; }
inst() {  # inst MODE NAME DEST: install fixes/NAME if present, \r stripped for text
    [ -f "$FIX/$2" ] || return 1
    case "$2" in
        nxmesh-bridge) install -m "$1" "$FIX/$2" "$3" ;;
        *) tr -d '\r' < "$FIX/$2" > "$3.new" && chmod "$1" "$3.new" && mv -f "$3.new" "$3" ;;
    esac
    echo "installed $3"
}

step bridge
install -d /opt/nxmesh-bridge
inst 755 nxmesh-bridge /opt/nxmesh-bridge/nxmesh-bridge
inst 644 nxmesh-bridge.service /etc/systemd/system/nxmesh-bridge.service

step status.txt writer
inst 755 nxmesh-diag.sh /opt/nxmesh-bridge/nxmesh-diag.sh
inst 644 nxmesh-diag.service /etc/systemd/system/nxmesh-diag.service
if inst 644 nxmesh-diag.timer /etc/systemd/system/nxmesh-diag.timer; then
    install -d /etc/systemd/system/timers.target.wants
    ln -sfn /etc/systemd/system/nxmesh-diag.timer /etc/systemd/system/timers.target.wants/nxmesh-diag.timer
fi

step logs kept across reboots
install -d /etc/systemd/journald.conf.d
inst 644 journald-persistent.conf /etc/systemd/journald.conf.d/50-nxmesh-persistent.conf &&
    install -d -m 2755 -g systemd-journal /var/log/journal

step ssh
install -d /etc/systemd/system/ssh.service.d
inst 644 ssh-hostkeys.conf /etc/systemd/system/ssh.service.d/nxmesh-hostkeys.conf
ls /etc/ssh/ssh_host_*_key 2>/dev/null || echo "no SSH host keys yet"
/usr/bin/ssh-keygen -A && echo "host keys: $(ls /etc/ssh/ssh_host_*_key | tr '\n' ' ')"
install -d /etc/systemd/system/multi-user.target.wants
ln -sfn /usr/lib/systemd/system/ssh.service /etc/systemd/system/multi-user.target.wants/ssh.service
ln -sfn /usr/lib/systemd/system/ssh.service /etc/systemd/system/sshd.service
install -d -m 755 /run/sshd; /usr/sbin/sshd -t && echo "sshd config ok" || echo "sshd config check FAILED"

sync
echo "done, rebooting"
exit 0
