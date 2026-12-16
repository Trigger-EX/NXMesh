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
# nxmesh/fixes is the update kit (make-update-kit.sh); its update-pi.sh does
# the installing.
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
if [ -f $FIX/update-pi.sh ]; then
    sh $FIX/update-pi.sh
else
    echo "no update-pi.sh in $FIX"
fi
sync
echo "done, rebooting"
exit 0
