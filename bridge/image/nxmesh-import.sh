#!/bin/sh
# Runs before the bridge at every boot: takes settings and keys from the card's
# boot partition (the FAT one any PC can open), so nobody needs a shell.
#   <boot>/nxmesh/bridge.conf  copied to /etc/nxmesh/bridge.conf (Windows line ends are fine)
#   <boot>/nxmesh/prod.keys    moved to /etc/nxmesh/prod.keys, readable by root only
#   <boot>/nxmesh/wifi.txt     and Imager's network-config: the Pi's own Wi-Fi
BOOT=/boot/firmware
[ -d $BOOT ] || BOOT=/boot
SRC=$BOOT/nxmesh
install -d -m 755 /etc/nxmesh
if [ -f $SRC/bridge.conf ]; then
    tr -d '\r' < $SRC/bridge.conf > /etc/nxmesh/bridge.conf.new &&
        mv /etc/nxmesh/bridge.conf.new /etc/nxmesh/bridge.conf
fi
if [ -s $SRC/prod.keys ]; then
    tr -d '\r' < $SRC/prod.keys > /etc/nxmesh/prod.keys.new &&
        chmod 600 /etc/nxmesh/prod.keys.new &&
        mv /etc/nxmesh/prod.keys.new /etc/nxmesh/prod.keys &&
        rm -f $SRC/prod.keys && sync
    echo "keys imported from the boot partition"
fi
# the Pi's own Wi-Fi, from Imager's network-config or nxmesh/wifi.txt
/usr/bin/python3 /opt/nxmesh-bridge/nxmesh-wifi.py || true
[ -f /etc/nxmesh/prod.keys ] || echo "no keys yet: put prod.keys in the nxmesh folder of the boot partition" >&2
exit 0
