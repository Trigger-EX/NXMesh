#!/bin/sh
# Back from LDN mode: the adapter works as an ordinary Wi-Fi adapter again.
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
for t in iptables ip6tables; do
    command -v $t >/dev/null || continue
    while $t -D INPUT -i ldn+ -j DROP 2>/dev/null; do :; done
    while $t -D OUTPUT -o ldn+ -j DROP 2>/dev/null; do :; done
done
command -v nft >/dev/null && nft delete table inet nxmesh_ldn 2>/dev/null
modprobe -r rtw_8812au rtw_8812a rtw_88xxa rtw_usb rtw_core 2>/dev/null || true
modprobe rtw_8812au
echo "normal mode"
