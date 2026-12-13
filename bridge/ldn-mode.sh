#!/bin/sh
# Switch the RTL8812AU to LDN mode for nxmesh-bridge: reload rtw88 with two
# stations and software crypto, take its normal interface away, and keep the
# Pi's own network stack quiet on the ldn* station interfaces (the bridge
# reads and writes them raw; only ARP is left to the kernel).
# Undo with normal-mode.sh. Nothing here survives a reboot.
set -e
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

# reload only when the driver isn't already in two-station mode: every reload
# makes the kernel re-apply Wi-Fi regulatory rules, which can knock the Pi's
# own Wi-Fi off its network
if [ "$(cat /sys/module/rtw_core/parameters/dual_sta 2>/dev/null)" != Y ] ||
   [ "$(cat /sys/module/rtw_core/parameters/sw_crypto 2>/dev/null)" != Y ] ||
   [ ! -d /sys/module/rtw_8812au ]; then
    modprobe -r rtw_8812au rtw_8812a rtw_88xxa rtw_usb rtw_core 2>/dev/null || true
    modprobe rtw_core dual_sta=1 sw_crypto=1
    modprobe rtw_8812au
    sleep 2
fi

phy=
for p in /sys/class/ieee80211/*; do
    case "$(readlink -f "$p/device/driver")" in *rtw_8812au*) phy=$(basename "$p") ;; esac
done
[ -n "$phy" ] || { echo "no RTL8812AU found" >&2; exit 1; }
for n in /sys/class/ieee80211/"$phy"/device/net/*; do
    [ -e "$n" ] && iw dev "$(basename "$n")" del
done

if command -v iptables >/dev/null; then
    for t in iptables ip6tables; do
        command -v $t >/dev/null || continue
        $t -C INPUT -i ldn+ -j DROP 2>/dev/null || $t -I INPUT -i ldn+ -j DROP
        $t -C OUTPUT -o ldn+ -j DROP 2>/dev/null || $t -I OUTPUT -o ldn+ -j DROP
    done
elif command -v nft >/dev/null; then
    # newer Raspberry Pi OS ships nftables only
    nft delete table inet nxmesh_ldn 2>/dev/null || true
    nft -f - <<'NFT'
table inet nxmesh_ldn {
    chain input { type filter hook input priority -10; iifname "ldn*" drop; }
    chain output { type filter hook output priority -10; oifname "ldn*" drop; }
}
NFT
else
    echo "warning: neither iptables nor nft found: the ldn* interfaces are not firewalled" >&2
fi

grep -qs '^denyinterfaces.*ldn\*' /etc/dhcpcd.conf ||
    grep -qs 'unmanaged-devices=.*ldn\*' /etc/NetworkManager/conf.d/*.conf ||
    echo "warning: keep your network manager off ldn* (see bridge/README.md), or it grabs the stations" >&2
echo "LDN mode on $phy"
