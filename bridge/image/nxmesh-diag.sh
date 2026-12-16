#!/bin/sh
# Write the bridge's state to <boot>/nxmesh/status.txt, so it can be read on
# any PC by putting the card in a reader: no SSH, screen or keyboard needed.
# Runs two minutes after boot and every ten minutes after that
# (nxmesh-diag.timer), and by hand with: sudo /opt/nxmesh-bridge/nxmesh-diag.sh
# Holds no secrets: no keys, no Wi-Fi passwords.
BOOT=/boot/firmware
[ -d $BOOT ] || BOOT=/boot
OUT=$BOOT/nxmesh/status.txt
TMP=/run/nxmesh-status.txt

section() { printf '\n===== %s\n' "$*"; }
run() { section "$*"; "$@" 2>&1 | tail -n "${LINES_MAX:-60}"; }

{
    echo "nxmesh bridge status, written $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "host $(hostname), $(uptime -p 2>/dev/null), kernel $(uname -r)"
    section "addresses"; ip -br addr 2>&1
    section "default route"; ip route show default 2>&1
    run nmcli -f DEVICE,TYPE,STATE,CONNECTION dev status
    section "internet"; ping -c 2 -W 3 1.1.1.1 >/dev/null 2>&1 && echo "ping 1.1.1.1 ok" || echo "ping 1.1.1.1 FAILED"
    section "ssh"
    systemctl is-enabled ssh 2>&1 | sed 's/^/enabled: /'
    systemctl is-active ssh 2>&1 | sed 's/^/active: /'
    ls /etc/ssh/ssh_host_*_key 2>&1
    ss -ltn 2>/dev/null | grep -E ':22( |$)' || echo "nothing listening on port 22"
    LINES_MAX=25 run journalctl -b -u ssh -u regenerate_ssh_host_keys -u sshswitch --no-pager -o short-monotonic
    section "bridge"
    systemctl status nxmesh-bridge --no-pager -n 0 2>&1 | head -n 12
    LINES_MAX=80 run journalctl -b -u nxmesh-bridge -u nxmesh-import --no-pager -o short
    section "adapter"
    lsusb 2>&1 | grep -iE '0bda|realtek' || echo "no Realtek USB adapter found (lsusb)"
    for m in dual_sta sw_crypto; do
        echo "rtw_core $m=$(cat /sys/module/rtw_core/parameters/$m 2>/dev/null || echo '(module not loaded)')"
    done
    run iw dev
    section "kernel log (adapter, USB)"
    dmesg 2>&1 | grep -iE 'rtw|usb|8812|ieee80211|cfg80211' | tail -n 40
    section "firewall"
    nft list table inet nxmesh_ldn 2>&1 | head -n 10
    section "cloud-init (Imager settings)"
    cloud-init status --long 2>&1 | head -n 15
} > $TMP 2>&1

# a PC's editor wants Windows line ends; write next to the old copy, then swap
if [ -d $BOOT/nxmesh ]; then
    sed 's/$/\r/' $TMP > $OUT.new && mv -f $OUT.new $OUT && sync
fi
exit 0
