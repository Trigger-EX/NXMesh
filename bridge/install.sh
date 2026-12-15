#!/bin/sh
# Make this Pi a plug-in air bridge: after this, it starts the bridge at every
# boot and keeps it running, with nobody logged in. Run once, from the repo:
#
#   sudo bridge/install.sh --server 38.133.206.231:11453 --lobby MyLobby \
#        --keys /home/user/air/prod.keys [--python /opt/ldn-venv/bin/python]
#
# Needs the patched rtw88 driver already installed (bridge/README.md, step 1).
# Run again after `git pull` to update; settings are kept unless you pass new ones.
set -e
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
cd "$(dirname "$0")/.."

CONF=/etc/nxmesh/bridge.conf
SERVER= LOBBY= KEYS= PYTHON= MAX= LED_OPTS=
[ -f $CONF ] && . $CONF && MAX=$MAX_STATIONS
while [ $# -gt 0 ]; do
    case "$1" in
        --server) SERVER=$2; shift 2 ;;
        --lobby) LOBBY=$2; shift 2 ;;
        --keys) KEYS_SRC=$2; shift 2 ;;
        --python) PYTHON=$2; shift 2 ;;
        --max-stations) MAX=$2; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
: "${PYTHON:=/opt/ldn-venv/bin/python}"
: "${MAX:=2}"
[ -n "$SERVER" ] && [ -n "$LOBBY" ] || { echo "need --server and --lobby" >&2; exit 2; }
case "$LOBBY" in *" "*) echo "the lobby must not contain spaces" >&2; exit 2 ;; esac
"$PYTHON" -c "import ldn" || { echo "$PYTHON cannot import ldn (pip install ldn==0.0.22)" >&2; exit 1; }

make build/nxmesh-bridge
install -d /opt/nxmesh-bridge /etc/nxmesh
install -m 755 build/nxmesh-bridge bridge/ldn-mode.sh bridge/normal-mode.sh /opt/nxmesh-bridge/
install -m 644 bridge/ldn_air.py /opt/nxmesh-bridge/

# the keys stay on this Pi, readable by root only
if [ -n "$KEYS_SRC" ]; then install -m 600 "$KEYS_SRC" /etc/nxmesh/prod.keys; fi
KEYS=/etc/nxmesh/prod.keys
[ -f $KEYS ] || { echo "no keys yet: pass --keys /path/to/prod.keys" >&2; exit 1; }

cat > $CONF <<CONF
# nxmesh air bridge settings (read by nxmesh-bridge.service).
# Use the server's PUBLIC address: this Pi may run in someone else's home.
SERVER=$SERVER
LOBBY=$LOBBY
KEYS=$KEYS
PYTHON=$PYTHON
MAX_STATIONS=$MAX
# Status LED: the ACT LED flashes fast for 2 s once the server answers, then
# blinks three times every 3 s while connected. "--led off" turns that off;
# add "--led-invert" if the LED is lit when it should be dark.
LED_OPTS="$LED_OPTS"
CONF
chmod 644 $CONF

# keep the Pi's own network manager away from the station interfaces
if [ -f /etc/dhcpcd.conf ]; then
    grep -qs '^denyinterfaces.*ldn\*' /etc/dhcpcd.conf || echo 'denyinterfaces ldn*' >> /etc/dhcpcd.conf
fi
if [ -d /etc/NetworkManager/conf.d ]; then
    printf '[keyfile]\nunmanaged-devices=interface-name:ldn*;driver:rtw_8812au\n' > /etc/NetworkManager/conf.d/nxmesh-ldn.conf
    systemctl reload NetworkManager 2>/dev/null || true
fi

# the driver is built for this exact kernel: don't let an upgrade replace it
if command -v apt-mark >/dev/null; then
    for p in raspberrypi-kernel raspberrypi-bootloader $(dpkg-query -W -f '${Package}\n' 'linux-image-*' 'linux-headers-*' 2>/dev/null); do
        dpkg -s $p 2>/dev/null | grep -q '^Status: install ok installed' || continue
        apt-mark hold $p >/dev/null && echo "holding $p (driver is built for $(uname -r))"
    done
fi

install -m 644 bridge/nxmesh-bridge.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable nxmesh-bridge >/dev/null
systemctl restart nxmesh-bridge
echo "installed. Status: systemctl status nxmesh-bridge   Logs: journalctl -u nxmesh-bridge -f"
