#!/bin/sh
# Build the update kit for Pis flashed from the bridge image: a tarball with a
# freshly built bridge (static, ARMv6, as in build-image.sh), the scripts,
# units and update-pi.sh. Needs ziglang (pip install ziglang).
#   bridge/image/make-update-kit.sh [OUT.tar.gz]
# On the Pi: tar xzf nxmesh-update.tar.gz && sudo sh nxmesh-update/update-pi.sh
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(realpath "${1:-nxmesh-update.tar.gz}")
T=$(mktemp -d); K=$T/nxmesh-update; mkdir -p "$K"
${PYTHON:-python3} -m ziglang cc -target arm-linux-musleabihf -mcpu=arm1176jzf_s -static -O2 \
    -std=c99 -Wall -Wextra -Werror -pedantic -D_DEFAULT_SOURCE -I"$REPO/core/include" -I"$REPO/node" -I"$REPO/bridge" \
    -o "$K/nxmesh-bridge" "$REPO/bridge/nxmesh-bridge.c" "$REPO/bridge/air_frame.c" "$REPO/core/src/client.c"
cd "$REPO/bridge"
cp nxmesh-bridge.service ldn_air.py ldn-mode.sh normal-mode.sh "$K/"
cd image
cp update-pi.sh nxmesh-diag.sh nxmesh-diag.service nxmesh-diag.timer journald-persistent.conf ssh-hostkeys.conf "$K/"
tar -C "$T" -czf "$OUT" nxmesh-update
rm -rf "$T"
echo "$OUT"
