#!/bin/bash
# Runs gv-server and gv-web in one container, each on loopback as it insists,
# and forwards one port to each from the container's gateway only.
#
# Why a forwarder: both services serve plain HTTP and gv-web trusts the
# identity header it is sent, so neither will listen on a routable address.
# A published port arrives on the container's own address, so something has
# to carry it to loopback. socat does, and accepts connections from one
# address: the gateway, which is the Mac. Another container on the same
# network is refused before it can send a header.
set -euo pipefail

CONFIG="${GV_WEB_CONFIG:-/etc/galata-vault/web.toml}"
DATA="${GV_DATA:-/var/lib/galata-vault}"
# The default route's gateway, from /proc: this image has no `ip`.
gateway() {
    awk '$2 == "00000000" { h = $3; printf "%d.%d.%d.%d\n", "0x" substr(h,7,2), "0x" substr(h,5,2), "0x" substr(h,3,2), "0x" substr(h,1,2); exit }' /proc/net/route
}
FROM="${GV_ALLOW_FROM:-$(gateway)}"
if [[ -z "$FROM" ]]; then
    echo "gv-entrypoint: no gateway found and GV_ALLOW_FROM is unset; refusing to forward from everywhere" >&2
    exit 1
fi

if [[ "${1:-}" != "" ]]; then
    # `container exec`-style use: `gv-web init`, `gv-web check`, ...
    exec "$@"
fi

pids=()
stop() { kill "${pids[@]}" 2>/dev/null || true; wait || true; }
trap 'stop; exit 0' TERM INT

gv-server local --data-dir "$DATA/gv-server" --listen 127.0.0.1:8750 &
pids+=($!)
gv-web --config "$CONFIG" &
pids+=($!)
socat "TCP-LISTEN:18750,fork,reuseaddr,range=$FROM/32" TCP:127.0.0.1:8750 &
pids+=($!)
socat "TCP-LISTEN:18751,fork,reuseaddr,range=$FROM/32" TCP:127.0.0.1:8751 &
pids+=($!)
echo "gv-entrypoint: forwarding :18750 (gv-server) and :18751 (gv-web) from $FROM only" >&2

# If any of the four stops, stop them all: a half-running pair helps nobody,
# and whatever restarts the container starts gv-web sealed.
wait -n
echo "gv-entrypoint: a process exited; stopping" >&2
stop
exit 1
