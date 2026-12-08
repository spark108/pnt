#!/bin/sh
set -eu

binary=$1
fixture=$2
export PNT_DATA_DIR="$fixture/data" PNT_MANAGE_FIREWALL=0 PNT_DISABLE_QUIC=1
mkdir -p /opt/pnt "$fixture/volume"
service=
stop() {
    if [ -n "$service" ]; then kill -TERM "$service" 2>/dev/null || true; wait "$service" || true; fi
}
trap stop EXIT

start() {
    "$binary" serve > "$fixture/service.log" 2>&1 &
    service=$!
    tries=0
    until mountpoint -q /opt/pnt/storage/general && mountpoint -q /opt/pnt/storage/system; do
        tries=$((tries + 1))
        if [ "$tries" -ge 30 ] || ! kill -0 "$service" 2>/dev/null; then cat "$fixture/service.log"; exit 1; fi
        sleep 1
    done
}

start
"$binary" storage volume add "$fixture/volume"
"$binary" storage area create projects
"$binary" storage mkdir /reports --area projects
printf 'persistent Storage report\n' > "$fixture/input.txt"
"$binary" storage write "$fixture/input.txt" '/reports/Отчёт.txt' --area projects
tries=0
until mountpoint -q /opt/pnt/storage/projects; do
    tries=$((tries + 1))
    if [ "$tries" -ge 20 ]; then cat "$fixture/service.log"; exit 1; fi
    sleep 1
done
cmp "$fixture/input.txt" '/opt/pnt/storage/projects/reports/Отчёт.txt'
if touch /opt/pnt/storage/general/forbidden 2>/dev/null; then exit 1; fi
stop
service=
start
tries=0
until mountpoint -q /opt/pnt/storage/projects; do
    tries=$((tries + 1))
    if [ "$tries" -ge 20 ]; then cat "$fixture/service.log"; exit 1; fi
    sleep 1
done
cmp "$fixture/input.txt" '/opt/pnt/storage/projects/reports/Отчёт.txt'
echo 'PASS: independent FUSE3 mounts, versioned file read, read-only access and remount after service restart.'
