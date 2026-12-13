#!/bin/sh
set -eu

binary=$1
fixture=$2
export PNT_DATA_DIR="$fixture/data" PNT_CONFIG_DIR="$fixture/etc" PNT_MANAGE_FIREWALL=0 PNT_DISABLE_QUIC=1
mkdir -p /opt/pnt "$PNT_CONFIG_DIR"
"$binary" _prepare-access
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
test -f /opt/pnt/blocks/volume.json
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
runuser -u nobody -- sh -e -c '
    mkdir /opt/pnt/storage/general/check
    printf original > /opt/pnt/storage/general/check/input
    printf " update" >> /opt/pnt/storage/general/check/input
    mv /opt/pnt/storage/general/check/input /opt/pnt/storage/general/check/output
    test "$(cat /opt/pnt/storage/general/check/output)" = "original update"
    df -P /opt/pnt/storage/general
    test -r /opt/pnt/storage/system/.pnt/local/node.json
    if (printf forbidden > /opt/pnt/storage/system/forbidden) 2>/dev/null; then exit 1; fi
'
"$binary" storage unmount projects | grep -q '"enabled": false'
if mountpoint -q /opt/pnt/storage/projects; then exit 1; fi
stop
service=
start
if mountpoint -q /opt/pnt/storage/projects; then exit 1; fi
"$binary" storage mount projects | grep -q '"mounted": true'
mountpoint -q /opt/pnt/storage/projects
cmp "$fixture/input.txt" '/opt/pnt/storage/projects/reports/Отчёт.txt'
runuser -u nobody -- sh -e -c '
    test "$(cat /opt/pnt/storage/general/check/output)" = "original update"
    rm /opt/pnt/storage/general/check/output
    rmdir /opt/pnt/storage/general/check
'
echo 'PASS: FUSE mounts, unprivileged writes, system protection, capacity, persistent unmount and explicit remount.'
