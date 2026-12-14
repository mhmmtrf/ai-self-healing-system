#!/bin/sh
# Logical backup of appdb (app_db on VM2) to the DR NAS share [dbdump].
# Run by cron every 15 min -> RPO <= 15 min for L3 failover on dr-vm.
# Upload as .part, then rename -> the DR side never sees a half-written dump.
set -eu
TS=$(date +%Y%m%d-%H%M)
F=/tmp/appdb-$TS.dump
trap 'rm -f "$F"' EXIT

CID=$(docker ps -qf name=app_db | head -n1)
[ -n "$CID" ] || { echo "$(date -Is) ERROR app_db not running on this node"; exit 1; }

docker exec "$CID" pg_dump -U app -d appdb -Fc > "$F"
SIZE=$(stat -c %s "$F")

smbclient //192.168.20.30/dbdump -A "$HOME/.smb-dbdump" -m SMB3 \
  -c "put $F appdb-$TS.part; rename appdb-$TS.part appdb-$TS.dump" > /dev/null

echo "$(date -Is) OK appdb-$TS.dump $SIZE bytes"
date +%s > /var/lib/selfheal/dbdump-last-ok   # read by Zabbix (L3 RPO monitoring)
