#!/bin/sh
# Failback step 1 (dr-vm): stop web/api (no new writes), dump the DR database to the DR NAS.
# The dump name ends in -dr.dump so it is recognisable; VM2 then restores the newest dump.
set -eu
cd "$(dirname "$0")"
log() { echo "$(date -Is) $*"; }
TS=$(date +%Y%m%d-%H%M)
F=/tmp/appdb-$TS-dr.dump
trap 'rm -f "$F"' EXIT

docker compose stop web api > /dev/null 2>&1
docker exec standby-db-1 pg_dump -U app -d appdb -Fc > "$F"
smbclient //192.168.20.30/dbdump -A "$HOME/.smb-dbdump" -m SMB3 \
  -c "put $F appdb-$TS-dr.part; rename appdb-$TS-dr.part appdb-$TS-dr.dump" > /dev/null 2>&1
LAST=$(docker exec standby-db-1 psql -U app -d appdb -Atc "SELECT max(created_at) FROM dr_marker" 2>/dev/null || echo "n/a")
log "OK DR database dumped as appdb-$TS-dr.dump (last record $LAST); web/api stopped, db still running"
