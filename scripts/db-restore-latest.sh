#!/bin/sh
# Failback step 2 (VM2): restore the newest dump from the DR NAS into app_db.
set -eu
log() { echo "$(date -Is) $*"; }
SMB="smbclient //192.168.20.30/dbdump -A $HOME/.smb-dbdump -m SMB3"

LATEST=$($SMB -c "ls appdb-*.dump" 2>/dev/null | awk '/appdb-.*\.dump/ {print $1}' | sort | tail -n1)
[ -n "$LATEST" ] || { log "ERROR no dump found on DR NAS"; exit 1; }
log "latest dump: $LATEST"
$SMB -c "get $LATEST /tmp/$LATEST" > /dev/null 2>&1
trap 'rm -f "/tmp/$LATEST"' EXIT

CID=$(docker ps -qf name=app_db | head -n1)
[ -n "$CID" ] || { log "ERROR app_db not running on this node"; exit 1; }
docker exec -i "$CID" pg_restore -U app -d appdb --clean --if-exists --no-owner < "/tmp/$LATEST"
LAST=$(docker exec "$CID" psql -U app -d appdb -Atc "SELECT max(created_at) FROM dr_marker" 2>/dev/null || echo "n/a")
log "OK restored $LATEST into app_db (last record $LAST)"
