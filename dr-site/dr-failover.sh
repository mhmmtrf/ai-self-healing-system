#!/bin/sh
# L3 failover: start the warm-standby stack on dr-vm with the latest DB dump from the DR NAS.
# Prints the last restored dr_marker record (data loss -> RPO) and the duration (RTO).
set -eu
cd "$(dirname "$0")"
T0=$(date +%s)
log() { echo "$(date -Is) $*"; }
SMB="smbclient //192.168.20.30/dbdump -A $HOME/.smb-dbdump -m SMB3"

# 1. latest complete dump on the DR NAS (.part files are ignored)
LATEST=$($SMB -c "ls appdb-*.dump" 2>/dev/null | awk '/appdb-.*\.dump/ {print $1}' | sort | tail -n1)
[ -n "$LATEST" ] || { log "ERROR no dump found on DR NAS"; exit 1; }
log "latest dump: $LATEST"
$SMB -c "get $LATEST /tmp/$LATEST" > /dev/null 2>&1
trap 'rm -f "/tmp/$LATEST"' EXIT

# 2. database
docker compose start db > /dev/null
i=0
until [ "$(docker inspect -f '{{.State.Health.Status}}' standby-db-1)" = healthy ]; do
  i=$((i+1)); [ $i -lt 60 ] || { log "ERROR db not healthy after 120 s"; exit 1; }; sleep 2
done
log "db healthy"

# 3. restore
docker exec -i standby-db-1 pg_restore -U app -d appdb --clean --if-exists --no-owner < "/tmp/$LATEST"
log "restore done"

# 4. application
docker compose start api web > /dev/null

# 5. health check
i=0
until curl -fs -o /dev/null http://localhost:8081/ && curl -fs -o /dev/null http://localhost:8081/api/; do
  i=$((i+1)); [ $i -lt 30 ] || { log "ERROR web/api not healthy after 60 s"; exit 1; }; sleep 2
done

# 6. result
LAST=$(docker exec standby-db-1 psql -U app -d appdb -Atc "SELECT max(created_at) FROM dr_marker" 2>/dev/null || echo "n/a")
log "OK DR site serving (web + api + db). last restored record: $LAST. failover duration: $(( $(date +%s) - T0 )) s"
