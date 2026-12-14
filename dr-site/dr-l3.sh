#!/bin/sh
# Forced command for the decision engine's SSH key on dr-vm (authorized_keys: command=...,from="192.168.10.10",restrict).
# The key can only run these actions; every call is written to syslog (tag dr-l3).
cd /home/sysadmin/standby || exit 1
ACTION="${SSH_ORIGINAL_COMMAND:-}"
logger -t dr-l3 "engine request: '${ACTION}' from ${SSH_CLIENT%% *}"
case "$ACTION" in
  failover) exec ./dr-failover.sh ;;
  failback) exec ./dr-failback-dump.sh ;;
  getdump)  exec docker exec standby-db-1 pg_dump -U app -d appdb -Fc ;;
  stop)     exec docker compose stop ;;
  status)   exec docker compose ps -a --format "{{.Name}} {{.State}}" ;;
  *)        echo "denied: '${ACTION}'" >&2; logger -t dr-l3 "denied: '${ACTION}'"; exit 2 ;;
esac
