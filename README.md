# AI-Based Self-Healing System for Data Centre Services

Bachelor project – Middle East College. Case study: the data centre of the Royal Army of Oman (lab simulation).

The system monitors servers and containers, detects failures with AI and alert rules, and repairs them
automatically. When local repair is not enough it restores data from a Veeam backup or moves the service to a
disaster recovery (DR) site on Google Cloud. Critical actions (data restore and DR failover) need one click from
the administrator.

## Architecture

| Component | Machine | Tools |
|---|---|---|
| Firewall, load balancer, VPN, IDS | pfSense 192.168.10.254 | pfSense, HAProxy (VIP 192.168.10.50), WireGuard, Suricata |
| Monitoring, AI and decision engine | VM1 192.168.10.10 | Prometheus, Alertmanager, Grafana, Zabbix 8.0, Python |
| Application servers | VM2 192.168.10.20, VM3 192.168.10.21 | Docker Swarm (web, API, PostgreSQL) |
| Backup | NAS 192.168.10.30, Veeam 192.168.10.40 | Samba, Veeam Backup & Replication |
| DR site | dr-vm 192.168.20.20 (Google Cloud) | Docker, warm standby |

## Recovery ladder

| Level | Action | Mode |
|---|---|---|
| L1a | Restart or scale the failed container | Automatic |
| L1b | Restart the database, then the API | Automatic |
| L1c | Move web/API to the other server | Automatic |
| L1d | Add extra containers on the DR server (cloud bursting) | Automatic |
| L2a | Restart the server through the VMware REST API | Automatic |
| L2b | Restore the database files from Veeam | One-click approval |
| L3 | Fail over to the DR site, fail back later | One-click approval |

## Repository structure

```
monitoring/    Prometheus, alert rules, Alertmanager, blackbox exporter, Docker Compose (VM1)
engine/        Decision engine and approval page (Flask)
ai-detector/   Data collection, fault injection, training, live detector
  data/        Labelled training data (history.csv, labels.csv)
  models/      Trained model (Isolation Forest + Random Forest), test report, confusion matrix
zabbix/        Zabbix server (Compose) and API scripts for hosts, Veeam and Suricata items
app/           Application stack (Docker Swarm), nginx, service portal page (VM2/VM3)
scripts/       Database dump and restore scripts (VM2)
dr-site/       DR standby stack, failover / failback scripts, restricted SSH command (dr-vm)
veeam/         L2b restore script run by the engine over WinRM HTTPS (Veeam server)
```

## AI model

Two stages: an Isolation Forest finds abnormal samples and a Random Forest names the fault (memory leak,
high CPU, container down). Trained on 3,175 labelled samples (70 % of the fault episodes for training,
30 % for testing). Test result: accuracy 99.6 %, recall 100 % for every fault class.

## Secrets

No passwords, keys or certificates are stored in this repository. To deploy, create them locally:

- `monitoring/secrets/` – approval.env, haproxy.env, llm.env, veeam.env, vmrest.env, DR SSH key, certificates
- `zabbix/secrets/` – api.env, db.env, snmp.env
- `GRAFANA_ADMIN_PASSWORD` environment variable for Grafana
- Docker secret `db_password` (app stack) and `dr-site/db_password`

## Deployment (summary)

1. VM1: `docker compose up -d` in `monitoring/` and `zabbix/`.
2. VM2: `docker stack deploy -c app/stack.yml app` and `docker stack deploy -c app/agents.yml agents`.
3. dr-vm: copy `dr-site/` to `~/standby`, `docker compose create` (warm standby).
4. Veeam server: copy `veeam/l2b-restore.ps1` to `C:\selfheal\`.
