import os, time, sqlite3, threading, datetime, logging, subprocess, base64, hmac, json, io, tarfile, re
from urllib.parse import urlparse
import requests
import docker
from flask import Flask, request, jsonify, render_template_string, redirect, Response

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("engine")

PROM = os.getenv("PROM_URL", "http://prometheus:9090")
VM2_DOCKER = os.getenv("VM2_DOCKER", "tcp://192.168.10.20:2376")
WEB_URL = os.getenv("WEB_URL", "http://192.168.10.20/")
VIP_URL = os.getenv("VIP_URL", "http://192.168.10.50/")          # HAProxy on pfSense (clients)
DR_URL = os.getenv("DR_URL", "http://192.168.20.20:8081/")       # standby web on dr-vm
DR_SSH = os.getenv("DR_SSH", "sysadmin@192.168.20.20")
DR_KEY = os.getenv("DR_KEY", "/secrets/dr_l3_ed25519")
DR_KNOWN_HOSTS = os.getenv("DR_KNOWN_HOSTS", "/secrets/known_hosts")
VEEAM_HOST = os.getenv("VEEAM_HOST", "192.168.10.40")
VEEAM_USER = os.getenv("VEEAM_USER", "")
VEEAM_PASS = os.getenv("VEEAM_PASS", "")
VEEAM_CA = os.getenv("VEEAM_CA", "/secrets/veeam-winrm.pem")   # pinned self-signed WinRM certificate
VEEAM_SCRIPT = r"C:\selfheal\l2b-restore.ps1"
HAP_URL = os.getenv("HAP_URL", "http://192.168.10.254:8404/haproxy-stats")   # HAProxy stats admin on pfSense
HAP_USER = os.getenv("HAP_USER", "selfheal")
HAP_PASS = os.getenv("HAP_PASS", "")
HAP_BACKEND = os.getenv("HAP_BACKEND", "app_backend_ipvANY")
HAP_PRIMARY = ("vm2", "vm3")
VMREST_URL = os.getenv("VMREST_URL", "https://192.168.10.1:8697")   # VMware Workstation REST API on the hypervisor host
VMREST_USER = os.getenv("VMREST_USER", "")
VMREST_PASS = os.getenv("VMREST_PASS", "")
VMREST_CA = os.getenv("VMREST_CA", "/secrets/vmrest/vmrest.crt")
VMX = {"vm2-app": "VM2-App.vmx", "vm3-swarm": "VM3-Swarm.vmx"}      # only the application servers may be power-cycled
L2A_MIN_INTERVAL = 1800                                              # at most one L2a per node every 30 min
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "claude-haiku-5-5")
LLM_URL = os.getenv("LLM_URL", "https://api.anthropic.com/v1/messages")
UNKNOWN_CONF = float(os.getenv("UNKNOWN_CONF", "0.6"))   # Chapter 4.8.3: RF below this -> unknown -> LLM advisor
APPROVER_USER = os.getenv("APPROVER_USER", "")
APPROVER_PASS = os.getenv("APPROVER_PASS", "")
CERTS = "/certs"
DB_PATH = "/data/incidents.db"
COOLDOWN = 120

# Escalation ladder (Chapter 4): lightest action first
LADDER = {
    "ContainerDown": ["L1a", "L2a", "L2b", "L3"],
    "HighMemory":    ["L1a", "L2a", "L2b"],
    "HighCPU":       ["L1c", "L1d"],
    "NodeDown":      ["L2a", "L2b", "L3"],
    "DBDown":        ["L1b", "L2b", "L3"],
    "NetTimeout":    ["L1c"],
}
NEEDS_APPROVAL = {"L2b", "L3"}
# AI detector alert (AIAnomaly, label "class") uses the same ladder as the matching rule
AI_MAP = {"cpu_stress": "HighCPU", "mem_pressure": "HighMemory", "container_down": "ContainerDown"}
PRECHECK = {"ContainerDown"}   # AI alerts: no action if the service is already healthy (e.g. web moved by L1c)
SETTLE = {"HighCPU": 60}  # seconds before the health re-check (default 20)
LEVEL_SETTLE = {"L3": 5, "L2b": 15, "L2a": 0}   # L2a polls in its own re-check  # dr-failover.sh already waits for its own health check
PRIMARY_NODES = ["vm2-app", "vm3-swarm"]
BASE_CONSTRAINTS = ["node.labels.site != dr"]   # normal placement: never on the DR node (same as stack.yml)
BURST_SERVICES = ("app_web", "app_api")

app = Flask(__name__)
busy, last_ok = set(), {}
lock = threading.Lock()
state = {"burst": False}   # True while L1d replicas run on the DR node


class Skip(Exception):
    """Level not applicable in the current situation -> record 'skipped' and escalate."""


def now():
    return datetime.datetime.now().isoformat(timespec="seconds")


def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at TEXT, alert_name TEXT, severity TEXT, node TEXT, service TEXT,
            level TEXT, action TEXT, result TEXT, approved_by TEXT,
            started_at TEXT, finished_at TEXT, duration_s REAL, details TEXT)""")
        # one approval request per (rule, node, service); stays open until the alert resolves (problem 12)
        c.execute("""CREATE TABLE IF NOT EXISTS approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT, last_seen TEXT, notifications INTEGER DEFAULT 1,
            alert_name TEXT, rule TEXT, severity TEXT, node TEXT, service TEXT, ai INTEGER,
            level TEXT, level_idx INTEGER,
            status TEXT, open INTEGER DEFAULT 1,
            decided_by TEXT, decided_at TEXT, result TEXT, details TEXT, closed_at TEXT)""")
        c.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)")
        # advisory LLM: suggestions only, never executed automatically
        c.execute("""CREATE TABLE IF NOT EXISTS advisories (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, trigger TEXT, alert_name TEXT, node TEXT,
            request_id INTEGER, model TEXT, diagnosis TEXT, action TEXT, confidence REAL, rationale TEXT,
            risks TEXT, latency_s REAL, error TEXT, context TEXT)""")


def record(**f):
    with db() as c:
        c.execute(f"INSERT INTO incidents ({','.join(f)}) VALUES ({','.join('?' * len(f))})",
                  list(f.values()))
    log.info("INCIDENT %s", f)


def kv_get(k, default=None):
    with db() as c:
        r = c.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
    return r["v"] if r else default


def kv_set(k, v):
    with db() as c:
        c.execute("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))


def vm2():
    tls = docker.tls.TLSConfig(client_cert=(f"{CERTS}/cert.pem", f"{CERTS}/key.pem"),
                               ca_cert=f"{CERTS}/ca.pem", verify=True)
    return docker.DockerClient(base_url=VM2_DOCKER, tls=tls, timeout=30)


def prom(query):
    r = requests.get(f"{PROM}/api/v1/query", params={"query": query}, timeout=10).json()
    return r.get("data", {}).get("result", [])


def prom_value(query):
    res = prom(query)
    return float(res[0]["value"][1]) if res else None


def top_memory_service(node):
    # only containers seen in the last 30 s (cAdvisor keeps stopped containers for the 5-min lookback)
    sel = (f'node="{node}",'
           'container_label_com_docker_swarm_service_name=~"app_.*"')
    q = ('topk(1, sum by (container_label_com_docker_swarm_service_name) ('
         f'container_memory_working_set_bytes{{{sel}}} '
         f'and on(id, node) (time() - container_last_seen{{{sel}}} < 30)))')
    res = prom(q)
    return res[0]["metric"].get("container_label_com_docker_swarm_service_name") if res else None


# ---------- DR channel (forced command dr-l3.sh on dr-vm: failover | failback | stop | status) ----------
def dr_ssh(cmd, timeout=300):
    r = subprocess.run(
        ["ssh", "-i", DR_KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
         "-o", f"UserKnownHostsFile={DR_KNOWN_HOSTS}", "-o", "ConnectTimeout=15", DR_SSH, cmd],
        capture_output=True, text=True, timeout=timeout)
    out = (r.stdout + r.stderr).strip()
    if r.returncode != 0:
        raise RuntimeError(f"dr-vm '{cmd}' exit {r.returncode}: {out[-500:]}")
    return out


# ---------- Recovery actions ----------
def l1a_restart(svc, node):
    s = vm2().services.get(svc)
    replicas = s.attrs["Spec"].get("Mode", {}).get("Replicated", {}).get("Replicas")
    if replicas == 0:
        s.scale(1)
        return f"{svc}: replicas 0 -> 1"
    s.force_update()
    return f"{svc}: forced container restart"


def l1b_db_reconnect(svc, node):
    cli = vm2()
    cli.services.get("app_db").force_update()
    cli.services.get("app_api").force_update()
    return "restarted app_db, then app_api to reconnect"


def node_cpu(node):
    return prom_value(f'100 - avg(rate(node_cpu_seconds_total{{mode="idle",node="{node}"}}[1m])) * 100')


def spare_primary(node):
    """Another primary node that is up and not overloaded (target for L1c)."""
    for other in PRIMARY_NODES:
        if other == node:
            continue
        if prom_value(f'up{{job="node",node="{other}"}}') == 1:
            cpu = node_cpu(other)
            if cpu is not None and cpu < 70:
                return other
    return None


def l1c_shift(svc, node):
    target = spare_primary(node)
    if target is None:
        raise Skip("no other primary node up and below 70 % CPU")
    cli = vm2()
    for name in BURST_SERVICES:
        cli.services.get(name).update(constraints=BASE_CONSTRAINTS + [f"node.hostname!={node}"])
    return f"moved app_web, app_api away from {node} (target {target}; db stays)"


def l1d_burst(svc, node):
    """Cloud bursting: allow the DR node and add one replica of web and api (placed on the empty DR node)."""
    cli = vm2()
    for name in BURST_SERVICES:
        s = cli.services.get(name)
        cur = s.attrs["Spec"].get("Mode", {}).get("Replicated", {}).get("Replicas", 1)
        s.update(constraints=[], mode=docker.types.ServiceMode("replicated", replicas=cur + 1))
    state["burst"] = True
    return "burst: site constraint lifted, app_web and app_api +1 replica (DR node dr-vm)"


def veeam_run(dry_run=False, timeout=900):
    """Run the fixed restore script on the Veeam server over WinRM HTTPS (5986, NTLM, pinned certificate)."""
    from pypsrp.client import Client
    c = Client(VEEAM_HOST, username=VEEAM_USER, password=VEEAM_PASS, ssl=True, port=5986, auth="ntlm",
               cert_validation=VEEAM_CA, operation_timeout=60, read_timeout=90, connection_timeout=15)
    cmd = f"pwsh -NoProfile -File {VEEAM_SCRIPT}" + (" -DryRun" if dry_run else "")
    result = {}
    t = threading.Thread(target=lambda: result.update(r=c.execute_cmd(cmd)), daemon=True)
    t.start()
    t.join(timeout)
    if "r" not in result:
        raise RuntimeError(f"Veeam script did not finish within {timeout} s")
    out, err, rc = result["r"]
    lines = [l for l in (out or "").splitlines() if l.strip()]
    if rc != 0 or not lines or not lines[-1].startswith("OK"):
        raise RuntimeError(f"Veeam script rc={rc}: {((err or '') + ' ' + (out or '')).strip()[-500:]}")
    return lines[-1]


def wait_db_tasks(cli, running, timeout):
    t0 = time.time()
    while time.time() - t0 < timeout:
        tasks = cli.services.get("app_db").tasks(filters={"desired-state": "running"})
        n = sum(1 for t in tasks if t["Status"]["State"] == "running")
        if (n > 0) == running:
            return True
        time.sleep(3)
    return False


def l2b_restore(svc, node):
    """Veeam restore of the application database files on VM2 (server must be running; otherwise -> L3)."""
    try:
        cli = vm2()
        cli.ping()
    except Exception:
        raise Skip("VM2 not reachable - file restore needs the running server, escalating to DR")
    # re-read the service before every scale: a stale spec version is rejected ("update out of sequence")
    db_scale = lambda n: cli.services.get("app_db").scale(n)
    db_scale(0)
    if not wait_db_tasks(cli, running=False, timeout=60):
        db_scale(1)
        raise RuntimeError("app_db did not stop within 60 s - restore not started")
    try:
        out = veeam_run()
    finally:
        db_scale(1)   # always start the database again, also when the restore failed
    wait_db_tasks(cli, running=True, timeout=120)
    return "app_db stopped, Veeam restore of the database files, app_db started: " + out


def l3_failover(svc, node):
    """DR failover: latest DB dump restored on dr-vm, standby web/api/db started; HAProxy uses its backup server."""
    if http_ok(WEB_URL, timeout=3):
        raise Skip("primary application server (VM2, database host) still answers - DR failover not needed")
    with lock:   # claim the failover before it starts: a second approved L3 must not run in parallel
        if kv_get("dr_active") in ("1", "starting"):
            raise Skip("DR site already active - failover not repeated (would overwrite data written on DR)")
        kv_set("dr_active", "starting")
    try:
        out = dr_ssh("failover", timeout=300)
    except Exception:
        kv_set("dr_active", "0")
        raise
    m = re.search(r"last restored record: (\d{4}-\d\d-\d\d[ T][\d:.]+(?:[+-]\d\d(?::?\d\d)?)?)", out)
    kv_set("dr_restore_point", m.group(1) if m else "")
    kv_set("fb_conflict", "")
    kv_set("dr_active", "1")
    kv_set("dr_since", now())
    try:   # primary held in maintenance: when VM2 comes back, clients stay on DR until failback has finished
        hap_set("maint")
        kv_set("hap_hold", "1")
        held = "vm2/vm3 held in HAProxy MAINT"
    except Exception as e:
        held = f"WARNING HAProxy MAINT failed: {e}"
    return "DR failover executed on dr-vm: " + " | ".join(out.splitlines()[-3:]) + " | " + held


# ---------- HAProxy on pfSense: hold the primary servers in MAINT while DR serves (stats admin, VM1 only) ----------
def hap_state():
    r = requests.get(HAP_URL + ";csv", auth=(HAP_USER, HAP_PASS), timeout=10)
    r.raise_for_status()
    out = {}
    for line in r.text.splitlines():
        f = line.split(",")
        if len(f) > 17 and f[0] == HAP_BACKEND:
            out[f[1]] = f[17]
    return out


def hap_set(action, servers=HAP_PRIMARY):
    for srv in servers:
        r = requests.post(HAP_URL, auth=(HAP_USER, HAP_PASS), timeout=10, allow_redirects=False,
                          data={"s": srv, "action": action, "b": HAP_BACKEND})
        if "st=DONE" not in r.headers.get("Location", ""):
            raise RuntimeError(f"HAProxy {action} {srv}: {r.status_code} {r.headers.get('Location')}")
    return action


def hap_watchdog():
    """HAProxy forgets MAINT on every reload (pfSense Apply) - re-assert it while DR holds the service."""
    while True:
        time.sleep(30)
        try:
            if kv_get("hap_hold") == "1":
                st = hap_state()
                lost = [s for s in HAP_PRIMARY if not st.get(s, "").startswith("MAINT")]
                if lost:
                    hap_set("maint", lost)
                    log.warning("HAProxy: MAINT re-applied to %s (DR active)", lost)
        except Exception as e:
            log.warning("HAProxy watchdog: %s", e)


threading.Thread(target=hap_watchdog, daemon=True).start()


# ---------- L2a: restart the server through the hypervisor (VMware Workstation REST API) ----------
VMREST_MT = "application/vnd.vmware.vmw.rest-v1+json"


def vmrest(method, path, body=None):
    r = requests.request(method, VMREST_URL + path, auth=(VMREST_USER, VMREST_PASS), verify=VMREST_CA, timeout=60,
                         headers={"Accept": VMREST_MT, "Content-Type": VMREST_MT}, data=body)
    r.raise_for_status()
    return r.json() if r.content else {}


def vm_id(node):
    name = VMX[node].lower()
    for v in vmrest("GET", "/api/vms"):
        if v["path"].replace("\\", "/").lower().endswith("/" + name):
            return v["id"]
    raise RuntimeError(f"{VMX[node]} not registered in VMware Workstation")


def vm_power(vid, state=None):
    if state is None:
        return vmrest("GET", f"/api/vms/{vid}/power").get("power_state")
    return vmrest("PUT", f"/api/vms/{vid}/power", state).get("power_state")


def l2a_restart(svc, node):
    if node not in VMX:
        raise Skip(f"{node} is not an application server that L2a may restart")
    if kv_get("l2a_paused") == "1":
        raise Skip("L2a paused by the administrator (maintenance)")
    last = float(kv_get(f"l2a_last_{node}", "0"))
    if time.time() - last < L2A_MIN_INTERVAL:
        raise Skip(f"L2a already done for {node} {int(time.time() - last)} s ago (limit one per {L2A_MIN_INTERVAL // 60} min)")
    vid = vm_id(node)
    before = vm_power(vid)
    kv_set(f"l2a_last_{node}", str(time.time()))
    if before == "poweredOff":
        vm_power(vid, "on")
        return f"{VMX[node]} was powered off - powered on through the hypervisor"
    vm_power(vid, "shutdown")                      # graceful (VMware Tools)
    t0 = time.time()
    while time.time() - t0 < 90 and vm_power(vid) != "poweredOff":
        time.sleep(5)
    hard = vm_power(vid) != "poweredOff"
    if hard:
        vm_power(vid, "off")
    vm_power(vid, "on")
    return f"{VMX[node]} restarted through the hypervisor ({'hard power-off' if hard else 'guest shutdown'} + power on)"


def dr_tasks_running(service="app_web"):
    cli = vm2()
    dr_ids = {n.id for n in cli.nodes.list(filters={"node.label": "site=dr"})}
    tasks = cli.services.get(service).tasks(filters={"desired-state": "running"})
    return sum(1 for t in tasks if t.get("NodeID") in dr_ids and t["Status"]["State"] == "running")


def l1c_revert(node, source="HighCPU"):
    """Load resolved: back to normal placement (base constraint, 1 replica) - undoes L1c and L1d."""
    try:
        cli = vm2()
        was_burst = state["burst"]
        for name in BURST_SERVICES:
            s = cli.services.get(name)
            if was_burst:
                s.update(constraints=BASE_CONSTRAINTS, mode=docker.types.ServiceMode("replicated", replicas=1))
            else:
                s.update(constraints=BASE_CONSTRAINTS)
        state["burst"] = False
        level = "L1d-revert" if was_burst else "L1c-revert"
        action = ("removed burst replicas from the DR node, app_web/app_api back to 1 replica on the primary site"
                  if was_burst else "returned app_web, app_api to normal placement")
        record(detected_at=now(), alert_name=source, node=node, level=level,
               action=action, result="done", started_at=now(), finished_at=now(), duration_s=0)
    except Exception as e:
        log.warning("revert failed: %s", e)


ACTIONS = {"L1a": l1a_restart, "L1b": l1b_db_reconnect, "L1c": l1c_shift, "L1d": l1d_burst,
           "L2a": l2a_restart, "L2b": l2b_restore, "L3": l3_failover}


# ---------- Health re-check ----------
def http_ok(url, timeout=5):
    try:
        return requests.get(url, timeout=timeout).status_code == 200
    except Exception:
        return False


def http_text(url, timeout=5):
    try:
        return requests.get(url, timeout=timeout).text
    except Exception:
        return ""


def healthy(alert, node, svc, ai=False, level=None):
    try:
        if level == "L1d":   # burst succeeded = extra web task running on the DR node and the site answers
            return dr_tasks_running("app_web") >= 1 and requests.get(WEB_URL, timeout=5).status_code == 200
        if level == "L2a":   # server back: node_exporter up again (+ the rule's own check), polled up to 5 min
            t0 = time.time()
            while time.time() - t0 < 300:
                if prom_value(f'up{{job="node",node="{node}"}}') == 1 and (
                        alert == "NodeDown" or healthy(alert, node, svc, ai)):
                    return True
                time.sleep(10)
            return False
        if level == "L2b":   # database running again and the site answers
            return wait_db_tasks(vm2(), running=True, timeout=5) and http_ok(WEB_URL)
        if level == "L3":    # DR standby answers and clients get 200 through the HAProxy VIP
            return http_ok(DR_URL) and "dr-api" in http_text(VIP_URL + "api/")
        if alert == "NetTimeout":   # clients get a fast answer through the VIP again
            for _ in range(9):   # max 90 s
                ok = prom_value('probe_success{job="web-probe",node="vip"}')
                d = prom_value('probe_duration_seconds{job="web-probe",node="vip"}')
                if ok == 1 and d is not None and d < 0.5:
                    return True
                time.sleep(10)
            return False
        if alert == "DBDown":   # postgres answers the exporter again and the site answers
            for _ in range(6):   # restart + next 15 s scrape, max 60 s
                if (prom_value('count(pg_database_size_bytes{job="postgres"})') or 0) > 0 and http_ok(WEB_URL):
                    return True
                time.sleep(10)
            return False
        if alert == "ContainerDown":
            return requests.get(WEB_URL, timeout=5).status_code == 200
        if alert == "HighCPU":
            v = prom_value(f'100 - avg(rate(node_cpu_seconds_total{{mode="idle",node="{node}"}}[1m])) * 100')
            return v is not None and v < 85
        if alert == "HighMemory":
            v = prom_value(f'(1 - node_memory_MemAvailable_bytes{{node="{node}"}} / '
                           f'node_memory_MemTotal_bytes{{node="{node}"}}) * 100')
            return v is not None and v < (80 if ai else 90)   # AI detects pressure below 90 %
        if alert == "NodeDown":
            return prom_value(f'up{{job="node",node="{node}"}}') == 1
    except Exception as e:
        log.warning("health check error: %s", e)
    return False


# ---------- Advisory LLM (Chapter 4.8.3) - suggestions only, the engine never executes them ----------
ADVICE_ACTIONS = {
    "none": "no action, keep observing",
    "L1a": "restart / scale up the affected application service",
    "L1b": "restart the database, then the api to reconnect",
    "L1c": "move web/api away from the loaded primary node",
    "L1d": "cloud bursting: extra web/api replicas on the DR node",
    "L2b": "Veeam restore of the database files on VM2 (VM2 must be running)",
    "L3": "DR failover of the whole site to the cloud (only if the primary site is down)",
    "manual": "needs a human investigation, no automatic action fits",
}
ADVISOR_SYSTEM = (
    "You are the advisory component of a self-healing infrastructure lab. Primary site: vm2-app "
    "(Docker Swarm manager, runs web, api and the PostgreSQL database app_db) and vm3-swarm (worker, web/api only). "
    "DR site in the cloud: dr-vm (warm standby, used only by L3). You receive monitoring data and must suggest ONE "
    "action from the allowed list. You never execute anything; an administrator decides. Be conservative: prefer the "
    "lightest action that fits, recommend L3 only when the primary site cannot serve, and say 'manual' when the data "
    "is not conclusive. Answer with a single JSON object only, no other text, with the keys: diagnosis (one sentence), "
    "recommended_action (one of the allowed keys), confidence (0 to 1), rationale (max two sentences), risks (one sentence)."
)


def node_snapshot(node):
    q = {
        "up": f'up{{job="node",node="{node}"}}',
        "cpu_pct": f'100 - avg(rate(node_cpu_seconds_total{{mode="idle",node="{node}"}}[1m])) * 100',
        "mem_pct": f'(1 - node_memory_MemAvailable_bytes{{node="{node}"}} / node_memory_MemTotal_bytes{{node="{node}"}}) * 100',
        "load1": f'node_load1{{node="{node}"}}',
        "app_containers": f'count(time() - container_last_seen{{node="{node}",container_label_com_docker_swarm_service_name=~"app_.*"}} < 30)',
        "ai_anomaly_score": f'ai_anomaly_score{{node="{node}"}}',
        "ai_rf_confidence": f'ai_rf_confidence{{node="{node}"}}',
    }
    out = {}
    for k, expr in q.items():
        try:
            v = prom_value(expr)
            out[k] = None if v is None else round(v, 2)
        except Exception:
            out[k] = None
    return out


def advisor_context(alert_name=None, node=None, extra=None):
    with db() as c:
        inc = c.execute("SELECT detected_at, alert_name, node, level, result FROM incidents ORDER BY id DESC LIMIT 8").fetchall()
    try:
        firing = [r["metric"].get("alertname") + ":" + r["metric"].get("node", "-")
                  for r in prom('ALERTS{alertstate="firing"}')]
    except Exception:
        firing = []
    ctx = {
        "time": now(),
        "trigger_alert": alert_name, "trigger_node": node,
        "nodes": {n: node_snapshot(n) for n in PRIMARY_NODES},
        "dr_vm_up": prom_value('up{job="dr-node"}'),
        "site_vm2_http_200": http_ok(WEB_URL, timeout=3),
        "site_vip_http_200": http_ok(VIP_URL, timeout=3),
        "dr_failover_active": kv_get("dr_active", "0") == "1",
        "firing_alerts": firing,
        "recent_incidents": [dict(r) for r in inc],
        "allowed_actions": ADVICE_ACTIONS,
    }
    if extra:
        ctx.update(extra)
    return ctx


def llm_advise(trigger, alert_name=None, node=None, request_id=None, extra=None):
    """Ask the LLM for a suggestion and store it; never raises, never acts."""
    t0 = time.time()
    rec = dict(created_at=now(), trigger=trigger, alert_name=alert_name, node=node, request_id=request_id,
               model=LLM_MODEL)
    try:
        ctx = advisor_context(alert_name, node, extra)
        rec["context"] = json.dumps(ctx, default=str)[:6000]
        if not LLM_API_KEY:
            raise RuntimeError("LLM_API_KEY not set")
        r = requests.post(LLM_URL, timeout=40, headers={
            "x-api-key": LLM_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json"},
            json={"model": LLM_MODEL, "max_tokens": 1000, "system": ADVISOR_SYSTEM,
                  "messages": [{"role": "user", "content": "Monitoring data (JSON):\n" + rec["context"]}]})
        r.raise_for_status()
        body = r.json()
        text = "".join(b.get("text", "") for b in body.get("content", []))
        try:
            j = json.loads(text[text.find("{"): text.rfind("}") + 1])
        except ValueError:
            raise RuntimeError(f"no valid JSON (stop_reason={body.get('stop_reason')}): {text[:200]}")
        act = str(j.get("recommended_action", "manual"))
        rec.update(diagnosis=str(j.get("diagnosis", ""))[:500], action=act if act in ADVICE_ACTIONS else "manual",
                   confidence=float(j.get("confidence") or 0), rationale=str(j.get("rationale", ""))[:600],
                   risks=str(j.get("risks", ""))[:300])
    except Exception as e:
        rec["error"] = str(e)[:300]
    rec["latency_s"] = round(time.time() - t0, 1)
    with db() as c:
        c.execute(f"INSERT INTO advisories ({','.join(rec)}) VALUES ({','.join('?' * len(rec))})", list(rec.values()))
    log.info("ADVISORY %s", {k: rec.get(k) for k in ("trigger", "alert_name", "node", "action", "confidence", "error", "latency_s")})
    return rec


def advise_async(*a, **k):
    threading.Thread(target=llm_advise, args=a, kwargs=k, daemon=True).start()


# ---------- Failback (one action): DR dump -> compare on VM2 in a temporary DB -> restore only if DR is newer ----------
def dr_ssh_bytes(cmd, timeout=300):
    r = subprocess.run(
        ["ssh", "-i", DR_KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
         "-o", f"UserKnownHostsFile={DR_KNOWN_HOSTS}", "-o", "ConnectTimeout=15", DR_SSH, cmd],
        capture_output=True, timeout=timeout)
    if r.returncode != 0 or not r.stdout:
        raise RuntimeError(f"dr-vm '{cmd}' exit {r.returncode}: {r.stderr.decode(errors='replace')[-300:]}")
    return r.stdout


def failback_full(mode="auto"):
    """mode auto: decide by comparing both sides with the restore point; force_dr / keep_primary: administrator
    decision after a conflict. Returns (result, details)."""
    steps = []
    if kv_get("dr_active") != "1":
        raise RuntimeError("DR is not active - nothing to fail back")
    cli = vm2()
    cli.ping()                                               # VM2 (Swarm manager, database host) must be back
    cs = cli.containers.list(filters={"label": "com.docker.swarm.service.name=app_db", "status": "running"})
    if not cs:
        raise RuntimeError("app_db container not running on VM2")
    db = cs[0]

    def sql(dbname, q):
        rc, out = db.exec_run(["psql", "-U", "app", "-d", dbname, "-Atc", q])
        if rc != 0:
            raise RuntimeError(f"psql {dbname}: {out.decode(errors='replace')[-200:]}")
        return out.decode().strip()

    def load_dr_dump():
        dump = dr_ssh_bytes("getdump")                       # live pg_dump of the DR database
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            ti = tarfile.TarInfo("dr.dump")
            ti.size, ti.mode = len(dump), 0o644
            t.addfile(ti, io.BytesIO(dump))
        db.put_archive("/tmp", buf.getvalue())
        sql("postgres", "DROP DATABASE IF EXISTS appdb_drcheck")
        sql("postgres", "CREATE DATABASE appdb_drcheck")
        db.exec_run(["pg_restore", "-U", "app", "-d", "appdb_drcheck", "--no-owner", "/tmp/dr.dump"])
        return len(dump)

    newest = "SELECT coalesce(extract(epoch FROM max(created_at)), 0) FROM dr_marker"
    fmt = lambda t: datetime.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S") if t else "none"
    rp_txt = kv_get("dr_restore_point", "")
    try:
        if mode == "auto":                                   # 1) pre-check with a live dump - nothing stopped yet
            load_dr_dump()
            dr_t, pr_t = float(sql("appdb_drcheck", newest)), float(sql("appdb", newest))
            rp = float(sql("postgres", f"SELECT extract(epoch FROM timestamptz '{rp_txt}')")) if rp_txt else None
            dr_w = rp is not None and dr_t > rp + 1
            pr_w = rp is None or pr_t > rp + 1
            steps.append(f"restore point {fmt(rp) if rp else 'unknown'} | newest row DR {fmt(dr_t)} / VM2 {fmt(pr_t)}")
            if (rp is None) or (dr_w and pr_w):
                detail = (" | ".join(steps) + " | CONFLICT: " +
                          ("restore point unknown" if rp is None else
                           "both sites have writes after the restore point (VM2 rows never reached DR, DR rows never reached VM2)") +
                          " - nothing changed, DR keeps serving; administrator decides")
                kv_set("fb_conflict", detail)
                return "conflict", detail
            mode = "force_dr" if dr_w else "keep_primary"
            steps.append("DR has new writes, VM2 none -> restore on VM2" if dr_w else "DR received no writes -> VM2 data kept")
        else:
            steps.append(f"administrator decision: {mode}")
        # 2) stop DR writes, final consistent dump, apply the decision
        steps.append(dr_ssh("failback", timeout=300).splitlines()[-1])
        if mode == "force_dr":
            steps.append(f"final DR dump {load_dr_dump()} bytes")
            rc, _ = db.exec_run(["pg_restore", "-U", "app", "-d", "appdb", "--clean", "--if-exists", "--no-owner",
                                 "/tmp/dr.dump"])
            steps.append(f"DR data restored on VM2 (rc {rc}), VM2 newest now {fmt(float(sql('appdb', newest)))}")
            decision = "restored"
        else:
            decision = "restore_skipped"
    finally:
        db.exec_run(["psql", "-U", "app", "-d", "postgres", "-c", "DROP DATABASE IF EXISTS appdb_drcheck"])
        db.exec_run(["rm", "-f", "/tmp/dr.dump"])
    dr_ssh("stop", timeout=120)
    kv_set("dr_active", "0")
    kv_set("fb_conflict", "")
    steps.append("DR standby stopped (warm standby)")
    hap_set("ready")
    kv_set("hap_hold", "0")
    steps.append("vm2/vm3 READY in HAProxy - clients back on the primary site")
    return decision, " | ".join(steps)


# ---------- Approval requests ----------
def open_request(rule, node, svc):
    with db() as c:
        return c.execute("SELECT * FROM approvals WHERE rule=? AND node=? AND service=? AND open=1 "
                         "ORDER BY id DESC LIMIT 1", (rule, node, svc)).fetchone()


def touch_request(req_id):
    with db() as c:
        c.execute("UPDATE approvals SET last_seen=?, notifications=notifications+1 WHERE id=?", (now(), req_id))


def create_request(base, rule, ai, level, idx):
    with db() as c:
        cur = c.execute(
            "INSERT INTO approvals (created_at, last_seen, alert_name, rule, severity, node, service, ai, "
            "level, level_idx, status) VALUES (?,?,?,?,?,?,?,?,?,?, 'pending')",
            (now(), now(), base["alert_name"], rule, base.get("severity"), base["node"], base["service"],
             int(ai), level, idx))
        return cur.lastrowid


def finish_request(req_id, result, details=None):
    with db() as c:
        c.execute("UPDATE approvals SET result=?, details=? WHERE id=?", (result, details, req_id))


def close_requests(alert_name, rule, node):
    """Alert resolved: close its requests; a request still pending becomes 'cancelled'."""
    with db() as c:
        n = c.execute("UPDATE approvals SET status=CASE WHEN status='pending' THEN 'cancelled' ELSE status END, "
                      "open=0, closed_at=? WHERE alert_name=? AND rule=? AND node=? AND open=1",
                      (now(), alert_name, rule, node)).rowcount
    if n:
        log.info("closed %d approval request(s) for %s %s (alert resolved)", n, alert_name, node)


# ---------- Check -> Act -> Re-check -> Record -> Escalate ----------
def alert_identity(labels):
    name = labels.get("alertname", "unknown")
    ai = name == "AIAnomaly"
    rule = AI_MAP.get(labels.get("class"), "unknown") if ai else name
    if ai:
        name = f"AIAnomaly/{labels.get('class')}"
    node = labels.get("node", "vm2-app")
    return name, ai, rule, node


def run_ladder(base, rule, node, svc, ai, start=0, approval=None):
    """Run the ladder from level index 'start'. approval = (level_idx, user, request_id) for an approved level."""
    levels = LADDER.get(rule, [])
    for i in range(start, len(levels)):
        level = levels[i]
        approved = approval is not None and approval[0] == i
        t0, started = time.time(), now()
        if level in NEEDS_APPROVAL and not approved:
            req = create_request(base, rule, ai, level, i)
            advise_async("approval_request", base["alert_name"], base["node"], req,
                         {"pending_decision": f"{level}: {LEVEL_DESC.get(level, level)}"})
            record(**base, level=level, action=f"waiting for administrator approval (request #{req})",
                   result="awaiting_approval", started_at=started, finished_at=now(), duration_s=0)
            return
        who = approval[1] if approved else None
        fn = ACTIONS.get(level)
        if fn is None:
            record(**base, level=level, action="not available in this phase", result="skipped",
                   approved_by=who, started_at=started, finished_at=now(), duration_s=0)
            if approved:
                finish_request(approval[2], "skipped", "not available in this phase")
            continue
        try:
            action = fn(svc, node)
        except Skip as e:
            record(**base, level=level, action=f"not applicable: {e}", result="skipped", approved_by=who,
                   started_at=started, finished_at=now(), duration_s=round(time.time() - t0, 1))
            if approved:
                finish_request(approval[2], "skipped", str(e))
            continue
        except Exception as e:
            record(**base, level=level, action="error", result="error", details=str(e), approved_by=who,
                   started_at=started, finished_at=now(), duration_s=round(time.time() - t0, 1))
            if approved:
                finish_request(approval[2], "error", str(e))
            continue
        time.sleep(LEVEL_SETTLE.get(level, SETTLE.get(rule, 20)))
        ok = healthy(rule, node, svc, ai, level)
        record(**base, level=level, action=action, result="resolved" if ok else "failed", approved_by=who,
               started_at=started, finished_at=now(), duration_s=round(time.time() - t0, 1))
        if approved:
            finish_request(approval[2], "resolved" if ok else "failed", action)
        if ok:
            with lock:
                last_ok[(rule, node, svc)] = time.time()
            return
    if levels and start < len(levels):   # every remaining level skipped or failed -> ask the advisor
        advise_async("ladder_exhausted", base["alert_name"], base["node"], None,
                     {"ladder": levels, "note": "all automatic levels were tried without recovery"})


def handle(alert):
    labels = alert.get("labels", {})
    name, ai, rule, node = alert_identity(labels)
    svc = labels.get("container_label_com_docker_swarm_service_name", "app_web")
    if rule == "HighMemory":
        svc = top_memory_service(node) or "app_api"
    key = (rule, node, svc)   # rule and AI alerts for the same fault share busy/cooldown
    if ai:   # Chapter 4.8.3: the RF is not sure -> unknown anomaly -> advisory LLM, no automatic action
        conf = None
        try:
            conf = prom_value(f'ai_rf_confidence{{node="{node}"}}')
        except Exception:
            pass
        if labels.get("class") == "unknown" or (conf is not None and conf < UNKNOWN_CONF):
            ukey = ("unknown", node)
            with lock:
                if time.time() - last_ok.get(ukey, 0) < 300:
                    return
                last_ok[ukey] = time.time()
            cs = "n/a" if conf is None else f"{conf:.2f}"
            record(detected_at=now(), alert_name=name, severity=labels.get("severity"), node=node, service=svc,
                   level="advisory", action=f"unknown anomaly (RF confidence {cs} < {UNKNOWN_CONF}) - LLM advisor asked, no automatic action",
                   result="advisory", started_at=now(), finished_at=now(), duration_s=0)
            advise_async("unknown_anomaly", name, node, None, {"rf_confidence": conf, "ai_class": labels.get("class")})
            return
    req = open_request(rule, node, svc)
    if req:   # problem 12: a request for this fault is already open -> no new ladder run, no new records
        touch_request(req["id"])
        return
    with lock:
        if key in busy or time.time() - last_ok.get(key, 0) < COOLDOWN:
            return
        busy.add(key)
    base = dict(detected_at=now(), alert_name=name, severity=labels.get("severity"),
                node=node, service=svc)
    try:
        if ai and rule in PRECHECK and healthy(rule, node, svc, ai):
            record(**base, level="check", action="service already healthy - no action", result="no_action",
                   started_at=now(), finished_at=now(), duration_s=0)
            with lock:
                last_ok[key] = time.time()   # ignore repeated notifications for COOLDOWN
            return
        run_ladder(base, rule, node, svc, ai)
    finally:
        with lock:
            busy.discard(key)


def continue_from_request(req, start, approval=None):
    key = (req["rule"], req["node"], req["service"])
    base = dict(detected_at=now(), alert_name=req["alert_name"], severity=req["severity"],
                node=req["node"], service=req["service"])
    with lock:
        busy.add(key)
    try:
        run_ladder(base, req["rule"], req["node"], req["service"], bool(req["ai"]), start, approval)
    finally:
        with lock:
            busy.discard(key)


# ---------- Approval page (administrator workstation only: ufw 5001 from 192.168.10.1) ----------
def auth_user():
    """HTTP Basic auth; returns the user name or None."""
    if not APPROVER_USER or not APPROVER_PASS:
        return None
    h = request.headers.get("Authorization", "")
    if not h.startswith("Basic "):
        return None
    try:
        user, _, pw = base64.b64decode(h[6:]).decode().partition(":")
    except Exception:
        return None
    if hmac.compare_digest(user, APPROVER_USER) and hmac.compare_digest(pw, APPROVER_PASS):
        return user
    return None


def need_auth():
    return Response("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="self-healing approvals"'})


def same_origin():
    # simple CSRF guard for the POST forms: Origin/Referer (if sent) must be this page
    src = request.headers.get("Origin") or request.headers.get("Referer")
    return not src or urlparse(src).netloc == request.host


PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Self-healing approvals</title>
<meta http-equiv="refresh" content="15">
<style>
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;color:#1f2933;background:#f5f7fa}
h1{font-size:20px;margin:0 0 4px} h2{font-size:16px;margin:24px 0 8px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}
th,td{border-bottom:1px solid #e4e7eb;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#eef1f5} .muted{color:#7b8794;font-size:12px}
.st{padding:2px 8px;border-radius:10px;font-size:12px;color:#fff;white-space:nowrap}
.pending{background:#d97706}.approved{background:#2563eb}.rejected{background:#b91c1c}
.cancelled,.closed{background:#7b8794}.next{background:#6d28d9}
.resolved,.done{background:#15803d}.failed,.error{background:#b91c1c}.skipped{background:#7b8794}
button{padding:4px 10px;margin:0 2px;border:1px solid #9aa5b1;border-radius:4px;background:#fff;cursor:pointer}
button.go{background:#15803d;color:#fff;border-color:#15803d} button.no{color:#b91c1c}
.box{background:#fff;padding:12px;border:1px solid #e4e7eb} pre{white-space:pre-wrap;font-size:12px;margin:8px 0 0}
.msg{background:#fff7d6;border:1px solid #e5c76b;padding:8px;margin:12px 0}
</style></head><body>
<h1>Self-healing – administrator approvals</h1>
<div class="muted">Signed in as {{ user }} · page refreshes every 15 s · {{ ts }}</div>
{% if msg %}<div class="msg">{{ msg }}</div>{% endif %}

<div class="box" style="margin-top:12px">Primary application server (VM2, database host):
<b style="color:{{ '#15803d' if primary_up else '#b91c1c' }}">{{ 'UP – answers HTTP 200' if primary_up else 'DOWN – no answer' }}</b>
<span class="muted"> · L3 is refused while VM2 answers</span></div>
<h2>Pending requests</h2>
{% if pending %}<table><tr><th>#</th><th>Requested</th><th>Alert</th><th>Node / service</th><th>Level</th>
<th>Still firing</th><th>AI advisor (suggestion only)</th><th>Decision</th></tr>
{% for r in pending %}<tr><td>{{ r.id }}</td><td>{{ r.created_at }}</td><td>{{ r.alert_name }}<br>
<span class="muted">{{ r.severity or '' }}</span></td><td>{{ r.node }} / {{ r.service }}</td>
<td><b>{{ r.level }}</b><br><span class="muted">{{ desc[r.level] }}</span></td>
<td>last {{ r.last_seen }}<br><span class="muted">{{ r.notifications }} notification(s)</span></td>
<td style="max-width:420px">{% set a = adv.get(r.id) %}{% if a and not a.error %}<b>{{ a.action }}</b> ({{ '%.0f' % (a.confidence*100) }} %) – {{ a.diagnosis }}<br><span class="muted">{{ a.rationale }} Risk: {{ a.risks }}</span>{% elif a %}<span class="muted">advisor error: {{ a.error }}</span>{% else %}<span class="muted">asking…</span>{% endif %}</td>
<td><form method="post" action="/approvals/decide/{{ r.id }}" style="display:inline">
<button class="go" name="d" value="approve" onclick="return confirm('Approve {{ r.level }} for {{ r.alert_name }} on {{ r.node }}?')">Approve</button>
<button name="d" value="next">Next level</button>
<button class="no" name="d" value="reject">Reject</button></form></td></tr>{% endfor %}</table>
{% else %}<div class="box muted">No pending requests.</div>{% endif %}

<div class="box" style="margin-top:12px">L2a – server restart through the hypervisor (vm2-app, vm3-swarm; max. one per node every 30 min):
<b>{{ 'PAUSED (maintenance)' if l2a_paused else 'active' }}</b>
<form method="post" action="/approvals/l2a/{{ 'resume' if l2a_paused else 'pause' }}" style="display:inline;margin-left:8px">
<button>{{ 'Resume L2a' if l2a_paused else 'Pause L2a (maintenance)' }}</button></form>
<span class="muted"> · pause before powering off a server on purpose</span></div>
<h2>AI advisor (Claude – suggestions only, never executed)</h2>
<div class="box"><form method="post" action="/approvals/advise" style="display:inline"><button>Ask the advisor about the current state</button></form>
{% if advisories %}<table style="margin-top:8px"><tr><th>#</th><th>Time</th><th>Trigger</th><th>Alert / node</th><th>Suggestion</th><th>Diagnosis and rationale</th><th>Latency</th></tr>
{% for a in advisories %}<tr><td>{{ a.id }}</td><td>{{ a.created_at }}</td><td>{{ a.trigger }}{% if a.request_id %} (#{{ a.request_id }}){% endif %}</td>
<td>{{ a.alert_name or '' }} {{ a.node or '' }}</td><td>{% if a.error %}<span class="st error">error</span>{% else %}<b>{{ a.action }}</b> {{ '%.0f' % (a.confidence*100) }} %{% endif %}</td>
<td>{{ a.error or a.diagnosis }}<div class="muted">{{ a.rationale or '' }} {% if a.risks %}Risk: {{ a.risks }}{% endif %}</div></td><td>{{ a.latency_s }} s</td></tr>{% endfor %}</table>
{% else %}<div class="muted" style="margin-top:6px">No advisories yet.</div>{% endif %}</div>

<h2>DR site (dr-vm)</h2>
<div class="box">State: <b>{{ 'ACTIVE since ' ~ dr_since if dr_active == '1' else 'warm standby' }}</b>
<form method="post" action="/approvals/dr/status" style="display:inline;margin-left:12px"><button>Status</button></form>
<form method="post" action="/approvals/dr/failback" style="display:inline"><button onclick="return confirm('Failback: stop DR writes, compare DR and VM2 data, restore on VM2 only if DR is newer, then return clients to the primary site?')">Failback (automatic)</button></form>
<form method="post" action="/approvals/dr/stop" style="display:inline"><button onclick="return confirm('Stop the standby stack WITHOUT data failback?')">Stop standby only</button></form>
<form method="post" action="/approvals/veeam/dryrun" style="display:inline"><button>Veeam L2b channel test (dry run)</button></form>
{% if fb_conflict %}<div class="msg"><b>Failback conflict – administrator decision needed.</b><br>{{ fb_conflict }}<br>
<form method="post" action="/approvals/dr/failback-force-dr" style="display:inline"><button onclick="return confirm('Overwrite the VM2 database with the DR data? VM2 rows that never reached DR will be lost.')">Use DR data (overwrite VM2)</button></form>
<form method="post" action="/approvals/dr/failback-keep-primary" style="display:inline"><button onclick="return confirm('Keep the VM2 data and discard the writes made on DR?')">Keep VM2 data (discard DR writes)</button></form></div>{% endif %}
<div class="muted" style="margin-top:6px">HAProxy: {{ hap }} · primary held in MAINT while DR is active; Failback keeps VM2 data unless DR received newer writes.</div>
{% if dr_out %}<pre>{{ dr_out }}</pre>{% endif %}</div>

<h2>Recent requests</h2>
<table><tr><th>#</th><th>Requested</th><th>Alert</th><th>Node / service</th><th>Level</th><th>Status</th>
<th>Decided</th><th>Result</th><th>Open</th></tr>
{% for r in recent %}<tr><td>{{ r.id }}</td><td>{{ r.created_at }}</td><td>{{ r.alert_name }}</td>
<td>{{ r.node }} / {{ r.service }}</td><td>{{ r.level }}</td><td><span class="st {{ r.status }}">{{ r.status }}</span></td>
<td>{{ r.decided_by or '' }} {{ r.decided_at or '' }}</td>
<td>{% if r.result %}<span class="st {{ r.result }}">{{ r.result }}</span>{% endif %}
<div class="muted">{{ (r.details or '')[:200] }}</div></td>
<td>{% if r.open %}yes <form method="post" action="/approvals/close/{{ r.id }}" style="display:inline"><button>Close</button></form>
{% else %}<span class="muted">{{ r.closed_at or '' }}</span>{% endif %}</td></tr>{% endfor %}</table>
</body></html>"""

LEVEL_DESC = {"L2b": "Veeam restore of the application database files on VM2 (app_db stopped during the restore)", "L3": "DR failover to the cloud site (dr-vm)"}


def hap_text():
    try:
        return ", ".join(f"{k} {v}" for k, v in hap_state().items() if k != "BACKEND")
    except Exception as e:
        return f"unavailable ({e.__class__.__name__})"


def render(user, msg=None):
    with db() as c:
        pending = c.execute("SELECT * FROM approvals WHERE status='pending' ORDER BY id").fetchall()
        recent = c.execute("SELECT * FROM approvals WHERE status!='pending' ORDER BY id DESC LIMIT 30").fetchall()
        advisories = c.execute("SELECT * FROM advisories ORDER BY id DESC LIMIT 8").fetchall()
        adv = {r["request_id"]: r for r in c.execute(
            "SELECT * FROM advisories WHERE request_id IS NOT NULL ORDER BY id").fetchall()}
    return render_template_string(PAGE, user=user, ts=now(), msg=msg, pending=pending, recent=recent,
                                  desc=LEVEL_DESC, adv=adv, advisories=advisories, hap=hap_text(), fb_conflict=kv_get("fb_conflict", ""), l2a_paused=kv_get("l2a_paused") == "1", dr_active=kv_get("dr_active", "0"),
                                  dr_since=kv_get("dr_since", ""), dr_out=kv_get("dr_out", ""),
                                  primary_up=http_ok(WEB_URL, timeout=2))


@app.get("/approvals")
@app.get("/approvals/")
def approvals_page():
    user = auth_user()
    if not user:
        return need_auth()
    return render(user, msg=request.args.get("msg"))


@app.post("/approvals/decide/<int:req_id>")
def decide(req_id):
    user = auth_user()
    if not user:
        return need_auth()
    if not same_origin():
        return Response("Cross-origin request refused", 403)
    d = request.form.get("d")
    status = {"approve": "approved", "next": "next", "reject": "rejected"}.get(d)
    if not status:
        return Response("bad decision", 400)
    with db() as c:
        n = c.execute("UPDATE approvals SET status=?, decided_by=?, decided_at=? WHERE id=? AND status='pending'",
                      (status, user, now(), req_id)).rowcount
        req = c.execute("SELECT * FROM approvals WHERE id=?", (req_id,)).fetchone()
    if not n:
        return redirect(f"/approvals/?msg=Request {req_id} is no longer pending")
    log.info("APPROVAL #%s %s by %s (%s %s %s)", req_id, status, user, req["level"], req["alert_name"], req["node"])
    if status == "approved":
        threading.Thread(target=continue_from_request,
                         args=(req, req["level_idx"], (req["level_idx"], user, req_id)), daemon=True).start()
    elif status == "next":
        record(detected_at=now(), alert_name=req["alert_name"], severity=req["severity"], node=req["node"],
               service=req["service"], level=req["level"], action="skipped by administrator", result="skipped",
               approved_by=user, started_at=now(), finished_at=now(), duration_s=0)
        threading.Thread(target=continue_from_request, args=(req, req["level_idx"] + 1), daemon=True).start()
    else:
        record(detected_at=now(), alert_name=req["alert_name"], severity=req["severity"], node=req["node"],
               service=req["service"], level=req["level"], action="rejected by administrator - ladder stopped",
               result="rejected", approved_by=user, started_at=now(), finished_at=now(), duration_s=0)
    return redirect(f"/approvals/?msg=Request {req_id}: {status}")


@app.post("/approvals/close/<int:req_id>")
def close_one(req_id):
    user = auth_user()
    if not user:
        return need_auth()
    if not same_origin():
        return Response("Cross-origin request refused", 403)
    with db() as c:
        c.execute("UPDATE approvals SET open=0, closed_at=? WHERE id=? AND status!='pending'", (now(), req_id))
    return redirect(f"/approvals/?msg=Request {req_id} closed")


@app.post("/approvals/dr/<cmd>")
def dr_control(cmd):
    user = auth_user()
    if not user:
        return need_auth()
    if not same_origin():
        return Response("Cross-origin request refused", 403)
    if cmd not in ("status", "failback", "stop", "failback-force-dr", "failback-keep-primary"):
        return Response("unknown command", 400)
    t0, started = time.time(), now()
    try:
        if cmd.startswith("failback"):
            result, out = failback_full({"failback": "auto", "failback-force-dr": "force_dr",
                                         "failback-keep-primary": "keep_primary"}[cmd])
        else:
            out = dr_ssh(cmd, timeout=300)
            result = "done"
    except Exception as e:
        out, result = str(e), "error"
    if cmd != "status":
        if result != "error" and cmd == "stop":
            kv_set("dr_active", "0")
            kv_set("hap_hold", "0")
            try:
                hap_set("ready")
            except Exception as e:
                out += f" | HAProxy ready failed: {e}"
        record(detected_at=started, alert_name="DR", node="dr-vm", level=f"L3-{cmd}",
               action=f"dr-vm {cmd} (administrator)", result=result, approved_by=user, details=out[-1000:],
               started_at=started, finished_at=now(), duration_s=round(time.time() - t0, 1))
    kv_set("dr_out", f"{now()} {cmd}: {result}\n{out[-3000:]}")
    return redirect(f"/approvals/?msg=dr-vm {cmd}: {result}")


@app.post("/approvals/l2a/<cmd>")
def l2a_toggle(cmd):
    user = auth_user()
    if not user:
        return need_auth()
    if not same_origin():
        return Response("Cross-origin request refused", 403)
    if cmd not in ("pause", "resume"):
        return Response("bad command", 400)
    kv_set("l2a_paused", "1" if cmd == "pause" else "0")
    record(detected_at=now(), alert_name="L2a", level="L2a-" + cmd, action=f"L2a {cmd}d by administrator",
           result="done", approved_by=user, started_at=now(), finished_at=now(), duration_s=0)
    return redirect(f"/approvals/?msg=L2a {cmd}d")


@app.post("/approvals/advise")
def advise_now():
    user = auth_user()
    if not user:
        return need_auth()
    if not same_origin():
        return Response("Cross-origin request refused", 403)
    rec = llm_advise("administrator", extra={"asked_by": user})
    return redirect(f"/approvals/?msg=AI advisor: {rec.get('action') or 'error'}")


@app.get("/advisories")
def advisories_json():
    with db() as c:
        rows = c.execute("SELECT * FROM advisories ORDER BY id DESC LIMIT 50").fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/approvals/veeam/dryrun")
def veeam_dryrun():
    user = auth_user()
    if not user:
        return need_auth()
    if not same_origin():
        return Response("Cross-origin request refused", 403)
    try:
        out, result = veeam_run(dry_run=True, timeout=300), "done"
    except Exception as e:
        out, result = str(e), "error"
    kv_set("dr_out", f"{now()} Veeam L2b dry run: {result}\n{out}")
    return redirect(f"/approvals/?msg=Veeam dry run: {result}")


@app.get("/approvals.json")
def approvals_json():
    with db() as c:
        rows = c.execute("SELECT * FROM approvals ORDER BY id DESC LIMIT 50").fetchall()
    return jsonify([dict(r) for r in rows])


# ---------- API ----------
@app.post("/alert")
def alert():
    data = request.get_json(force=True, silent=True) or {}
    for a in data.get("alerts", []):
        labels = a.get("labels", {})
        if a.get("status") == "firing":
            threading.Thread(target=handle, args=(a,), daemon=True).start()
            continue
        name, ai, rule, node = alert_identity(labels)
        close_requests(name, rule, node)
        if labels.get("alertname") in ("HighCPU", "NetTimeout") or (labels.get("alertname") == "AIAnomaly" and labels.get("class") == "cpu_stress"):
            src = labels.get("alertname") if labels.get("alertname") in ("HighCPU", "NetTimeout") else "AIAnomaly/cpu_stress"
            threading.Thread(target=l1c_revert, args=(labels.get("node", "vm2-app"), src), daemon=True).start()
    return jsonify(ok=True)


@app.get("/incidents")
def incidents():
    with db() as c:
        rows = c.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 50").fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/health")
def health():
    return jsonify(status="ok")


init_db()
