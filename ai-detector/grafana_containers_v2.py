#!/usr/bin/env python3
"""Containers-per-machine view for the Self-Healing AI Lab dashboard (v2).
One table per machine (VM2, VM3) + a VM1 info strip. Checks the queries on Prometheus first."""
import json, base64, getpass, os, urllib.request, urllib.parse

GRAFANA = os.environ.get("GRAFANA_URL", "http://localhost:3000")
PROM = os.environ.get("PROM_URL", "http://localhost:9090")
UID = "selfheal-ai"
OLD = {"Containers per machine (live)"}
H = 9
H1 = 3
SVC = "container_label_com_docker_swarm_service_name"
TASK = "container_label_com_docker_swarm_task_name"
G = f"{SVC}, {TASK}, image"
MACHINES = [
    ("vm2-app", "VM2 · vm2-app · 192.168.10.20 · Swarm manager"),
    ("vm3-swarm", "VM3 · vm3-swarm · 192.168.10.21 · Swarm worker"),
]
VM1_TEXT = ("**VM1 · vm1-monitoring · 192.168.10.10** (Docker Compose, fixed placement) — "
            "prometheus · alertmanager · grafana · engine (decision engine) · ai-detector · loadgen")

def labels(q):
    for role, rx in (("Application", "app_.*"), ("Monitoring agent", "agents_.*"), ("Fault injection", "chaos.*")):
        q = f'label_replace({q}, "role", "{role}", "{SVC}", "{rx}")'
    return f'label_replace({q}, "img", "$1", "image", "(?:.*/)?([^/@]+)(?:@.*)?")'

def queries(node):
    s = f'{{node="{node}", {SVC}!=""}}'
    alive = f'(max by ({G}) (container_last_seen{s}) > time() - 30)'
    q = {
        "A": f'time() - max by ({G}) (container_start_time_seconds{s})',
        "B": f'sum by ({G}) (rate(container_cpu_usage_seconds_total{s}[1m])) * 100',
        "C": f'max by ({G}) (container_memory_working_set_bytes{s}) / 1048576',
    }
    return {k: labels(f'({v}) and on ({G}) {alive}') for k, v in q.items()}

def check():
    ok = True
    for node, _ in MACHINES:
        for ref, expr in queries(node).items():
            url = PROM + "/api/v1/query?" + urllib.parse.urlencode({"query": expr})
            try:
                with urllib.request.urlopen(url, timeout=10) as r:
                    res = json.load(r)["data"]["result"]
                rows = ", ".join(f'{x["metric"].get(SVC)}={float(x["value"][1]):.1f}' for x in res)
                print(f"  {node:10s} {ref}: {len(res)} rows  {rows}")
            except Exception as e:
                ok = False; print(f"  {node:10s} {ref}: ERROR {e}")
    return ok

def ov(name, props):
    return {"matcher": {"id": "byName", "options": name}, "properties": props}

def table(node, title, x, ds):
    gauge = {"type": "gauge", "mode": "basic", "valueDisplayMode": "text"}
    return {
        "type": "table", "title": title, "datasource": ds,
        "description": "Swarm containers running on this machine now (cAdvisor, seen in the last 30 s).",
        "gridPos": {"x": x, "y": 0, "w": 12, "h": H},
        "targets": [{"refId": k, "datasource": ds, "expr": e, "instant": True, "range": False, "format": "table"}
                    for k, e in queries(node).items()],
        "transformations": [
            {"id": "merge", "options": {}},
            {"id": "organize", "options": {
                "excludeByName": {"Time": True, TASK: True, "image": True, "node": True},
                "indexByName": {SVC: 0, "role": 1, "img": 2, "Value #B": 3, "Value #C": 4, "Value #A": 5},
                "renameByName": {SVC: "Service", "role": "Role", "img": "Image",
                                 "Value #A": "Running for", "Value #B": "CPU", "Value #C": "Memory"}}},
            {"id": "sortBy", "options": {"sort": [{"field": "Role"}]}},
        ],
        "options": {"showHeader": True, "cellHeight": "md", "footer": {"show": False}},
        "fieldConfig": {"defaults": {"custom": {"align": "left"}}, "overrides": [
            ov("Service", [{"id": "custom.width", "value": 190},
                           {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                           {"id": "color", "value": {"mode": "fixed", "fixedColor": "text"}}]),
            ov("Role", [{"id": "custom.width", "value": 150},
                        {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                        {"id": "mappings", "value": [{"type": "value", "options": {
                            "Application": {"color": "green", "index": 0},
                            "Monitoring agent": {"color": "blue", "index": 1},
                            "Fault injection": {"color": "red", "index": 2}}}]}]),
            ov("Image", [{"id": "custom.width", "value": 230}]),
            ov("CPU", [{"id": "unit", "value": "percent"}, {"id": "decimals", "value": 1},
                       {"id": "min", "value": 0}, {"id": "max", "value": 100},
                       {"id": "custom.cellOptions", "value": gauge},
                       {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                           {"color": "green", "value": None}, {"color": "orange", "value": 50},
                           {"color": "red", "value": 85}]}}]),
            ov("Memory", [{"id": "unit", "value": "decmbytes"}, {"id": "decimals", "value": 0},
                          {"id": "min", "value": 0}, {"id": "max", "value": 512},
                          {"id": "custom.cellOptions", "value": gauge},
                          {"id": "thresholds", "value": {"mode": "absolute", "steps": [
                              {"color": "green", "value": None}, {"color": "orange", "value": 256},
                              {"color": "red", "value": 400}]}}]),
            ov("Running for", [{"id": "unit", "value": "dtdurations"}, {"id": "decimals", "value": 0},
                               {"id": "custom.width", "value": 170}]),
        ]},
    }

def build(dash):
    mine = OLD | {t for _, t in MACHINES} | {"VM1 – monitoring"}
    panels = dash.get("panels", [])
    had_old = any(p.get("title") in OLD for p in panels)
    had_new = any(p.get("title") in mine - OLD for p in panels)
    rest = [p for p in panels if p.get("title") not in mine]
    ds = next((p["datasource"] for p in rest if isinstance(p.get("datasource"), dict)), None)
    shift = 0 if had_new else (H + H1 - 9 if had_old else H + H1)
    for p in rest:
        p.setdefault("gridPos", {"x": 0, "y": 0, "w": 12, "h": 8})["y"] += shift
    new = [table(n, t, 12 * i, ds) for i, (n, t) in enumerate(MACHINES)]
    new.append({"type": "text", "title": "VM1 – monitoring", "gridPos": {"x": 0, "y": H, "w": 24, "h": H1},
                "options": {"mode": "markdown", "content": VM1_TEXT}})
    dash["panels"] = new + rest
    return dash

def api(method, path, auth, body=None):
    req = urllib.request.Request(GRAFANA + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)

if __name__ == "__main__":
    print("checking queries on Prometheus ...")
    if not check():
        raise SystemExit("query error - dashboard NOT changed")
    pw = getpass.getpass("Grafana admin password: ")
    auth = base64.b64encode(f"admin:{pw}".encode()).decode()
    got = api("GET", f"/api/dashboards/uid/{UID}", auth)
    dash = build(got["dashboard"])
    res = api("POST", "/api/dashboards/db", auth,
              {"dashboard": dash, "folderUid": got["meta"].get("folderUid", ""), "overwrite": True,
               "message": "containers per machine v2 (one table per VM)"})
    print("saved:", res.get("status"), "version", res.get("version"), "->", GRAFANA + res.get("url", ""))
