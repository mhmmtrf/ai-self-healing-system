#!/usr/bin/env python3
"""Build the 'Self-Healing - Operations Overview' Grafana dashboard (Zabbix-style).
- checks every PromQL query on Prometheus first (nothing is saved if one fails)
- creates/updates dashboard uid selfheal-ops and makes it the organisation home dashboard
Run on VM1:  python3 grafana_ops_dashboard.py      (asks for the Grafana admin password)"""
import json, base64, getpass, os, sys, urllib.request, urllib.parse

GRAFANA = os.environ.get("GRAFANA_URL", "http://localhost:3000")
PROM = os.environ.get("PROM_URL", "http://localhost:9090")
EXT = "http://192.168.10.10"            # address used by the browser on the laptop
UID, TITLE = "selfheal-ops", "Self-Healing – Operations Overview"
SVC = "container_label_com_docker_swarm_service_name"
TASK = "container_label_com_docker_swarm_task_name"
NODES = {"vm2-app": "VM2 · vm2-app · 192.168.10.20", "vm3-swarm": "VM3 · vm3-swarm · 192.168.10.21"}
NIC = 'device=~"en.*|eth.*"'
DS = None                               # filled at runtime
CHECK = []                              # (name, expr) of every instant-checkable query

# ---------------------------------------------------------------- helpers
def q(expr, ref="A", legend=None, instant=False, fmt=None, name=None):
    t = {"refId": ref, "datasource": DS, "expr": expr, "instant": instant, "range": not instant}
    if legend: t["legendFormat"] = legend
    if fmt: t["format"] = fmt
    CHECK.append((name or ref, expr.replace("$node", ".*")))
    return t

def ov(name, props, by="byName"):
    return {"matcher": {"id": by, "options": name}, "properties": props}

def steps(*pairs):
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for v, c in pairs]}

def vmap(d):
    return [{"type": "value", "options": {k: dict(v, index=i) for i, (k, v) in enumerate(d.items())}}]

NODE_MAP = vmap({k: {"text": v} for k, v in NODES.items()})

class Layout:
    def __init__(self): self.y, self.panels, self.id = 0, [], 1
    def add(self, p, x, w, h, newline=False):
        p["id"] = self.id; self.id += 1
        p["gridPos"] = {"x": x, "y": self.y, "w": w, "h": h}
        self.panels.append(p)
        if newline: self.y += h
    def row(self, title):
        self.add({"type": "row", "title": title, "collapsed": False, "panels": []}, 0, 24, 1, newline=True)

# ---------------------------------------------------------------- panels
def stat(title, expr, mappings, thresholds, unit="none", desc=""):
    return {"type": "stat", "title": title, "description": desc, "datasource": DS,
            "targets": [q(expr, instant=True, name=title)],
            "options": {"colorMode": "background", "graphMode": "none", "textMode": "value",
                        "justifyMode": "center", "reduceOptions": {"calcs": ["lastNotNull"]}},
            "fieldConfig": {"defaults": {"unit": unit, "mappings": mappings, "thresholds": thresholds,
                                         "color": {"mode": "thresholds"}, "noValue": "–"}, "overrides": []}}

def web_running():
    return (f'count(max by ({TASK}) (container_last_seen{{{SVC}="app_web"}}) > time() - 30) or vector(0)')

def nodes_table():
    by = "max by (node)"
    exprs = {
        "A": f'{by} (up{{job="node"}})',
        "B": f'100 - avg by (node) (rate(node_cpu_seconds_total{{mode="idle"}}[1m])) * 100',
        "C": f'{by} (100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes))',
        "D": f'{by} (100 * (1 - node_filesystem_avail_bytes{{mountpoint="/"}} / node_filesystem_size_bytes{{mountpoint="/"}}))',
        "E": f'{by} (node_load1)',
        "F": f'sum by (node) (rate(node_network_receive_bytes_total{{{NIC}}}[1m])) / 1024',
        "G": f'sum by (node) (rate(node_network_transmit_bytes_total{{{NIC}}}[1m])) / 1024',
        "H": f'{by} (node_time_seconds - node_boot_time_seconds)',
        "I": f'count by (node) (max by (node, {TASK}) (container_last_seen{{{SVC}=~"app_.*"}}) > time() - 30)',
    }
    names = {"A": "Status", "B": "CPU", "C": "Memory", "D": "Disk /", "E": "Load 1m",
             "F": "Net in", "G": "Net out", "H": "Uptime", "I": "App containers"}
    gauge = {"type": "gauge", "mode": "lcd", "valueDisplayMode": "text"}
    pct = lambda n: ov(n, [{"id": "unit", "value": "percent"}, {"id": "decimals", "value": 1},
                           {"id": "min", "value": 0}, {"id": "max", "value": 100},
                           {"id": "custom.cellOptions", "value": gauge},
                           {"id": "thresholds", "value": steps((None, "green"), (70, "orange"), (85, "red"))}])
    return {"type": "table", "title": "Machines", "datasource": DS,
            "description": "One row per monitored machine (node_exporter + cAdvisor).",
            "targets": [q(e, r, instant=True, fmt="table", name=f"machines {names[r]}") for r, e in exprs.items()],
            "transformations": [
                {"id": "merge", "options": {}},
                {"id": "organize", "options": {
                    "excludeByName": {"Time": True},
                    "indexByName": dict({"node": 0}, **{f"Value #{r}": i + 1 for i, r in enumerate(exprs)}),
                    "renameByName": dict({"node": "Machine"}, **{f"Value #{r}": n for r, n in names.items()})}}],
            "options": {"showHeader": True, "cellHeight": "md"},
            "fieldConfig": {"defaults": {"custom": {"align": "center"}}, "overrides": [
                ov("Machine", [{"id": "mappings", "value": NODE_MAP}, {"id": "custom.width", "value": 250},
                               {"id": "custom.align", "value": "left"}]),
                ov("Status", [{"id": "mappings", "value": vmap({"1": {"text": "UP", "color": "green"},
                                                                 "0": {"text": "DOWN", "color": "red"}})},
                              {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                              {"id": "custom.width", "value": 80}]),
                pct("CPU"), pct("Memory"), pct("Disk /"),
                ov("Load 1m", [{"id": "decimals", "value": 2}, {"id": "custom.width", "value": 80}]),
                ov("Net in", [{"id": "unit", "value": "KBs"}, {"id": "decimals", "value": 1}]),
                ov("Net out", [{"id": "unit", "value": "KBs"}, {"id": "decimals", "value": 1}]),
                ov("Uptime", [{"id": "unit", "value": "dtdurations"}, {"id": "custom.width", "value": 170}]),
                ov("App containers", [{"id": "custom.width", "value": 120}])]}}

def problems_table():
    rule = 'label_replace(ALERTS{alertstate="firing"}, "source", "Rule", "alertname", ".*")'
    ai = ('label_replace(label_replace(ai_anomaly_active == 1, "alertname", "AIAnomaly", "node", ".*"), '
          '"source", "AI detector", "node", ".*")')
    return {"type": "table", "title": "Active problems", "datasource": DS,
            "description": "Firing Prometheus rules and current AI detector decisions. Empty = all healthy.",
            "targets": [q(rule, "A", instant=True, fmt="table", name="problems rule"),
                        q(ai, "B", instant=True, fmt="table", name="problems ai")],
            "transformations": [
                {"id": "merge", "options": {}},
                {"id": "organize", "options": {
                    "excludeByName": {"Time": True, "Value": True, "Value #A": True, "Value #B": True,
                                      "__name__": True, "alertstate": True, "job": True, "instance": True},
                    "indexByName": {"source": 0, "alertname": 1, "class": 2, "node": 3, "severity": 4},
                    "renameByName": {"source": "Source", "alertname": "Problem", "class": "AI class",
                                     "node": "Machine", "severity": "Severity"}}}],
            "options": {"showHeader": True, "cellHeight": "md"},
            "fieldConfig": {"defaults": {"noValue": "No active problems"}, "overrides": [
                ov("Severity", [{"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                                {"id": "mappings", "value": vmap({"critical": {"color": "red"},
                                                                  "warning": {"color": "orange"}})}]),
                ov("Source", [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                              {"id": "mappings", "value": vmap({"Rule": {"color": "red"},
                                                                "AI detector": {"color": "purple"}})}]),
                ov("Machine", [{"id": "mappings", "value": NODE_MAP}])]}}

def event_timeline():
    chaos = f'count by (node) (max by (node, {TASK}) (container_last_seen{{{SVC}="chaos"}}) > time() - 30)'
    t = [q(chaos, "A", legend="Fault injection · {{node}}", name="timeline chaos"),
         q('max by (alertname) (ALERTS{alertstate="firing"})', "B", legend="Rule · {{alertname}}",
           name="timeline rules"),
         q('max by (node, class) (ai_anomaly_active == 1)', "C", legend="AI · {{class}} · {{node}}",
           name="timeline ai")]
    fixed = lambda ref, c: ov(ref, [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}], by="byFrameRefID")
    return {"type": "state-timeline", "title": "Event timeline – faults, rule alerts, AI detections",
            "description": "Grey = injected fault, red = Prometheus rule firing, purple = AI detector decision.",
            "datasource": DS, "targets": t,
            "options": {"showValue": "never", "mergeValues": True, "rowHeight": 0.8,
                        "legend": {"showLegend": False}, "alignValue": "left"},
            "fieldConfig": {"defaults": {"custom": {"fillOpacity": 85, "lineWidth": 0},
                                         "mappings": vmap({"1": {"text": "active"}}),
                                         "color": {"mode": "fixed", "fixedColor": "red"}},
                            "overrides": [fixed("A", "#8e8e8e"), fixed("B", "red"), fixed("C", "purple")]}}

def ts(title, targets, unit="none", desc="", thresholds=None, maxv=None, stack=False, decimals=1):
    d = {"unit": unit, "decimals": decimals, "min": 0,
         "custom": {"lineWidth": 2, "fillOpacity": 12, "gradientMode": "opacity", "showPoints": "never",
                    "spanNulls": False, "stacking": {"mode": "normal" if stack else "none"}}}
    if maxv is not None: d["max"] = maxv
    if thresholds:
        d["thresholds"] = thresholds
        d["custom"]["thresholdsStyle"] = {"mode": "line+area"}
    return {"type": "timeseries", "title": title, "description": desc, "datasource": DS, "targets": targets,
            "options": {"legend": {"displayMode": "table", "placement": "bottom",
                                   "calcs": ["lastNotNull", "max", "mean"]},
                        "tooltip": {"mode": "multi", "sort": "desc"}},
            "fieldConfig": {"defaults": d, "overrides": []}}

def container_table(node, title):
    G = f"{SVC}, {TASK}, image"
    s = f'{{node="{node}", {SVC}!=""}}'
    alive = f'(max by ({G}) (container_last_seen{s}) > time() - 30)'
    def lab(x):
        for role, rx in (("Application", "app_.*"), ("Monitoring agent", "agents_.*"), ("Fault injection", "chaos.*")):
            x = f'label_replace({x}, "role", "{role}", "{SVC}", "{rx}")'
        return f'label_replace({x}, "img", "$1", "image", "(?:.*/)?([^/@]+)(?:@.*)?")'
    ex = {"A": f'time() - max by ({G}) (container_start_time_seconds{s})',
          "B": f'sum by ({G}) (rate(container_cpu_usage_seconds_total{s}[1m])) * 100',
          "C": f'max by ({G}) (container_memory_working_set_bytes{s}) / 1048576'}
    gauge = {"type": "gauge", "mode": "basic", "valueDisplayMode": "text"}
    return {"type": "table", "title": title, "datasource": DS,
            "description": "Swarm containers running on this machine now (cAdvisor, seen in the last 30 s).",
            "targets": [q(lab(f'({e}) and on ({G}) {alive}'), r, instant=True, fmt="table",
                          name=f"containers {node} {r}") for r, e in ex.items()],
            "transformations": [
                {"id": "merge", "options": {}},
                {"id": "organize", "options": {
                    "excludeByName": {"Time": True, TASK: True, "image": True, "node": True},
                    "indexByName": {SVC: 0, "role": 1, "img": 2, "Value #B": 3, "Value #C": 4, "Value #A": 5},
                    "renameByName": {SVC: "Service", "role": "Role", "img": "Image",
                                     "Value #A": "Running for", "Value #B": "CPU", "Value #C": "Memory"}}},
                {"id": "sortBy", "options": {"sort": [{"field": "Role"}]}}],
            "options": {"showHeader": True, "cellHeight": "md"},
            "fieldConfig": {"defaults": {"custom": {"align": "left"}}, "overrides": [
                ov("Service", [{"id": "custom.width", "value": 180}]),
                ov("Role", [{"id": "custom.width", "value": 140},
                            {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                            {"id": "mappings", "value": vmap({"Application": {"color": "green"},
                                                              "Monitoring agent": {"color": "blue"},
                                                              "Fault injection": {"color": "red"}})}]),
                ov("CPU", [{"id": "unit", "value": "percent"}, {"id": "decimals", "value": 1},
                           {"id": "min", "value": 0}, {"id": "max", "value": 100},
                           {"id": "custom.cellOptions", "value": gauge},
                           {"id": "thresholds", "value": steps((None, "green"), (50, "orange"), (85, "red"))}]),
                ov("Memory", [{"id": "unit", "value": "decmbytes"}, {"id": "decimals", "value": 0},
                              {"id": "min", "value": 0}, {"id": "max", "value": 512},
                              {"id": "custom.cellOptions", "value": gauge},
                              {"id": "thresholds", "value": steps((None, "green"), (256, "orange"), (400, "red"))}]),
                ov("Running for", [{"id": "unit", "value": "dtdurations"}, {"id": "custom.width", "value": 160}])]}}

# ---------------------------------------------------------------- dashboard
def build():
    L = Layout()
    up_map = vmap({"1": {"text": "UP", "color": "green"}, "0": {"text": "DOWN", "color": "red"}})
    red_if_any = steps((None, "green"), (1, "red"))
    tiles = [
        stat("VM2 · vm2-app", 'max(up{job="node", node="vm2-app"}) or vector(0)', up_map, red_if_any,
             desc="node_exporter reachable"),
        stat("VM3 · vm3-swarm", 'max(up{job="node", node="vm3-swarm"}) or vector(0)', up_map, red_if_any,
             desc="node_exporter reachable"),
        stat("Website (app_web)", web_running(),
             vmap({"0": {"text": "DOWN", "color": "red"}}) +
             [{"type": "range", "options": {"from": 1, "to": 99, "result": {"text": "RUNNING", "color": "green"}}}],
             red_if_any, desc="app_web container running on any node"),
        stat("Monitoring targets up", '100 * avg(up)', [],
             steps((None, "red"), (99.9, "green")), unit="percent", desc="Prometheus targets reporting"),
        stat("Rule alerts firing", 'count(ALERTS{alertstate="firing"}) or vector(0)',
             vmap({"0": {"text": "NONE", "color": "green"}}), red_if_any),
        stat("AI detector", 'sum(ai_anomaly_active) or vector(0)',
             vmap({"0": {"text": "NORMAL", "color": "green"}}) +
             [{"type": "range", "options": {"from": 1, "to": 99, "result": {"text": "ANOMALY", "color": "purple"}}}],
             steps((None, "green"), (1, "purple")), desc="current AI decision on all nodes"),
    ]
    for i, t in enumerate(tiles):
        L.add(t, 4 * i, 4, 4, newline=(i == len(tiles) - 1))
    # up tiles: 1 must be green -> invert thresholds for the two machine tiles
    for p in L.panels[:2]:
        p["fieldConfig"]["defaults"]["thresholds"] = steps((None, "red"), (1, "green"))

    L.row("Machines")
    L.add(nodes_table(), 0, 24, 5, newline=True)

    L.row("Problems")
    L.add(problems_table(), 0, 10, 8)
    L.add(event_timeline(), 10, 14, 8, newline=True)

    L.row("Containers")
    for i, (n, t) in enumerate(NODES.items()):
        L.add(container_table(n, t + (" · Swarm manager" if n == "vm2-app" else " · Swarm worker")),
              12 * i, 12, 8, newline=(i == 1))
    L.add({"type": "text", "title": "", "transparent": True, "options": {"mode": "markdown", "content":
           "**VM1 · vm1-monitoring · 192.168.10.10** (Docker Compose, fixed placement): "
           "prometheus · alertmanager · grafana · engine (decision engine) · ai-detector · loadgen"}},
          0, 24, 2, newline=True)

    L.row("Trends")
    sel = 'node=~"$node"'
    cpu_thr = steps((None, "transparent"), (85, "red"))
    L.add(ts("CPU % per machine", [q(f'100 - avg by (node) (rate(node_cpu_seconds_total{{mode="idle",{sel}}}[1m])) * 100',
                                       legend="{{node}}", name="trend cpu")],
             unit="percent", maxv=100, thresholds=cpu_thr, desc="Red area = HighCPU rule threshold (85 %)"),
          0, 12, 8)
    L.add(ts("Memory % per machine", [q(f'100 * (1 - node_memory_MemAvailable_bytes{{{sel}}} / node_memory_MemTotal_bytes{{{sel}}})',
                                          legend="{{node}}", name="trend mem")],
             unit="percent", maxv=100, thresholds=steps((None, "transparent"), (90, "red")),
             desc="Red area = HighMemory rule threshold (90 %)"), 12, 12, 8, newline=True)
    L.add(ts("Network per machine", [
        q(f'sum by (node) (rate(node_network_receive_bytes_total{{{NIC},{sel}}}[1m])) / 1024', "A", "in · {{node}}", name="trend rx"),
        q(f'sum by (node) (rate(node_network_transmit_bytes_total{{{NIC},{sel}}}[1m])) / 1024', "B", "out · {{node}}", name="trend tx")],
        unit="KBs"), 0, 12, 8)
    L.add(ts("App containers per machine", [q(
        f'(count by (node) (max by (node, {TASK}) (container_last_seen{{{SVC}=~"app_.*",{sel}}}) > time() - 30))'
        f' or (max by (node) (up{{job="node",{sel}}}) * 0)', legend="{{node}}", name="trend containers")],
        decimals=0, desc="0 is shown as 0 (not a gap)"), 12, 12, 8, newline=True)
    L.add(ts("AI anomaly score (> 0 = anomalous)", [q(f'ai_anomaly_score{{{sel}}}', legend="{{node}}", name="trend ai score")],
             decimals=3, thresholds=steps((None, "transparent"), (0, "purple"))), 0, 12, 8)
    L.add(ts("AI classifier confidence", [q(f'ai_rf_confidence{{{sel}}}', legend="{{node}}", name="trend ai conf")],
             unit="percentunit", maxv=1, decimals=2), 12, 12, 8, newline=True)
    for p in L.panels:                                   # AI score may be negative
        if p.get("title", "").startswith("AI anomaly score"):
            p["fieldConfig"]["defaults"].pop("min", None)

    link = lambda title, url, icon="external link": {"title": title, "url": url, "type": "link",
                                                      "icon": icon, "targetBlank": True}
    return {
        "uid": UID, "title": TITLE, "tags": ["self-healing", "overview"], "timezone": "browser",
        "refresh": "10s", "time": {"from": "now-1h", "to": "now"}, "graphTooltip": 1,
        "schemaVersion": 39, "editable": True, "panels": L.panels,
        "templating": {"list": [{
            "type": "query", "name": "node", "label": "Machine", "datasource": DS,
            "query": {"query": 'label_values(up{job="node"}, node)', "refId": "node"},
            "definition": 'label_values(up{job="node"}, node)', "refresh": 2,
            "multi": True, "includeAll": True, "current": {"text": "All", "value": "$__all"}}]},
        "links": [
            link("Prometheus alerts", f"{EXT}:9090/alerts"),
            link("Alertmanager", f"{EXT}:9093"),
            link("Self-healing incidents (engine)", f"{EXT}:5001/incidents"),
            {"title": "AI Lab (detailed)", "url": "/d/selfheal-ai", "type": "link", "icon": "dashboard"},
        ],
    }

# ---------------------------------------------------------------- run
def http(method, url, auth=None, body=None):
    h = {"Content-Type": "application/json"}
    if auth: h["Authorization"] = "Basic " + auth
    req = urllib.request.Request(url, method=method, headers=h,
                                 data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)

def check_queries():
    ok = True
    for name, expr in CHECK:
        try:
            res = http("GET", PROM + "/api/v1/query?" + urllib.parse.urlencode({"query": expr}))
            print(f"  ok   {len(res['data']['result']):2d} series  {name}")
        except Exception as e:
            ok = False; print(f"  FAIL {name}: {e}")
    return ok

if __name__ == "__main__":
    pw = getpass.getpass("Grafana admin password: ")
    auth = base64.b64encode(f"admin:{pw}".encode()).decode()
    prom = [d for d in http("GET", GRAFANA + "/api/datasources", auth) if d.get("type") == "prometheus"]
    if not prom: sys.exit("no Prometheus data source found in Grafana")
    DS = {"type": "prometheus", "uid": prom[0]["uid"]}
    dash = build()
    print(f"checking {len(CHECK)} queries on Prometheus ...")
    if not check_queries():
        sys.exit("query error - dashboard NOT saved")
    res = http("POST", GRAFANA + "/api/dashboards/db", auth,
               {"dashboard": dash, "overwrite": True, "message": "operations overview"})
    print("saved:", res.get("status"), "version", res.get("version"))
    try:
        http("PATCH", GRAFANA + "/api/org/preferences", auth, {"homeDashboardUID": UID})
        print("set as home dashboard")
    except Exception as e:
        print("home dashboard not changed:", e)
    print(f"open: {EXT}:3000/d/{UID}")
