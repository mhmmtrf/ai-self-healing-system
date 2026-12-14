#!/usr/bin/env python3
"""Add a live 'Containers per machine' table to the Self-Healing AI Lab dashboard."""
import json, base64, getpass, os, urllib.request

URL = os.environ.get("GRAFANA_URL", "http://localhost:3000")
UID = "selfheal-ai"
TITLE = "Containers per machine (live)"
H = 9
EXPR = ('max by (node, container_label_com_docker_swarm_service_name, '
        'container_label_com_docker_swarm_task_name, image) '
        '(container_last_seen{container_label_com_docker_swarm_service_name!=""}) > time() - 30')

def api(method, path, auth, body=None):
    req = urllib.request.Request(URL + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Basic " + auth, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)

def build(dash):
    existed = any(p.get("title") == TITLE for p in dash.get("panels", []))
    panels = [p for p in dash.get("panels", []) if p.get("title") != TITLE]
    ds = next((p["datasource"] for p in panels if isinstance(p.get("datasource"), dict)), None)
    if not existed:
        for p in panels:
            p.setdefault("gridPos", {"x": 0, "y": 0, "w": 12, "h": 8})["y"] += H
    panel = {
        "type": "table", "title": TITLE, "datasource": ds,
        "description": "Swarm containers currently running on each machine (cAdvisor, seen in the last 30 s).",
        "gridPos": {"x": 0, "y": 0, "w": 24, "h": H},
        "targets": [{"refId": "A", "datasource": ds, "expr": EXPR,
                     "instant": True, "range": False, "format": "table"}],
        "transformations": [
            {"id": "organize", "options": {
                "excludeByName": {"Time": True, "Value": True},
                "indexByName": {"node": 0, "container_label_com_docker_swarm_service_name": 1,
                                "container_label_com_docker_swarm_task_name": 2, "image": 3},
                "renameByName": {"node": "Machine",
                                 "container_label_com_docker_swarm_service_name": "Service",
                                 "container_label_com_docker_swarm_task_name": "Container",
                                 "image": "Image"}}},
            {"id": "sortBy", "options": {"sort": [{"field": "Machine"}]}},
        ],
        "options": {"showHeader": True, "cellHeight": "sm"},
        "fieldConfig": {"defaults": {}, "overrides": [{
            "matcher": {"id": "byName", "options": "Machine"},
            "properties": [
                {"id": "custom.cellOptions", "value": {"type": "color-background", "mode": "basic"}},
                {"id": "mappings", "value": [{"type": "value", "options": {
                    "vm2-app": {"text": "VM2 (vm2-app) 192.168.10.20", "color": "green", "index": 0},
                    "vm3-swarm": {"text": "VM3 (vm3-swarm) 192.168.10.21", "color": "yellow", "index": 1}}}]},
                {"id": "custom.width", "value": 260}]}]},
    }
    dash["panels"] = [panel] + panels
    return dash

if __name__ == "__main__":
    pw = getpass.getpass("Grafana admin password: ")
    auth = base64.b64encode(f"admin:{pw}".encode()).decode()
    got = api("GET", f"/api/dashboards/uid/{UID}", auth)
    dash = build(got["dashboard"])
    res = api("POST", "/api/dashboards/db", auth,
              {"dashboard": dash, "folderUid": got["meta"].get("folderUid", ""), "overwrite": True,
               "message": "add containers-per-machine table"})
    print("saved:", res.get("status"), "version", res.get("version"), "->", URL + res.get("url", ""))
