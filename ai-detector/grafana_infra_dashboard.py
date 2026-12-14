#!/usr/bin/env python3
"""Grafana dashboard "Self-Healing – Infrastructure (Zabbix)" (uid selfheal-infra).
Zabbix = infrastructure (pfSense SNMP, Veeam, NAS, hosts, ICMP); Prometheus dashboards stay for containers and AI."""
import base64, getpass, json, urllib.request

GRAFANA = "http://localhost:3000"
AUTH = "Basic " + base64.b64encode(f"admin:{getpass.getpass('Grafana admin password: ')}".encode()).decode()


def g(method, path, body=None):
    req = urllib.request.Request(GRAFANA + path, None if body is None else json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Authorization": AUTH}, method=method)
    return json.load(urllib.request.urlopen(req, timeout=20))


DS = {"type": "alexanderzobnin-zabbix-datasource", "uid": g("GET", "/api/datasources/name/Zabbix")["uid"]}


def metric(group, host, item, ref="A"):
    return {"refId": ref, "datasource": DS, "queryType": "0", "group": {"filter": group}, "host": {"filter": host},
            "application": {"filter": ""}, "itemTag": {"filter": ""}, "item": {"filter": item}, "functions": [],
            "options": {"showDisabledItems": False, "skipEmptyValues": False}}


def text(group, host, item, ref="A"):
    return {"refId": ref, "datasource": DS, "queryType": "2", "group": {"filter": group}, "host": {"filter": host},
            "application": {"filter": ""}, "itemTag": {"filter": ""}, "item": {"filter": item}, "textFilter": "",
            "useCaptureGroups": False, "options": {"skipEmptyValues": False}}


def problems(ref="A"):
    return {"refId": ref, "datasource": DS, "queryType": "5", "group": {"filter": "/.*/"}, "host": {"filter": "/.*/"},
            "application": {"filter": ""}, "proxy": {"filter": ""}, "trigger": {"filter": ""}, "tags": {"filter": ""},
            "options": {"minSeverity": 0, "acknowledged": 2, "sortProblems": "default", "showProblems": "problems",
                        "hostsInMaintenance": False, "limit": 100}}


panels, pid = [], 0


def add(p, x, y, w, h):
    global pid
    pid += 1
    p.update(id=pid, gridPos={"x": x, "y": y, "w": w, "h": h}, datasource=DS)
    panels.append(p)


def row(title, y):
    global pid
    pid += 1
    panels.append({"id": pid, "type": "row", "title": title, "collapsed": False, "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}})


def ts(title, targets, unit="", desc=""):
    return {"type": "timeseries", "title": title, "description": desc, "targets": targets,
            "fieldConfig": {"defaults": {"unit": unit, "custom": {"lineWidth": 1, "fillOpacity": 10}}, "overrides": []},
            "options": {"legend": {"displayMode": "table", "placement": "right", "calcs": ["lastNotNull", "max"]},
                        "tooltip": {"mode": "multi"}}}


row("Problems (Zabbix)", 0)
add({"type": "alexanderzobnin-zabbix-triggers-panel", "title": "Infrastructure problems (Zabbix)", "targets": [problems()],
     "options": {"layout": "table", "showTags": True, "hostField": True, "statusField": True, "severityField": True,
                 "ageField": True, "descriptionField": False, "pageSize": 10}}, 0, 1, 24, 8)

row("Backup (Veeam B&R – PowerShell collector, Community Edition)", 9)
mapping = [{"type": "value", "options": {"Success": {"color": "green", "index": 0}, "Running": {"color": "blue", "index": 1},
                                         "Warning": {"color": "orange", "index": 2}, "Failed": {"color": "red", "index": 3},
                                         "None": {"color": "red", "index": 4}}}]
add({"type": "stat", "title": "Veeam job – last result", "targets": [text("/.*/", "/Veeam/", "/last result/")],
     "fieldConfig": {"defaults": {"mappings": mapping, "color": {"mode": "thresholds"}}, "overrides": []},
     "options": {"reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": "/.*/"}, "colorMode": "background",
                 "textMode": "value_and_name", "graphMode": "none"},
     "transformations": [{"id": "filterFieldsByName", "options": {"exclude": {"names": ["Time"]}}}]}, 0, 10, 10, 5)
add({"type": "stat", "title": "Newest restore point age (L2b RPO, alarm > 24 h)",
     "targets": [metric("/.*/", "/Veeam/", "/newest restore point age/")],
     "fieldConfig": {"defaults": {"unit": "h", "decimals": 1, "color": {"mode": "thresholds"},
                                  "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None},
                                                                               {"color": "orange", "value": 20},
                                                                               {"color": "red", "value": 24}]}}, "overrides": []},
     "options": {"reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""}, "colorMode": "background",
                 "textMode": "value_and_name", "graphMode": "area"}}, 10, 10, 8, 5)
add({"type": "stat", "title": "Veeam services running",
     "targets": [metric("/.*/", "/Veeam/", "/State of service \"Veeam.*/")],
     "fieldConfig": {"defaults": {"mappings": [{"type": "value", "options": {"0": {"text": "Running", "color": "green"}}}],
                                  "color": {"mode": "thresholds"},
                                  "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None},
                                                                               {"color": "red", "value": 1}]}}, "overrides": []},
     "options": {"reduceOptions": {"values": False, "calcs": ["max"], "fields": ""}, "colorMode": "background",
                 "textMode": "value", "graphMode": "none"},
     "transformations": [{"id": "joinByField", "options": {"mode": "outer"}},
                         {"id": "calculateField", "options": {"mode": "reduceRow", "reduce": {"reducer": "max"},
                                                              "alias": "worst state", "replaceFields": True}}]}, 18, 10, 6, 5)

row("Network (pfSense via SNMP)", 15)
add(ts("pfSense interface traffic", [metric("/.*/", "/pfSense/", "/Bits (received|sent)/")], "bps"), 0, 16, 12, 8)
add(ts("pfSense firewall: state table and filtered packets",
       [metric("/.*/", "/pfSense/", "/States table current|Packets matched a filter rule/")], "short",
       "PFSense by SNMP has no CPU item; state table size and matched packets show the firewall load"), 12, 16, 6, 8)
add(ts("ICMP response time (pfSense, Veeam, DR VM)", [metric("/.*/", "/pfSense|Veeam|DR VM/", "ICMP response time")], "s"),
    18, 16, 6, 8)

row("Hosts (Zabbix agent)", 24)
add(ts("CPU utilization – all hosts", [metric("/Lab.*/", "/.*/", "CPU utilization")], "percent"), 0, 25, 8, 8)
add(ts("Memory utilization – all hosts", [metric("/Lab.*/", "/.*/", "Memory utilization")], "percent"), 8, 25, 8, 8)
add(ts("Disk / space used", [metric("/Lab.*/", "/.*/", "/FS \\[(/|C:)\\]: Space: Used, in %/")], "percent"), 16, 25, 8, 8)

dash = {"uid": "selfheal-infra", "title": "Self-Healing – Infrastructure (Zabbix)", "tags": ["selfheal", "zabbix"],
        "time": {"from": "now-6h", "to": "now"}, "refresh": "1m", "schemaVersion": 39, "panels": panels,
        "links": [{"title": "Operations Overview", "type": "link", "url": "/d/selfheal-ops", "icon": "dashboard"},
                  {"title": "Zabbix", "type": "link", "url": "http://192.168.10.10:8082", "targetBlank": True, "icon": "external link"},
                  {"title": "Approvals (engine)", "type": "link", "url": "http://192.168.10.10:5001/approvals/", "targetBlank": True,
                   "icon": "external link"}]}
r = g("POST", "/api/dashboards/db", {"dashboard": dash, "overwrite": True, "message": "infrastructure view (Zabbix)"})
print(r.get("status"), "http://192.168.10.10:3000" + r.get("url", ""))
