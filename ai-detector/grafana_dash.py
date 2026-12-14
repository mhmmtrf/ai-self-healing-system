import json, base64, getpass, urllib.request

def ts(title, expr, legend, x, y, w=12, h=8, unit="short", thr=None, mx=None):
    d = {"unit": unit, "custom": {"lineWidth": 2, "fillOpacity": 10}}
    if mx is not None: d["max"] = mx
    if thr is not None:
        d["thresholds"] = {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "red", "value": thr}]}
        d["custom"]["thresholdsStyle"] = {"mode": "line"}
    return {"type": "timeseries", "title": title, "gridPos": {"x": x, "y": y, "w": w, "h": h},
            "targets": [{"refId": "A", "expr": expr, "legendFormat": legend}],
            "fieldConfig": {"defaults": d, "overrides": []}}

def tl(title, expr, legend, x, y, w=24, h=6):
    return {"type": "state-timeline", "title": title, "gridPos": {"x": x, "y": y, "w": w, "h": h},
            "targets": [{"refId": "A", "expr": expr, "legendFormat": legend}],
            "options": {"showValue": "never", "mergeValues": True},
            "fieldConfig": {"defaults": {"color": {"mode": "fixed", "fixedColor": "red"}}, "overrides": []}}

APP, NET = 'name=~"app_.*"', 'device!~"lo|veth.*|docker.*|br-.*|vxlan.*|ov-.*"'
panels = [
  ts("CPU % per node", '100*(1-avg by(node)(rate(node_cpu_seconds_total{mode="idle"}[1m])))', "{{node}}", 0, 0, unit="percent", thr=85, mx=100),
  ts("Memory % per node", '100*(1-node_memory_MemAvailable_bytes/node_memory_MemTotal_bytes)', "{{node}}", 12, 0, unit="percent", thr=90, mx=100),
  ts("App containers per node", f'count by(node)(time()-container_last_seen{{{APP}}} < 30)', "{{node}}", 0, 8),
  ts("Network KB/s (rx / tx)", f'sum by(node)(rate(node_network_receive_bytes_total{{{NET}}}[1m]))/1024', "rx {{node}}", 12, 8),
  tl("Fault injection (chaos.py)", 'count by(node)(time()-container_last_seen{name=~"chaos.*"} < 30)', "stress-ng on {{node}}", 0, 16, h=5),
  tl("Firing alerts (rule-based)", 'ALERTS{alertstate="firing"}', "{{alertname}} {{node}}", 0, 21),
  ts("AI anomaly score (>0 = anomalous)", 'ai_anomaly_score', "{{node}}", 0, 27, thr=0),
  tl("AI detected class", 'ai_anomaly_active == 1', "{{class}} on {{node}}", 12, 27, w=12, h=8),
]
panels[3]["targets"].append({"refId": "B", "expr": f'sum by(node)(rate(node_network_transmit_bytes_total{{{NET}}}[1m]))/1024', "legendFormat": "tx {{node}}"})

body = {"overwrite": True, "dashboard": {"uid": "selfheal-ai", "title": "Self-Healing AI Lab", "refresh": "10s",
        "time": {"from": "now-3h", "to": "now"}, "timezone": "browser", "panels": panels}}
pw = getpass.getpass("Grafana admin password: ")
req = urllib.request.Request("http://localhost:3000/api/dashboards/db", data=json.dumps(body).encode(), method="POST",
      headers={"Content-Type": "application/json",
               "Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()})
print(urllib.request.urlopen(req).read().decode())
