import os, time, threading, requests, joblib
from http.server import BaseHTTPRequestHandler, HTTPServer
from features import collect

M = joblib.load(os.environ.get("MODEL", "models/model.joblib"))
AM = os.environ.get("AM_URL", "http://alertmanager:9093")
SEND = os.environ.get("SEND_ALERTS", "0") == "1"
CONFIRM = int(os.environ.get("CONFIRM", "2"))
RF_CONF = float(os.environ.get("RF_CONF", M.get("rf_conf", 0.9)))   # same rule as train.py
UNKNOWN_CONF = float(os.environ.get("UNKNOWN_CONF", "0.6"))   # Chapter 4.8.3: IF anomaly + RF not sure -> unknown -> LLM
INTERVAL = 15
state, active, metrics = {}, {}, {}
iso_t = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))

def post(node, cls, score, conf, ends):
    if not SEND: return
    a = [{"labels": {"alertname": "AIAnomaly", "node": node, "class": cls,
                     "severity": "warning", "source": "ai"},
          "annotations": {"summary": f"AI detected {cls} on {node}",
                          "iso_score": f"{score:.3f}", "rf_confidence": f"{conf:.2f}"},
          "endsAt": iso_t(ends)}]
    try: requests.post(f"{AM}/api/v2/alerts", json=a, timeout=5).raise_for_status()
    except Exception as e: print("alertmanager error:", e, flush=True)

def step():
    now = int(time.time())
    df = collect(now - 60, now)
    if df.empty: return
    df = df.sort_values(["node", "ts"])
    for c in M["delta"]:
        df["d_" + c] = df.groupby("node")[c].diff().fillna(0)
    last = df.groupby("node").tail(1)
    X = last[M["features"]]
    score = -M["iso"].decision_function(X)          # > 0 means anomalous
    flag = M["iso"].predict(X) == -1
    cls, conf = M["rf"].predict(X), M["rf"].predict_proba(X).max(1)
    for i, node in enumerate(last.node):
        if flag[i] and conf[i] < UNKNOWN_CONF:
            c = "unknown"            # anomaly the classifier cannot name (no known fault class fits)
        else:
            c = cls[i] if (flag[i] or (cls[i] != "normal" and conf[i] >= RF_CONF)) else "normal"
        prev, n = state.get(node, ("normal", 0))
        n = n + 1 if c == prev else 1
        state[node] = (c, n)
        metrics[node] = (float(score[i]), c, float(conf[i]))
        print(time.strftime("%H:%M:%S"), f"{node:10s} score={score[i]:+.3f} if={'ANOM' if flag[i] else 'ok  '} "
              f"rf={cls[i]:15s} conf={conf[i]:.2f} -> {c} ({n})", flush=True)
        if c != "normal" and n >= CONFIRM:
            if active.get(node) != c:
                print(f"*** AIAnomaly FIRING {node} {c}" + ("" if SEND else " (shadow mode)"), flush=True)
                if active.get(node): post(node, active[node], 0, 0, now)   # resolve previous class
            active[node] = c
            post(node, c, score[i], conf[i], now + 90)
        elif c == "normal" and node in active:
            print(f"*** AIAnomaly RESOLVED {node} {active[node]}", flush=True)
            post(node, active.pop(node), 0, 0, now)

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        lines = []
        for node, (s, c, p) in metrics.items():
            lines += [f'ai_anomaly_score{{node="{node}"}} {s:.4f}',
                      f'ai_rf_confidence{{node="{node}"}} {p:.3f}',
                      f'ai_anomaly_active{{node="{node}",class="{c}"}} {0 if c == "normal" else 1}']
        body = ("\n".join(lines) + "\n").encode()
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

threading.Thread(target=HTTPServer(("", 9105), H).serve_forever, daemon=True).start()
print(f"detector started, send_alerts={SEND}, confirm={CONFIRM}, rf_conf={RF_CONF}, unknown_conf={UNKNOWN_CONF}", flush=True)
while True:
    t = time.time()
    try: step()
    except Exception as e: print("error:", e, flush=True)
    time.sleep(max(1, INTERVAL - (time.time() - t)))
