import os, requests, pandas as pd

PROM = os.environ.get("PROM_URL", "http://prometheus:9090")
APP = 'job="cadvisor",name=~"app_.*"'
NET = 'job="node",device!~"lo|veth.*|docker.*|br-.*|vxlan.*|ov-.*"'

# one value per node every 15 s
QUERIES = {
    "cpu":     '100*(1-avg by(node)(rate(node_cpu_seconds_total{job="node",mode="idle"}[1m])))',
    "mem":     '100*(1-node_memory_MemAvailable_bytes{job="node"}/node_memory_MemTotal_bytes{job="node"})',
    "load1":   'node_load1{job="node"}',
    "net_rx":  f'sum by(node)(rate(node_network_receive_bytes_total{{{NET}}}[1m]))/1024',
    "net_tx":  f'sum by(node)(rate(node_network_transmit_bytes_total{{{NET}}}[1m]))/1024',
    "app_cpu": f'sum by(node)(rate(container_cpu_usage_seconds_total{{{APP}}}[1m]))*100',
    "app_containers": f'count by(node)(time()-container_last_seen{{{APP}}} < 30)',
}
FEATURES = list(QUERIES.keys())

def query_range(q, start, end, step=15, chunk=6*3600):
    out, t = [], int(start)
    while t < end:
        e = min(t + chunk, int(end))
        r = requests.get(f"{PROM}/api/v1/query_range",
                         params=dict(query=q, start=t, end=e, step=step), timeout=60).json()
        if r["status"] != "success":
            raise RuntimeError(r)
        for s in r["data"]["result"]:
            node = s["metric"].get("node")
            for ts, v in s["values"]:
                out.append((int(float(ts)), node, float(v)))
        t = e + step
    return out

def collect(start, end, step=15):
    frames = []
    for name, q in QUERIES.items():
        df = pd.DataFrame(query_range(q, start, end, step), columns=["ts", "node", name])
        frames.append(df.drop_duplicates(["ts", "node"]).set_index(["ts", "node"]))
    df = pd.concat(frames, axis=1)
    df[["app_cpu", "app_containers"]] = df[["app_cpu", "app_containers"]].fillna(0)
    return df.dropna().reset_index().sort_values(["node", "ts"])

def lowest_timestamp():
    r = requests.get(f"{PROM}/api/v1/query",
                     params={"query": "prometheus_tsdb_lowest_timestamp_seconds"}, timeout=10).json()
    return int(float(r["data"]["result"][0]["value"][1]))
