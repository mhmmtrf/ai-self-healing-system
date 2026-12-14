#!/usr/bin/env python3
"""Zabbix: age of the last successful DB dump from VM2 to the DR NAS (L3 RPO). Host vm2-app, file written by db-dump.sh."""
import json, os, sys, urllib.request

URL = "http://localhost:8082/api_jsonrpc.php"
TOKEN = dict(l.strip().split("=", 1) for l in open(os.path.expanduser("~/zabbix/secrets/api.env")) if "=" in l)["ZBX_TOKEN"]
HOST, FILE, LIMIT = "vm2-app", "/var/lib/selfheal/dbdump-last-ok", 1200   # 20 min = one missed 15-min cycle + margin


def api(method, params):
    req = urllib.request.Request(URL, json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"})
    r = json.load(urllib.request.urlopen(req, timeout=20))
    if "error" in r:
        sys.exit(f"{method}: {r['error']}")
    return r["result"]


h = api("host.get", {"filter": {"host": [HOST]}, "output": ["hostid"], "selectInterfaces": ["interfaceid", "type"]})[0]
key = f"vfs.file.contents[{FILE}]"
if not api("item.get", {"hostids": h["hostid"], "filter": {"key_": [key]}, "output": ["itemid"]}):
    api("item.create", {"hostid": h["hostid"], "name": "DR: last successful DB dump to the DR NAS", "key_": key, "type": 0,
                        "value_type": 3, "units": "unixtime", "delay": "1m",
                        "interfaceid": next(i["interfaceid"] for i in h["interfaces"] if i["type"] == "1"),
                        "tags": [{"tag": "component", "value": "backup"}, {"tag": "target", "value": "dr"}]})
    print("created item", key)
for desc, expr, prio in [
    (f"DR: DB dump to the DR NAS older than {LIMIT // 60} min (L3 RPO at risk)", f"fuzzytime(/{HOST}/{key},{LIMIT})=0", 3),
    ("DR: DB dump status file not readable", f"nodata(/{HOST}/{key},30m)=1", 2),
]:
    if api("trigger.get", {"hostids": h["hostid"], "filter": {"description": [desc]}, "output": ["triggerid"]}):
        print("exists  trigger", desc)
    else:
        api("trigger.create", {"description": desc, "expression": expr, "priority": prio,
                               "tags": [{"tag": "class", "value": "software"}, {"tag": "target", "value": "dr"}]})
        print("created trigger", desc)
print("done")
