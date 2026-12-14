#!/usr/bin/env python3
"""Link 'Veeam Backup and Replication by HTTP' to host veeam-server and set its macros (password asked, stored as secret)."""
import getpass, json, os, sys, urllib.request

URL = "http://localhost:8082/api_jsonrpc.php"
TOKEN = dict(l.strip().split("=", 1) for l in open(os.path.expanduser("~/zabbix/secrets/api.env")) if "=" in l)["ZBX_TOKEN"]


def api(method, params):
    req = urllib.request.Request(URL, json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"})
    r = json.load(urllib.request.urlopen(req, timeout=20))
    if "error" in r:
        sys.exit(f"{method}: {r['error']}")
    return r["result"]


t = api("template.get", {"search": {"host": "Veeam"}, "output": ["host"], "selectMacros": ["macro", "value"]})
tpl = next((x for x in t if "HTTP" in x["host"]), None)
if not tpl:
    sys.exit(f"Veeam HTTP template not found: {[x['host'] for x in t]}")
names = [m["macro"] for m in tpl["macros"]]
print("template:", tpl["host"])
print("template macros:", ", ".join(names))

want = {"URL": "https://192.168.10.40:9419", "USER": "zbx-veeam", "PASSWORD": None}
macros = []
for key, value in want.items():
    m = next((n for n in names if n.startswith("{$VEEAM.") and n.rstrip("}").endswith(key)), None)
    if not m:
        sys.exit(f"no macro ending with {key} in the template")
    if value is None:
        value = getpass.getpass("zbx-veeam password: ")
        macros.append({"macro": m, "value": value, "type": 1})   # secret text
    else:
        macros.append({"macro": m, "value": value})
    print("set", m)

h = api("host.get", {"filter": {"host": ["veeam-server"]}, "output": ["hostid"], "selectParentTemplates": ["templateid"]})[0]
tids = [{"templateid": x["templateid"]} for x in h["parentTemplates"]]
if all(x["templateid"] != tpl["templateid"] for x in tids):
    tids.append({"templateid": tpl["templateid"]})
api("host.update", {"hostid": h["hostid"], "templates": tids, "macros": macros})
print("veeam-server: template linked, macros set")
