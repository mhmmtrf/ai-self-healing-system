#!/usr/bin/env python3
"""Veeam job monitoring in Zabbix 8.0 for host veeam-server (Community Edition: data from a PowerShell collector).
Master item reads C:\\selfheal\\veeam-jobs.json (written every 5 min by the scheduled task "Zabbix Veeam jobs")."""
import json, os, sys, urllib.request

URL = "http://localhost:8082/api_jsonrpc.php"
TOKEN = dict(l.strip().split("=", 1) for l in open(os.path.expanduser("~/zabbix/secrets/api.env")) if "=" in l)["ZBX_TOKEN"]
HOST = "veeam-server"
FILE = r"C:\selfheal\veeam-jobs.json"
JOBS = ["VM2-App-Backup", "VM2-App-Copy-DR"]
RPO_HOURS = 24   # age of the newest restore point = RPO of L2b


def api(method, params):
    req = urllib.request.Request(URL, json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"})
    r = json.load(urllib.request.urlopen(req, timeout=20))
    if "error" in r:
        sys.exit(f"{method}: {r['error']}")
    return r["result"]


h = api("host.get", {"filter": {"host": [HOST]}, "output": ["hostid"], "selectInterfaces": ["interfaceid", "type"],
                     "selectParentTemplates": ["templateid"]})[0]
hostid = h["hostid"]
ifid = next(i["interfaceid"] for i in h["interfaces"] if i["type"] == "1")

# Windows template
w = api("template.get", {"filter": {"host": ["Windows by Zabbix agent"]}, "output": ["templateid"]})
if w and all(t["templateid"] != w[0]["templateid"] for t in h["parentTemplates"]):
    api("host.update", {"hostid": hostid, "templates": h["parentTemplates"] + [{"templateid": w[0]["templateid"]}]})
    print("linked Windows by Zabbix agent")


def item(params):
    ex = api("item.get", {"hostids": hostid, "filter": {"key_": [params["key_"]]}, "output": ["itemid"]})
    if ex:
        print("exists ", params["key_"])
        return ex[0]["itemid"]
    iid = api("item.create", dict(params, hostid=hostid))["itemids"][0]
    print("created", params["key_"])
    return iid


def trigger(desc, expr, prio):
    ex = api("trigger.get", {"hostids": hostid, "filter": {"description": [desc]}, "output": ["triggerid"]})
    if ex:
        api("trigger.update", {"triggerid": ex[0]["triggerid"], "expression": expr})
        print("updated trigger", desc)
        return
    api("trigger.create", {"description": desc, "expression": expr, "priority": prio,
                           "tags": [{"tag": "class", "value": "software"}, {"tag": "target", "value": "veeam"}]})
    print("created trigger", desc)


TAGS = [{"tag": "component", "value": "backup"}, {"tag": "source", "value": "powershell-collector"}]
master = item({"name": "Veeam: job status JSON (collector)", "key_": f'vfs.file.contents["{FILE}"]', "type": 0,
               "value_type": 4, "interfaceid": ifid, "delay": "5m", "history": "1d", "tags": TAGS})
item({"name": "Veeam: collector file age", "key_": f'vfs.file.time["{FILE}",modify]', "type": 0, "value_type": 3,
      "units": "unixtime", "interfaceid": ifid, "delay": "5m", "tags": TAGS})


def dep(name, key, path, vtype, units=""):
    return item({"name": name, "key_": key, "type": 18, "master_itemid": master, "value_type": vtype, "units": units,
                 "tags": TAGS, "preprocessing": [{"type": 12, "params": path, "error_handler": 0, "error_handler_params": ""}]})


dep("Veeam: collector status", "veeam.collector.status", "$.status", 1)
for j in JOBS:
    q = f"$.jobs[?(@.name=='{j}')]"
    dep(f"Veeam job {j}: last result", f"veeam.job.result[{j}]", f"{q}.last_result.first()", 1)
    dep(f"Veeam job {j}: last session end", f"veeam.job.last_end[{j}]", f"{q}.last_end.first()", 1)
    dep(f"Veeam job {j}: newest restore point age", f"veeam.job.rp_age[{j}]", f"{q}.rp_age_hours.first()", 0, "h")
    trigger(f"Veeam job {j} failed (last result not Success/Warning)",
            f'find(/{HOST}/veeam.job.result[{j}],,"regexp","^(Success|Warning|Running)$")=0', 4)

trigger(f"Veeam: newest VM2 restore point older than {RPO_HOURS} h (L2b RPO)",
        f"last(/{HOST}/veeam.job.rp_age[VM2-App-Backup])>{RPO_HOURS}", 3)
trigger("Veeam: DR copy is more than 1 h behind the primary backup (VM2-App-Copy-DR)",
        "last(/veeam-server/veeam.job.rp_age[VM2-App-Copy-DR])-last(/veeam-server/veeam.job.rp_age[VM2-App-Backup])>1", 2)
trigger("Veeam: collector reports an error", f'find(/{HOST}/veeam.collector.status,,"regexp","^ok$")=0', 2)
trigger("Veeam: collector file not updated for 15 min",
        f'fuzzytime(/{HOST}/vfs.file.time["{FILE}",modify],900)=0', 2)
# lab VM without vTPM / Secure Boot: these Windows template triggers describe the VMware VM design, not a fault
for name in ("TPM is not present", "SecureBoot is disabled"):
    for t in api("trigger.get", {"hostids": hostid, "search": {"description": name}, "output": ["triggerid", "description", "status"]}):
        if t["status"] == "0":
            api("trigger.update", {"triggerid": t["triggerid"], "status": 1})
            print("disabled trigger", t["description"])
print("done")
