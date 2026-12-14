#!/usr/bin/env python3
"""Suricata IDS/IPS on pfSense -> Zabbix (Step 39). Idempotent.

Adds to host "pfsense":
  - Zabbix agent interface 192.168.10.254:10050 (passive agent 6.4 on pfSense)
  - items: alerts.log lines, new alerts (dependent, simple change), last alert,
    Suricata processes, blocked hosts (SNMP walk of PF-MIB tables -> snort2c)
  - triggers: IDS not running, new alerts, hosts blocked, alert data missing

API token: ~/zabbix/secrets/api.env (first KEY=VALUE whose key contains TOKEN).
URL: env ZBX_URL (default http://localhost:8082/api_jsonrpc.php).
"""
import json
import os
import sys
import urllib.request

HOST = "pfsense"
AGENT_IP = "192.168.10.254"
URL = os.environ.get("ZBX_URL", "http://localhost:8082/api_jsonrpc.php")
PF_TBL = "1.3.6.1.4.1.12325.1.200.1.9.2.1"   # PF-MIB pfTablesTblEntry
OID_DESCR = PF_TBL + ".2"                     # table name
OID_COUNT = PF_TBL + ".3"                     # addresses in table


def token():
    path = os.path.expanduser("~/zabbix/secrets/api.env")
    with open(path) as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                if "TOKEN" in k.upper():
                    return v.strip().strip('"').strip("'")
    sys.exit("no *TOKEN* entry in " + path)


TOKEN = token()
_id = 0


def api(method, params):
    global _id
    _id += 1
    body = json.dumps({"jsonrpc": "2.0", "method": method,
                       "params": params, "id": _id}).encode()
    req = urllib.request.Request(URL, data=body, headers={
        "Content-Type": "application/json-rpc",
        "Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=20) as r:
        res = json.load(r)
    if "error" in res:
        sys.exit("%s failed: %s" % (method, res["error"]))
    return res["result"]


# ---------------------------------------------------------------- host
IF_FIELDS = ["interfaceid", "type", "main", "useip", "ip", "dns", "port",
             "details"]
h = api("host.get", {"filter": {"host": [HOST]}, "output": ["hostid"],
                     "selectInterfaces": IF_FIELDS})
if not h:
    sys.exit("host %s not found" % HOST)
hostid = h[0]["hostid"]
ifs = h[0]["interfaces"]

snmp_if = next((i["interfaceid"] for i in ifs if i["type"] == "2"), None)
if not snmp_if:
    sys.exit("pfsense has no SNMP interface")

agent_if = next((i["interfaceid"] for i in ifs if i["type"] == "1"), None)
if not agent_if:
    # Zabbix 8.0: no hostinterface.* methods -> host.update with the full
    # interface list (existing interfaces kept unchanged + new agent one)
    keep = []
    for i in ifs:
        k = {f: i[f] for f in IF_FIELDS if f in i}
        if not k.get("details"):
            k.pop("details", None)
        keep.append(k)
    keep.append({"type": 1, "main": 1, "useip": 1, "ip": AGENT_IP,
                 "dns": "", "port": "10050"})
    api("host.update", {"hostid": hostid, "interfaces": keep})
    h = api("host.get", {"hostids": hostid, "output": ["hostid"],
                         "selectInterfaces": IF_FIELDS})
    ifs = h[0]["interfaces"]
    agent_if = next(i["interfaceid"] for i in ifs if i["type"] == "1")
    snmp_if = next(i["interfaceid"] for i in ifs if i["type"] == "2")
    print("agent interface created")
else:
    print("agent interface exists")


# ---------------------------------------------------------------- items
def item(key, spec):
    ex = api("item.get", {"hostids": hostid, "filter": {"key_": key},
                          "output": ["itemid"]})
    spec = dict(spec, key_=key)
    if ex:
        upd = {k: v for k, v in spec.items()
               if k not in ("hostid", "type", "key_", "master_itemid")}
        upd["itemid"] = ex[0]["itemid"]
        api("item.update", upd)
        print("item updated:", key)
        return ex[0]["itemid"]
    spec["hostid"] = hostid
    iid = api("item.create", spec)["itemids"][0]
    print("item created:", key)
    return iid


TAGS = [{"tag": "component", "value": "ids"}]

total = item("suricata.alerts.total", {
    "name": "Suricata: alerts.log lines (total)", "type": 0,
    "interfaceid": agent_if, "value_type": 3, "delay": "1m",
    "history": "7d", "tags": TAGS})

item("suricata.alerts.new", {
    "name": "Suricata: new alerts per minute", "type": 18,
    "master_itemid": total, "value_type": 0, "history": "31d",
    "tags": TAGS,
    "preprocessing": [
        {"type": 9, "params": "", "error_handler": 0,
         "error_handler_params": ""},
        # log rotation makes the difference negative -> discard that value
        {"type": 13, "params": "0\n", "error_handler": 1,
         "error_handler_params": ""}]})

item("suricata.alerts.last", {
    "name": "Suricata: last alert", "type": 0, "interfaceid": agent_if,
    "value_type": 4, "delay": "1m", "history": "31d", "tags": TAGS,
    "preprocessing": [{"type": 20, "params": "1h", "error_handler": 0,
                       "error_handler_params": ""}]})

item("proc.num[suricata]", {
    "name": "Suricata: processes running", "type": 0,
    "interfaceid": agent_if, "value_type": 3, "delay": "1m",
    "history": "7d", "tags": TAGS})

walk = item("suricata.pf.tables.walk", {
    "name": "Suricata: PF tables (SNMP walk, raw)", "type": 20,
    "interfaceid": snmp_if,
    "snmp_oid": "walk[%s,%s]" % (OID_DESCR, OID_COUNT),
    "value_type": 4, "delay": "1m", "history": "0", "tags": TAGS})

JS = r"""
var name = {}, cnt = {};
value.split('\n').forEach(function (s) {
  var m = s.match(/12325\.1\.200\.1\.9\.2\.1\.(\d+)\.(\d+) = [A-Za-z0-9]+: "?([^"\r]*)"?/);
  if (!m) return;
  if (m[1] === '2') name[m[2]] = m[3];
  else if (m[1] === '3') cnt[m[2]] = m[3];
});
for (var k in name) {
  if (name[k] === 'snort2c') return cnt[k] === undefined ? 0 : parseInt(cnt[k], 10);
}
throw 'table snort2c not found';
"""

item("suricata.blocked.hosts", {
    "name": "Suricata: hosts blocked (pf table snort2c)", "type": 18,
    "master_itemid": walk, "value_type": 3, "history": "31d",
    "tags": TAGS,
    "preprocessing": [{"type": 21, "params": JS.strip(), "error_handler": 0,
                       "error_handler_params": ""}]})


# ---------------------------------------------------------------- triggers
def trigger(desc, expr, prio, opdata="", comments=""):
    ex = api("trigger.get", {"hostids": hostid,
                             "filter": {"description": desc},
                             "output": ["triggerid"]})
    spec = {"description": desc, "expression": expr, "priority": prio,
            "opdata": opdata, "comments": comments,
            "tags": [{"tag": "component", "value": "ids"}]}
    if ex:
        spec["triggerid"] = ex[0]["triggerid"]
        api("trigger.update", spec)
        print("trigger updated:", desc)
    else:
        api("trigger.create", spec)
        print("trigger created:", desc)


H = "/" + HOST + "/"
trigger("Suricata: IDS/IPS not running on LAN",
        "last(%sproc.num[suricata])=0" % H, 4,
        comments="Suricata process not found on pfSense - LAN is not inspected.")
trigger("Suricata: new IDS alert(s) on LAN",
        "sum(%ssuricata.alerts.new,5m)>0 and length(last(%ssuricata.alerts.last))>0"
        % (H, H), 2, opdata="{ITEM.LASTVALUE2}",
        comments="New Suricata alert in the last 5 min. Resolves after 5 min without alerts.")
trigger("Suricata: host(s) blocked by IPS",
        "last(%ssuricata.blocked.hosts)>0" % H, 3,
        opdata="{ITEM.LASTVALUE1} blocked",
        comments="Legacy-mode block: offender in pf table snort2c (removed after 1 h). Check Suricata > Blocks.")
trigger("Suricata: alert data missing (agent or log permissions)",
        "nodata(%ssuricata.alerts.total,15m)=1" % H, 2,
        comments="No value for 15 min: agent down, or /var/log/suricata lost mode 711 (package reinstall).")

print("done")
