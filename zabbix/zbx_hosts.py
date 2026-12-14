#!/usr/bin/env python3
"""Create the lab hosts in Zabbix 8.0 through the API (idempotent: existing hosts are skipped).
Reads ~/zabbix/secrets/api.env (ZBX_TOKEN) and ~/zabbix/secrets/snmp.env (SNMP_COMMUNITY)."""
import json, os, sys, urllib.request

URL = os.getenv("ZBX_URL", "http://localhost:8082/api_jsonrpc.php")
SECRETS = os.path.expanduser("~/zabbix/secrets")


def env(name):
    with open(os.path.join(SECRETS, name)) as f:
        return dict(l.strip().split("=", 1) for l in f if "=" in l)


TOKEN = env("api.env")["ZBX_TOKEN"]
COMMUNITY = env("snmp.env")["SNMP_COMMUNITY"]


def api(method, params):
    req = urllib.request.Request(URL, json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"})
    r = json.load(urllib.request.urlopen(req, timeout=20))
    if "error" in r:
        raise RuntimeError(f"{method}: {r['error']}")
    return r["result"]


def group(name):
    g = api("hostgroup.get", {"filter": {"name": [name]}})
    return g[0]["groupid"] if g else api("hostgroup.create", {"name": name})["groupids"][0]


def template(name):
    t = api("template.get", {"filter": {"host": [name]}, "output": ["templateid"]})
    if not t:
        alt = api("template.get", {"search": {"host": name.split()[0]}, "output": ["host"]})
        sys.exit(f"template '{name}' not found; similar: {[x['host'] for x in alt][:10]}")
    return t[0]["templateid"]


def agent_if(ip):
    return {"type": 1, "main": 1, "useip": 1, "ip": ip, "dns": "", "port": "10050"}


def snmp_if(ip):
    return {"type": 2, "main": 1, "useip": 1, "ip": ip, "dns": "", "port": "161",
            "details": {"version": 2, "bulk": 1, "community": "{$SNMP_COMMUNITY}"}}


G_PRIMARY, G_NET, G_DR = group("Lab/Primary site"), group("Lab/Network"), group("Lab/DR site")
T_LINUX, T_PF, T_ICMP = template("Linux by Zabbix agent"), template("PFSense by SNMP"), template("ICMP Ping")

HOSTS = [
    # host, visible name, group, interface, templates, macros
    ("vm1-monitoring", "VM1 Monitoring (192.168.10.10)", G_PRIMARY, agent_if("192.168.10.10"), [T_LINUX], []),
    ("vm2-app", "VM2 Application (192.168.10.20)", G_PRIMARY, agent_if("192.168.10.20"), [T_LINUX], []),
    ("vm3-swarm", "VM3 Swarm worker (192.168.10.21)", G_PRIMARY, agent_if("192.168.10.21"), [T_LINUX], []),
    ("nas", "NAS primary backup (192.168.10.30)", G_PRIMARY, agent_if("192.168.10.30"), [T_LINUX], []),
    ("veeam-server", "Veeam B&R (192.168.10.40)", G_PRIMARY, agent_if("192.168.10.40"), [T_ICMP], []),
    ("pfsense", "pfSense firewall (192.168.10.254)", G_NET, snmp_if("192.168.10.254"), [T_PF, T_ICMP],
     [{"macro": "{$SNMP_COMMUNITY}", "value": COMMUNITY, "type": 1}]),
    ("dr-vm", "DR VM Google Cloud (192.168.20.20)", G_DR, agent_if("192.168.20.20"), [T_ICMP], []),
]

for host, name, gid, iface, tpls, macros in HOSTS:
    if api("host.get", {"filter": {"host": [host]}, "output": ["hostid"]}):
        print(f"exists  {host}")
        continue
    api("host.create", {"host": host, "name": name, "groups": [{"groupid": gid}], "interfaces": [iface],
                        "templates": [{"templateid": t} for t in tpls], "macros": macros})
    print(f"created {host}")

# default host "Zabbix server": keep its internal health items, remove the agent template (no agent inside the container)
zs = api("host.get", {"filter": {"host": ["Zabbix server"]}, "output": ["hostid"],
                      "selectParentTemplates": ["templateid", "host"]})
if zs and any(t["templateid"] == T_LINUX for t in zs[0]["parentTemplates"]):
    api("host.update", {"hostid": zs[0]["hostid"], "templates_clear": [{"templateid": T_LINUX}]})
    print("Zabbix server: 'Linux by Zabbix agent' unlinked (VM1 is monitored as vm1-monitoring)")
print("done")
