import subprocess, time, random, csv, os, argparse
D = ["docker", "--context", "vm2"]
DATA = os.path.expanduser("~/ai-detector/data")
LABELS = f"{DATA}/labels.csv"
VARIANTS = f"{DATA}/variants.csv"
ARGS = {"cpu_stress":   ["--cpu", "0", "--cpu-load", "95"],
        "mem_pressure": ["--vm", "1", "--vm-bytes", "85%", "--vm-keep"]}
NODES = ["vm2-app", "vm3-swarm"]
# fault variant -> class label used for training
CLASS = {"cpu_stress": "cpu_stress", "mem_pressure": "mem_pressure", "container_down": "container_down",
         "app_cpu": "cpu_stress", "app_mem": "mem_pressure"}
HELPER = "docker:cli"
# In-app faults: a helper task on the node where app_web runs uses that node's local Docker
# socket to exec the load INSIDE the app_web container (realistic signature, no stress-ng).
APP_SH = {
    "app_mem": r'''C=$(docker ps -q -f name=app_web | head -1)
T=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
A=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
N=$(( A - T * (100 - @PCT@) / 100 )); [ $N -lt 50 ] && N=50
echo "app_mem: target @PCT@% -> fill ${N} MB in $C"
docker exec $C awk -v n=$N 'BEGIN{b="x"; while(length(b)<1048576) b=b b; for(i=0;i<n;i++) a[i]=b i; system("sleep @DUR@")}'
''',
    "app_cpu": r'''C=$(docker ps -q -f name=app_web | head -1)
N=$(nproc)
echo "app_cpu: $N busy loops in $C"
docker exec $C sh -c "for i in \$(seq $N); do timeout @DUR@ sh -c 'while :; do :; done' & done; wait"
''',
}
now = lambda: time.strftime("%H:%M:%S")

def sh(*a, check=True):
    return subprocess.run(D + list(a), capture_output=True, text=True, check=check).stdout.strip()

def web_node():
    return sh("service", "ps", "app_web", "--filter", "desired-state=running",
              "--format", "{{.Node}}").splitlines()[0]

def cleanup():
    sh("service", "rm", "chaos", check=False)
    sh("service", "scale", "app_web=1", "--detach", check=False)

def append(path, header, row):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new: w.writerow(header)
        w.writerow(row)

def inject(cls, node, dur):
    start = int(time.time())
    if cls == "container_down":
        node = web_node()
        sh("service", "scale", "app_web=0", "--detach")
        time.sleep(dur)
        sh("service", "scale", "app_web=1", "--detach")
    else:
        if cls in APP_SH:
            node = web_node()
            script = APP_SH[cls].replace("@DUR@", str(dur)).replace("@PCT@", str(random.randint(80, 88)))
            spec = ["--mount", "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock",
                    "--entrypoint", "sh", HELPER, "-c", script]
        else:
            spec = ["alexeiled/stress-ng", *ARGS[cls], "--timeout", f"{dur}s"]
        sh("service", "create", "--name", "chaos", "--detach", "--restart-condition", "none",
           "--constraint", f"node.hostname=={node}", *spec)
        time.sleep(8)
        print("   ", sh("service", "ps", "chaos", "--format", "{{.Node}} {{.CurrentState}} {{.Error}}"))
        if cls in APP_SH:
            print("   ", sh("service", "logs", "--raw", "chaos", check=False)[:200])
        time.sleep(dur - 3)
        sh("service", "rm", "chaos", check=False)
    end = int(time.time())
    append(LABELS, ["start", "end", "node", "class"], [start, end, node, CLASS[cls]])
    append(VARIANTS, ["start", "end", "node", "variant"], [start, end, node, cls])
    print(f"{now()} done  {cls:15s} {node}  {end-start}s  (label {CLASS[cls]})")

p = argparse.ArgumentParser()
p.add_argument("--test", action="store_true", help="one 30 s cpu_stress on vm3-swarm")
p.add_argument("--test-app", choices=list(APP_SH), help="one in-app fault on the web node")
p.add_argument("--set", choices=["std", "app", "appcd", "all"], default="std",
               help="std = stress-ng + container_down, app = in-app faults, all = both")
p.add_argument("--rounds", type=int, default=3)
p.add_argument("--dur", type=int, default=150)
p.add_argument("--rest", type=int, default=150)
a = p.parse_args()

std = [(c, n, a.dur) for _ in range(a.rounds) for c in ARGS for n in NODES] + \
      [("container_down", None, a.dur) for _ in range(a.rounds * 2)]
app = [(v, None, a.dur) for _ in range(a.rounds) for v in APP_SH for _ in range(2)]
if a.test:       plan = [("cpu_stress", "vm3-swarm", 30)]
elif a.test_app: plan = [(a.test_app, None, a.dur)]
else:
    plan = {"std": std, "app": app, "all": std + app,
            "appcd": app + [("container_down", None, a.dur) for _ in range(a.rounds)]}[a.set]
    random.shuffle(plan)
print(f"{now()} plan: {len(plan)} faults, ~{len(plan)*(a.dur+a.rest)//60} min")
try:
    for i, (c, n, d) in enumerate(plan, 1):
        print(f"{now()} [{i}/{len(plan)}] start {c} {n or '(web node)'}")
        inject(c, n, d)
        if i < len(plan): time.sleep(a.rest)
finally:
    cleanup()
