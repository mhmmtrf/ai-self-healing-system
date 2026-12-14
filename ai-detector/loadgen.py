import time, math, random, requests, os
TARGETS = os.environ.get("TARGETS", "http://192.168.10.20").split(",")
PATHS = ["/", "/", "/api/"]
CYCLE = 1200
s = requests.Session()
ok = err = 0; last = time.time()
while True:
    t = time.time()
    rate = (2 + 10 * (1 + math.sin(2 * math.pi * t / CYCLE)) / 2) * random.uniform(0.8, 1.2)
    url = random.choice(TARGETS) + random.choice(PATHS)
    try:
        s.get(url, timeout=3).raise_for_status(); ok += 1
    except Exception:
        err += 1
    if t - last >= 60:
        print(time.strftime("%H:%M:%S"), f"rate={rate:.1f}/s ok={ok} err={err}", flush=True)
        ok = err = 0; last = t
    time.sleep(1 / rate)
