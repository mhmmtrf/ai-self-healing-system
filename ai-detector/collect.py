import argparse, time, pandas as pd
from features import collect, lowest_timestamp

p = argparse.ArgumentParser()
p.add_argument("--hours", type=float, help="last N hours")
p.add_argument("--since", help='start time, e.g. "2026-11-19 09:35"')
p.add_argument("--out", default="data/history.csv")
a = p.parse_args()

end = int(time.time())
if a.since:   start = int(time.mktime(time.strptime(a.since, "%Y-%m-%d %H:%M")))
elif a.hours: start = end - int(a.hours * 3600)
else:         start = lowest_timestamp()
df = collect(start, end)
df.to_csv(a.out, index=False)

fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
print(f"saved {len(df)} rows -> {a.out}   range {fmt(df.ts.min())} .. {fmt(df.ts.max())}")
for node, g in df.groupby("node"):
    segments = (g.ts.diff() > 60).sum() + 1
    print(f"  {node}: {len(g)} rows, {len(g)*15/3600:.1f} h, {segments} continuous segments")
