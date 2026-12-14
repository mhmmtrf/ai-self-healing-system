import argparse, json, numpy as np, pandas as pd, joblib, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import classification_report, confusion_matrix, ConfusionMatrixDisplay
from features import FEATURES

WARM, COOL = 45, 90          # seconds dropped after fault start / after fault end (transition)
RF_CONF = float(__import__("os").environ.get("RF_CONF", "0.9"))   # RF may raise a known fault on its own when confident (IF cannot see app_containers drops)
DELTA = ["cpu", "mem", "app_cpu", "app_containers"]
COLS = FEATURES + ["d_" + c for c in DELTA]
GAP, AFTER_GAP = 60, 180     # >60 s between samples = data gap (VM off / laptop sleep); drop 180 s after it

def drop_after_gaps(df):
    df = df.sort_values(["node", "ts"]).copy()
    dt = df.groupby("node").ts.diff()
    is_gap = dt > GAP
    since = df.ts.where(is_gap).groupby(df.node).ffill()
    df.loc[(df.ts - since) < AFTER_GAP, "label"] = "drop"
    t = lambda x: pd.to_datetime(x, unit="s", utc=True).tz_convert("Asia/Muscat").strftime("%d %b %H:%M")
    gaps = [f"{r.node:10s} {t(r.ts - d)} -> {t(r.ts)}  ({d/60:.0f} min gap)"
            for (_, r), d in zip(df[is_gap].iterrows(), dt[is_gap])]
    return df, gaps

def add_derived(df):
    df = df.sort_values(["node", "ts"]).copy()
    for c in DELTA:
        df["d_" + c] = df.groupby("node")[c].diff().fillna(0)
    return df

def label(df, lab):
    df["label"], df["group"] = "normal", "n" + (df.ts // 600).astype(str)
    for i, r in lab.iterrows():
        m = df.node == r.node
        core = m & (df.ts >= r.start + WARM) & (df.ts <= r.end)
        trans = m & (((df.ts >= r.start) & (df.ts < r.start + WARM)) | ((df.ts > r.end) & (df.ts <= r.end + COOL)))
        df.loc[trans, "label"] = "drop"
        df.loc[core, ["label", "group"]] = [r["class"], f"f{i}"]
    return df

p = argparse.ArgumentParser()
p.add_argument("--data", default="data/train.csv")
p.add_argument("--labels", default="data/labels.csv")
p.add_argument("--contamination", type=float, default=0.02)
a = p.parse_args()

lab = pd.read_csv(a.labels)
full, gaps = drop_after_gaps(label(add_derived(pd.read_csv(a.data)), lab))
df = full[full.label != "drop"]
out = []; say = lambda s="": (print(s), out.append(str(s)))
say(f"data gaps (>{GAP} s), {AFTER_GAP} s dropped after each: {len(gaps)}"); [say("  " + g) for g in gaps]
say("samples per class:\n" + df.label.value_counts().to_string())

# split by episode, stratified per class (30 % of episodes of every class -> test)
rng, test_groups = np.random.default_rng(42), set()
for c, g in df.groupby("label"):
    gs = np.array(g.group.unique(), dtype=object); rng.shuffle(gs)
    test_groups |= set(gs[:max(1, round(len(gs) * 0.3))])
te = df.group.isin(test_groups); tr = ~te
X, y = df[COLS], df.label

# stage 1: Isolation Forest on normal training data only
iso = make_pipeline(StandardScaler(),
                    IsolationForest(n_estimators=200, contamination=a.contamination, random_state=42))
iso.fit(X[tr & (y == "normal")])
flag = iso.predict(X) == -1
say("\n=== Stage 1 Isolation Forest (test set, anomaly vs normal) ===")
say(classification_report(y[te] != "normal", flag[te.values], target_names=["normal", "anomaly"], digits=3))

# stage 2: Random Forest on all labelled training data
rf = RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42)
rf.fit(X[tr], y[tr])
say("=== Stage 2 Random Forest alone (test set) ===")
say(classification_report(y[te], rf.predict(X[te]), digits=3))

# combined two-stage decision: RF classifies only what IF flags
comb = np.where(flag[te.values], rf.predict(X[te]), "normal")
say("=== Two-stage IF -> RF (test set) ===")
say(classification_report(y[te], comb, digits=3, zero_division=0))

# final decision: IF flags an anomaly OR RF is confident about a known fault class
def decide(Xs):
    p = rf.predict_proba(Xs); cls = rf.classes_[p.argmax(1)]
    return np.where((iso.predict(Xs) == -1) | ((cls != "normal") & (p.max(1) >= RF_CONF)), cls, "normal")
final = decide(X[te])
say(f"=== Final: IF anomaly OR RF confidence >= {RF_CONF} (test set) ===")
say(classification_report(y[te], final, digits=3, zero_division=0))

classes = sorted(y.unique())
ConfusionMatrixDisplay(confusion_matrix(y[te], final, labels=classes), display_labels=classes).plot(cmap="Blues")
plt.title("Two-stage detector – confusion matrix (test)"); plt.xticks(rotation=30); plt.tight_layout()
plt.savefig("models/confusion_matrix.png", dpi=150); plt.close()
pd.Series(rf.feature_importances_, COLS).sort_values().plot.barh(title="Random Forest feature importance")
plt.tight_layout(); plt.savefig("models/feature_importance.png", dpi=150); plt.close()

# detection latency on test fault episodes (time from injection to first correct two-stage decision)
say("=== Detection latency (test fault episodes) ===")
lat = []
for i, r in lab.iterrows():
    if f"f{i}" not in test_groups: continue
    w = full[(full.node == r.node) & (full.ts >= r.start) & (full.ts <= r.end)]
    if w.empty: continue
    pred = decide(w[COLS])
    hit = w.ts[pred == r["class"]]
    d = int(hit.iloc[0] - r.start) if len(hit) else None
    lat.append(d); say(f"  {r['class']:15s} {r.node:10s} {d if d is not None else 'missed'} s")
ok = [d for d in lat if d is not None]
if ok: say(f"  mean {np.mean(ok):.0f} s, median {np.median(ok):.0f} s, detected {len(ok)}/{len(lat)}  (rule baseline: 79 s)")

joblib.dump({"iso": iso, "rf": rf, "features": COLS, "delta": DELTA, "rf_conf": RF_CONF}, "models/model.joblib")
open("models/report.txt", "w").write("\n".join(out))
print("\nsaved models/model.joblib, report.txt, confusion_matrix.png, feature_importance.png")
