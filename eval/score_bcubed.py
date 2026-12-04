#!/usr/bin/env python3
"""
Part B scoring: runs the clustering and scores it against the answer key with
B-cubed precision / recall / F1.  This is the ONLY place the answer key is read.

Scoring convention
  * Truth: camp_* labels are campaigns.  Everything else (benign sites and
    decoy_* infrastructure) belongs to no campaign, so it forms one
    "background" group.
  * Prediction: cluster_NN, or "background" for unassigned indicators.
  * Three views are reported:
      1. overall B-cubed over all indicators
      2. campaign-items only (the strict view: background items are not scored,
         but any of them leaking into a campaign cluster still hurts precision)
      3. decoy checks, plus a naive baseline that trusts every link, to show
         what the decoys do to a tool that is fooled by them.

Run from the project root:  python eval/score_bcubed.py
"""
import json
import os
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from cluster import build  # noqa: E402
from pivot import PivotEngine  # noqa: E402

with open(os.path.join(ROOT, "data", "answer_key.json"), encoding="utf-8") as fh:
    KEY = json.load(fh)
LABELS = KEY["indicator_labels"]
TRUTH = {i: (l if l.startswith("camp_") else "background") for i, l in LABELS.items()}
CAMP_ITEMS = [i for i, t in TRUTH.items() if t != "background"]
eng = PivotEngine()


def pred_of(res):
    return {i: (c or "background") for i, c in res["assignments"].items()}


def bcubed(pred, truth, items):
    pc, tc = defaultdict(set), defaultdict(set)
    for i in truth:
        pc[pred[i]].add(i)
        tc[truth[i]].add(i)
    ps, rs = [], []
    for i in items:
        inter = len(pc[pred[i]] & tc[truth[i]])
        ps.append(inter / len(pc[pred[i]]))
        rs.append(inter / len(tc[truth[i]]))
    p, r = sum(ps) / len(ps), sum(rs) / len(rs)
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


failures = []


def check(cond, msg):
    if not cond:
        failures.append(msg)
    return cond


res = build(eng)
pred = pred_of(res)

print("=" * 66)
print(" PART B - B-CUBED SCORE (tool output vs answer key)")
print("=" * 66)
for name, items in (("overall (all indicators)", list(TRUTH)), ("campaign items only", CAMP_ITEMS)):
    p, r, f = bcubed(pred, TRUTH, items)
    print(f" {name:<28} precision {p:.3f}   recall {r:.3f}   F1 {f:.3f}")
    check(f >= 0.99, f"F1 too low for {name}: {f:.3f}")

print("\n Predicted cluster -> planted campaign")
print(f" {'cluster':<12}{'size':>5}  {'matched campaign':<16}{'purity':>8}{'coverage':>10}")
planted = Counter(TRUTH.values())
matched = set()
for c in res["campaigns"]:
    cnt = Counter(TRUTH[i] for i in c["indicator_ids"])
    top, k = cnt.most_common(1)[0]
    matched.add(top)
    print(f" {c['cluster_id']:<12}{c['size']:>5}  {top:<16}{k / c['size']:>8.2f}{k / planted[top]:>10.2f}")
check(matched == {"camp_echallan", "camp_kyc", "camp_courier", "camp_taskjob"} and len(res["campaigns"]) == 4,
      "did not recover exactly the 4 planted campaigns")

# ---------------------------------------------------------------- decoys
print("\n Decoy checks")
D = KEY["decoys"]
cl = lambda i: pred[i]  # noqa: E731


def row(name, ok, detail):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")
    check(ok, f"decoy failed: {name}")


sh = D["decoy_shared_hosting"]
row("shared hosting", all(cl(i) == "background" for i in sh["innocent_site_ids"] + sh["indicator_ids"])
    and all(cl(i) != "background" for i in sh["scam_domain_ids"]),
    f"{len(sh['innocent_site_ids'])} shops + 2 IPs stay out; {len(sh['scam_domain_ids'])} scam domains "
    f"still land in their campaigns")
row("shared hosting (correct campaign)", all(
    Counter(TRUTH[i] for i in next(c for c in res["campaigns"] if cl(s) == c["cluster_id"])["indicator_ids"]
            ).most_common(1)[0][0] == TRUTH[s] for s in sh["scam_domain_ids"]), "scam domains join the right campaign")
kit = D["decoy_shared_kit"]["indicator_ids"][0]
a, b = "camp_echallan", "camp_courier"
ca = {cl(i) for i in LABELS if LABELS[i] == a}
cb = {cl(i) for i in LABELS if LABELS[i] == b}
row("shared phishing kit", cl(kit) == "background" and not (ca & cb),
    "kit left unassigned; e-Challan and Courier stay separate clusters")
js = D["decoy_common_js"]
row("common JS library", cl(js["indicator_ids"][0]) == "background"
    and all(cl(i) == "background" for i in js["innocent_site_ids"]),
    "library unassigned; innocent sites that load it not pulled into campaigns")
ra = D["decoy_reassigned_ip"]
row("reassigned IP", cl(ra["indicator_ids"][0]) == "background"
    and all(cl(i) == "background" for i in ra["innocent_site_ids_2025"])
    and all(cl(i) != "background" for i in ra["scam_domain_ids_2026"]),
    "IP unassigned; 2025 blogs stay out; 2026 scam domains join their own campaigns")
cf = D["decoy_cloned_favicon"]
row("cloned brand favicon", cl(cf["indicator_ids"][0]) == "background"
    and all(cl(i) == "background" for i in cf["innocent_site_ids"] + cf["innocent_indicator_ids"])
    and all(Counter(TRUTH[i] for i in next(c for c in res["campaigns"] if cl(s_) == c["cluster_id"])["indicator_ids"]
                    ).most_common(1)[0][0] == "camp_kyc" for s_ in cf["scam_domain_ids"]),
    "real bank site + its cert/IP/phone stay out; the 2 clone pages still join camp_kyc")
leak = [i for i in LABELS if TRUTH[i] == "background" and cl(i) != "background"]
row("no leakage", not leak, f"{len(leak)} non-campaign indicators placed inside a campaign")

# ---------------------------------------------------------- naive baseline
naive = build(eng, naive=True)
npred = pred_of(naive)
p, r, f = bcubed(npred, TRUTH, list(TRUTH))
print(f"\n Naive baseline (trusts every link, incl. IPs / kit / JS): "
      f"{len(naive['campaigns'])} cluster(s), overall F1 {f:.3f}")
print(f" -> the decoys cost a fooled tool {1 - f:.0%} of its F1; this tool loses nothing.")
check(f < 0.9, "baseline should be fooled by the decoys (sanity check on the dataset)")

# ----------------------------------------------------------- robustness
print("\n Parameter sensitivity (overall F1 / campaign-items F1)")
print(f" {'min_conf':>9}" + "".join(f"{'hub=' + str(h):>14}" for h in (6, 8, 12)))
for mc in (0.5, 0.6, 0.7):
    cells = []
    for hl in (6, 8, 12):
        pr = pred_of(build(eng, min_conf=mc, hub_limit=hl))
        cells.append(f"{bcubed(pr, TRUTH, list(TRUTH))[2]:.3f}/{bcubed(pr, TRUTH, CAMP_ITEMS)[2]:.3f}")
    print(f" {mc:>9}" + "".join(f"{c:>14}" for c in cells))

print()
if failures:
    print("FAILED:")
    for f_ in failures:
        print("  -", f_)
    sys.exit(1)
print("All Part B checks passed.")
