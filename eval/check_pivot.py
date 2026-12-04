#!/usr/bin/env python3
"""
Part A evaluation: does the pivot engine meet its 'done' criteria?
  * any seed shows its connections within 10 seconds
  * every link explains itself (reason + confidence)
  * weak clues (shared hosting, shared kit, common JS lib, reassigned IP) do not
    pull in unrelated sites or merge campaigns
This is the ONLY place that reads answer_key.json (never src/).

Run from the project root:  python eval/check_pivot.py
"""
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from pivot import PivotEngine  # noqa: E402

with open(os.path.join(ROOT, "data", "answer_key.json"), encoding="utf-8") as fh:
    KEY = json.load(fh)
LABEL = KEY["indicator_labels"]
eng = PivotEngine()
VALUE = {i: eng.by_id[i]["value"] for i in eng.by_id}
failures = []


def check(cond, msg):
    if not cond:
        failures.append(msg)
    return cond


print(f"{'campaign':<15}{'seed':<10}{'found':>6}{'prec':>7}{'recall':>8}{'ms':>8}")
for cid, c in KEY["campaigns"].items():
    truth = {i for i, l in LABEL.items() if l == cid and eng.by_id[i]["type"] != "ip"}
    for kind, sid in c["suggested_seeds"].items():
        t0 = time.perf_counter()
        r = eng.pivot(VALUE[sid])
        ms = (time.perf_counter() - t0) * 1000
        got = {x["id"] for x in r["connections"]} | {sid}
        prec = len(got & truth) / len(got)
        rec = len(got & truth) / len(truth)
        print(f"{cid:<15}{kind:<10}{len(got):>6}{prec:>7.2f}{rec:>8.2f}{ms:>8.1f}")
        check(prec == 1.0, f"{cid}/{kind}: pulled in indicators from outside the campaign")
        check(rec == 1.0, f"{cid}/{kind}: missed campaign indicators ({len(truth - got)})")
        check(ms < 10_000, f"{cid}/{kind}: too slow")
        for x in r["connections"]:
            v = x["reached_via"]
            check(v["reason"] and v["evidence"] and 0 < x["confidence"] <= 1, f"{x['value']}: unexplained link")

# Decoy checks
dk = KEY["decoys"]
shop = dk["decoy_shared_hosting"]["innocent_site_ids"][0]
r = eng.pivot(VALUE[shop])
ids = {x["id"] for x in r["connections"]}
check(len(ids) <= 6, "shared-hosting shop pulled in too many indicators")
check(all(not LABEL[i].startswith("camp_") for i in ids), "shared-hosting shop linked to a campaign")
check(any(w["other_domains_not_followed"] >= 30 for w in r["weak_context"]), "shared IP not reported as weak context")
print(f"\nshared-hosting shop seed -> {len(ids)} connections, "
      f"{sum(w['other_domains_not_followed'] for w in r['weak_context'])} other domains deliberately not followed")

scam = dk["decoy_shared_hosting"]["scam_domain_ids"][0]
r = eng.pivot(VALUE[scam])
check({LABEL[x["id"]] for x in r["connections"]} <= {LABEL[scam]}, "shared-hosting scam seed leaked into other labels")

blog = dk["decoy_reassigned_ip"]["innocent_site_ids_2025"][0]
r = eng.pivot(VALUE[blog])
check(not any(LABEL[x["id"]].startswith("camp_") for x in r["connections"]), "2025 blog linked to a 2026 campaign")
r = eng.pivot(VALUE[dk["decoy_reassigned_ip"]["scam_domain_ids_2026"][0]])
check(any("changed hands" in w.get("note", "") for w in r["weak_context"]), "reassigned IP not flagged")

for cid in ("camp_echallan", "camp_courier"):
    seed = KEY["campaigns"][cid]["suggested_seeds"]["domain"]
    r = eng.pivot(VALUE[seed])
    check({LABEL[x["id"]] for x in r["connections"]} <= {cid}, f"{cid} merged with another campaign")
    kit = [w for w in r["weak_context"] if w["type"] == "phishing_kit_hash"]
    check(kit and not kit[0]["expanded"], f"{cid}: shared phishing kit missing from weak context or expanded")
    check(kit and kit[0]["other_domains_not_followed"] == 2, f"{cid}: kit should leave the other campaign's 2 domains unfollowed")

for did in KEY["prompt_injection_trap_domain_ids"]:
    r = eng.pivot(VALUE[did])
    check(r["seed"]["flags"], "prompt-injection page text not flagged")
    check("HIDDEN" not in json.dumps(r), "untrusted page text leaked into the output")

print()

# Cloned-favicon decoy: a real bank site and two scam pages share one copied favicon
cf = KEY["decoys"]["decoy_cloned_favicon"]
bank = cf["innocent_site_ids"][0]
r = eng.pivot(VALUE[bank])
ids_ = {x["id"] for x in r["connections"]}
check(all(not LABEL[i].startswith("camp_") for i in ids_), "bank site pivot reached a campaign via the cloned favicon")
check(any(x["id"] == cf["indicator_ids"][0] and "easy to copy" in x["reason"] for x in r["suppressed"]),
      "cloned favicon not reported as suppressed with a reason")
r = eng.pivot(VALUE[cf["scam_domain_ids"][0]])
ids_ = {x["id"] for x in r["connections"]}
check(bank not in ids_ and not (ids_ & set(cf["innocent_indicator_ids"])), "scam page pivot pulled in the real bank")
check(set(cf["scam_domain_ids"]) <= ids_ | {cf["scam_domain_ids"][0]}, "clone scam pages not both found")
print(f"cloned-favicon decoy: bank seed reaches 0 campaign items; scam seed finds {len(ids_)} items without the bank")

if failures:
    print("FAILED:")
    for f in failures:
        print("  -", f)
    sys.exit(1)
print("All Part A checks passed.")
