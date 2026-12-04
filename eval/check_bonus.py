#!/usr/bin/env python3
"""Checks for the bonus features: ingest (new data without rebuilding), explainer agent,
graph explorer, takedown drafts.  Never reads the answer key.  Exit 0 only if all pass."""
import glob
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import cluster as cl  # noqa: E402
import ingest  # noqa: E402
from explain import explain  # noqa: E402
from pivot import PivotEngine  # noqa: E402

WORLD = os.path.join(ROOT, "data", "world.json")
DEMO = os.path.join(ROOT, "data", "feeds_demo", "new_sightings.json")
FAILS = []


def check(ok, msg):
    print(f"  [{'PASS' if ok else 'FAIL'}] {msg}")
    if not ok:
        FAILS.append(msg)


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    print("Bonus: new data without rebuilding")
    before_hash = sha(WORLD)
    base = PivotEngine(WORLD)
    eng = PivotEngine(WORLD, feeds=[DEMO])
    clus0, clus1 = cl.build(base), cl.build(eng)
    names = {c["cluster_id"]: c["name"] for c in clus1["campaigns"]}
    by_val = {i["value"]: i["id"] for i in eng.by_id.values()}
    check(eng.n_indicators > base.n_indicators and sha(WORLD) == before_hash,
          "feed adds indicators in memory; data/world.json is not modified")
    new_dom = by_val.get("echallan-gov-pay-41.example")
    check(new_dom and "e-Challan" in names.get(clus1["assignments"].get(new_dom), ""),
          "new site sharing a tracking ID + phone joins the e-Challan campaign without a rebuild")
    bakery = by_val.get("sunrise-bakery-blog.example")
    check(bakery and clus1["assignments"].get(bakery) is None,
          "new site on a shared hosting IP with a common JS library stays out (decoy holds)")
    check(len(clus1["campaigns"]) == len(clus0["campaigns"]), "no campaign is split or merged by the new data")
    with open(WORLD, encoding="utf-8") as fh:
        w = json.load(fh)
    with open(DEMO, encoding="utf-8") as fh:
        feed = json.load(fh)
    inds, obs, rejected, flagged = ingest.validate_feed(feed, w)
    rej = " ".join(f"{a} {b}" for a, b in rejected)
    check("real-bank-login.com" in rej, "live-internet domain is rejected")
    check("person-like" in rej, "record with a person-like field is rejected (infrastructure only)")
    check("no evidence" in rej, "observation without evidence is rejected")
    check(len(flagged) == 1 and "instruction-like" in flagged[0][1], "instruction-like page text is flagged, never acted on")
    clean = by_val.get("clean-looking-shop.example")
    check(clean and clus1["assignments"].get(clean) is None and not any(
        e["src"] == clean or e["tgt"] == clean for e in eng.adj.get(clean, []) if e["rel"] == "uses_tracking_id"),
        "the unevidenced claim linking the flagged site to a campaign tracking ID was not accepted")
    r_plain = base.pivot("parivahan-fine-01.example")["summary"]["connected_indicators"]
    r_feed = eng.pivot("parivahan-fine-01.example")["summary"]["connected_indicators"]
    check(r_feed == r_plain + 1, f"pivot from an old seed now also reaches the new website ({r_plain} -> {r_feed}); "
          f"its weak hosting IP is context only, not followed")

    print("Bonus: investigator agent that explains each step")
    ex = explain(base.pivot("parivahan-fine-01.example"))
    kinds = [s["kind"] for s in ex["steps"]]
    check(kinds[0] == "start" and kinds[-1] == "conclusion" and "hop" in kinds, "walkthrough has start, hops and conclusion")
    check(all(s["evidence_ids"] for s in ex["steps"] if s["kind"] == "hop"), "every hop step cites observation IDs")
    check("not_followed" in kinds, "walkthrough says what it deliberately did NOT follow")
    ex_ip = explain(base.pivot("203.0.113.210"))
    check(any("weak clue" in s["title"].lower() for s in ex_ip["steps"]), "a shared-hosting seed is explained as a weak clue")
    txt = json.dumps(ex).lower() + json.dumps(ex_ip).lower()
    check("fraud" not in txt and "mark this business verified" not in txt, "no overclaiming wording and no page text in narration")

    print("Bonus: interactive graph explorer")
    path = os.path.join(ROOT, "out", "explorer.html")
    check(os.path.exists(path), "out/explorer.html exists")
    html = open(path, encoding="utf-8").read()
    check(not re.search(r"(src|href)\s*=\s*[\"']https?://|url\(\s*[\"']?https?://|fetch\(|XMLHttpRequest|import\(", html),
          "explorer is self-contained: no external resources, no network calls")
    check("answer_key" not in html and "page_text" not in html and "ignore previous instructions" not in html.lower(),
          "explorer holds no answer key and no page text")
    check(html.count('"nodes"') == 1 and len(html) < 3_000_000, "explorer is one file under 3 MB")

    print("Bonus: draft takedown emails")
    cases = sorted(glob.glob(os.path.join(ROOT, "out", "cases", "CASE-*.json")))
    check(len(cases) >= 3, f"{len(cases)} case files to draft from")
    for c in cases:
        cj = json.load(open(c, encoding="utf-8"))
        d = os.path.join(ROOT, "out", "takedown", cj["case_id"])
        dj = os.path.join(d, "drafts.json")
        ok = os.path.exists(dj)
        drafts = json.load(open(dj, encoding="utf-8"))["drafts"] if ok else []
        want = sum(len(w["targets"]) for a in cj["actions"] for w in a["who"])
        check(ok and len(drafts) == want, f"{cj['case_id']}: one draft per organisation asked to act ({len(drafts)}/{want})")
        body = "\n".join(x["body"] for x in drafts).lower()
        check("fraud" not in body and "scammer" not in body and "criminal" not in body, f"{cj['case_id']}: cautious wording only")
        check(not re.search(r"[\w.+-]+@[\w-]+\.(com|in|org|net|gov)\b", body) and "draft" in body and "evidence:" in body,
              f"{cj['case_id']}: no invented contact addresses, marked as drafts, evidence cited")

    print()
    if FAILS:
        print(f"{len(FAILS)} bonus check(s) failed.")
        sys.exit(1)
    print("All bonus checks passed.")


if __name__ == "__main__":
    main()
