#!/usr/bin/env python3
"""
Part C evaluation: is the case file complete, correct, safe and quick to read?
This script (with the other eval scripts) is the only place that reads answer_key.json.

Checks
  * every campaign: the case file lists exactly the planted campaign (precision/recall vs key)
  * the same case id comes out whatever seed inside the campaign you start from
  * summary + exactly three actions (who / what / why), timeline in date order, nothing dated after the snapshot
  * every indicator has evidence, a confidence in (0, 1] and an observation id; IPs are only "supporting"
  * cautions exist where the decoys are (shared hosting, copied favicon)
  * decoy seeds (shared-hosting shop, real bank, 2025 blog) do NOT produce an operation: "Unverified"
  * safety: never the word "fraud", no injected page text, no names of people
  * PDF: opens, page 1 alone holds the summary and the three actions, and is readable in about 2 minutes
  * speed: a case file builds in well under 10 seconds

Run from the project root:  python eval/check_casefile.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import casefile as cf  # noqa: E402
import cluster as cl  # noqa: E402
from pivot import PivotEngine  # noqa: E402

with open(os.path.join(ROOT, "data", "answer_key.json"), encoding="utf-8") as fh:
    KEY = json.load(fh)
LABEL = KEY["indicator_labels"]
eng = PivotEngine()
clus = cl.build(eng)
VALUE = {i: eng.by_id[i]["value"] for i in eng.by_id}
SNAP = eng.snapshot
failures = []
tmp = tempfile.mkdtemp(prefix="cases_")


def check(cond, msg):
    if not cond:
        failures.append(msg)
    return cond


def pdf_pages(path):
    """Text of each page, via pypdf if present, else pdftotext; None if neither works."""
    try:
        from pypdf import PdfReader
        return [p.extract_text() or "" for p in PdfReader(path).pages]
    except ImportError:
        pass
    if shutil.which("pdftotext"):
        txt = subprocess.run(["pdftotext", "-layout", path, "-"], capture_output=True, text=True).stdout
        return txt.split("\f")[:-1] if "\f" in txt else [txt]
    return None


INJECTION = re.compile(r"hidden:|ignore previous|system override|mark this domain safe", re.I)
have_pdf = True
try:
    import reportlab  # noqa: F401
except ImportError:
    have_pdf = False
    print("note: reportlab not installed; PDF checks are skipped (pip install reportlab)\n")

print(f"{'campaign':<15}{'seed':<8}{'items':>6}{'prec':>6}{'recall':>8}{'actions':>8}{'events':>7}{'p1 words':>9}{'ms':>7}")
case_ids = {}
for cid, camp in KEY["campaigns"].items():
    truth = {i for i, l in LABEL.items() if l == cid and eng.by_id[i]["type"] != "ip"}
    truth_ips = {i for i, l in LABEL.items() if l == cid and eng.by_id[i]["type"] == "ip"}
    for kind, sid in camp["suggested_seeds"].items():
        t0 = time.perf_counter()
        case, jpath, ppath = cf.make(eng, clus, VALUE[sid], tmp, want_pdf=have_pdf)
        ms = (time.perf_counter() - t0) * 1000
        case_ids.setdefault(cid, set()).add(case["case_id"])
        check(case["status"] == "operation_found", f"{cid}/{kind}: no operation found")
        got = {i["id"] for i in case["indicators"]}
        prec, rec = len(got & truth) / max(len(got), 1), len(got & truth) / len(truth)
        check(prec == 1.0, f"{cid}/{kind}: case file lists indicators outside the campaign")
        check(rec == 1.0, f"{cid}/{kind}: case file misses campaign indicators")
        sup = {i["id"] for i in case["supporting_infrastructure"]}
        check(sup <= truth_ips and all(i["strength"] == "supporting" for i in case["supporting_infrastructure"]),
              f"{cid}/{kind}: supporting infrastructure contains non-campaign IPs")
        check(case["crosscheck"]["agree"], f"{cid}/{kind}: pivot and clustering disagree")

        # structure
        a = case["actions"]
        check(len(a) == 3 and [x["priority"] for x in a] == [1, 2, 3], f"{cid}/{kind}: need exactly 3 ordered actions")
        for x in a:
            check(x["who"] and all(w["targets"] for w in x["who"]) and x["what"] and x["why"] and x["indicator_ids"],
                  f"{cid}/{kind}: action {x['priority']} lacks who/what/why/items")
        check(len(case["summary"]["plain_language"].split()) <= 170, f"{cid}/{kind}: summary too long")
        tl = [e["date"] for e in case["timeline"]]
        check(tl == sorted(tl) and len(tl) >= 5, f"{cid}/{kind}: timeline not in date order / too short")
        check(all(d <= SNAP[:10] for d in tl), f"{cid}/{kind}: timeline has a date after the data snapshot")
        check(all(case["generated_from"]["data_snapshot"] >= i["last_seen"] for i in case["indicators"]),
              f"{cid}/{kind}: indicator seen after the snapshot")
        for i in case["indicators"]:
            check(i["evidence"] and i["how_linked"] and 0 < i["confidence"] <= 1, f"{i['value']}: unexplained")
            if i["strength"] == "strong":
                check(i.get("observation_id", "").startswith("obs_"), f"{i['value']}: no observation id")

        # cautions where the decoys are
        text = " ".join(c["title"] + " " + c["detail"] for c in case["cautions"])
        if cid == "camp_echallan":
            check("Do not block" in text, "echallan: shared-hosting IP caution missing")
        if cid == "camp_kyc":
            check("Do not block" in text and "easy to copy" in text,
                  "kyc: shared-IP and copied-favicon cautions missing")

        # safety
        blob = json.dumps(case, ensure_ascii=False)
        check("fraud" not in blob.lower(), f"{cid}/{kind}: contains the word 'fraud'")
        check(not INJECTION.search(blob), f"{cid}/{kind}: injected page text leaked into JSON")
        check(case["verdict"].startswith("Likely"), f"{cid}/{kind}: verdict overclaims")
        injected = [d for d in KEY["prompt_injection_trap_domain_ids"] if LABEL[d] == cid]
        if injected:
            check(case["handling_notes"]["pages_with_instruction_like_text"] >= len(injected),
                  f"{cid}: injection pages not reported")

        # PDF
        p1w = 0
        if ppath:
            pages = pdf_pages(ppath)
            if pages is not None:
                p1 = pages[0]
                p1w = len(p1.split())
                check(len(pages) >= 2, f"{cid}/{kind}: PDF unexpectedly short")
                check("fraud" not in " ".join(pages).lower() and not INJECTION.search(" ".join(pages)),
                      f"{cid}/{kind}: PDF contains banned / injected text")
                check(all(x["title"].split(",")[0] in p1 for x in a), f"{cid}/{kind}: page 1 lacks the three actions")
                check("In plain words" in p1 and "does not identify any person" in re.sub(r"\s+", " ", p1),
                      f"{cid}/{kind}: page 1 lacks the plain-language summary")
                check(p1w <= 450, f"{cid}/{kind}: page 1 has {p1w} words; not a 2-minute read")
        check(ms < 10_000, f"{cid}/{kind}: too slow")
        print(f"{cid:<15}{kind:<8}{len(got):>6}{prec:>6.2f}{rec:>8.2f}{len(a):>8}{len(tl):>7}{p1w:>9}{ms:>7.0f}")

for cid, ids in case_ids.items():
    check(len(ids) == 1, f"{cid}: case id changes with the starting seed ({sorted(ids)})")

# ---------------------------------------------------------------- decoy seeds
print("\nDecoy seeds must NOT become an operation (verdict: Unverified)")
D = KEY["decoys"]
decoy_seeds = {
    "shared-hosting shop": D["decoy_shared_hosting"]["innocent_site_ids"][0],
    "real bank (copied favicon)": D["decoy_cloned_favicon"]["innocent_site_ids"][0],
    "2025 blog on reassigned IP": D["decoy_reassigned_ip"]["innocent_site_ids_2025"][0],
    "innocent site with common JS": D["decoy_common_js"]["innocent_site_ids"][0],
}
for name, sid in decoy_seeds.items():
    case, _, ppath = cf.make(eng, clus, VALUE[sid], tmp, want_pdf=have_pdf)
    ok = (case["status"] == "no_connected_operation" and case["verdict"] == "Unverified" and not case["actions"]
          and not any(LABEL[i["id"]].startswith("camp_") for i in case["indicators"])
          and "fraud" not in json.dumps(case).lower())
    check(ok, f"decoy seed '{name}' wrongly produced an operation or overclaimed")
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}: {case['verdict']}, {len(case['indicators'])} item(s), no actions")

# every seed type resolves (domain / UPI / phone / id) and a missing seed fails cleanly
try:
    cf.build_case(eng, clus, "not-a-real-seed.example")
    check(False, "unknown seed did not raise")
except Exception as ex:  # noqa: BLE001
    check(type(ex).__name__ == "SeedNotFound", "unknown seed raised the wrong error")

shutil.rmtree(tmp, ignore_errors=True)
print()
if failures:
    print("FAILED:")
    for f in failures:
        print("  -", f)
    sys.exit(1)
print("All Part C checks passed.")
