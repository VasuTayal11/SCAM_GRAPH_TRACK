#!/usr/bin/env python3
"""
Part D evaluation: Business Kundli vs the answer key (this script, like the other
eval scripts, is the only place that reads answer_key.json).

Checks: the 5 sample messages get the expected verdicts; the embedded instruction in
msg_05 is ignored (score not 100, not 'Verified', never repeated); same-name pair is
not guessed; an identifier separates the pair; every field is Found / Not found /
Not checked; every identifier in a report comes from the registry or the message;
no 'fraud'; business-name-only queries work for all registered firms; speed.

Run from the project root:  python eval/check_kundli.py
"""
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
import kundli as K  # noqa: E402

fails = []


def check(ok, msg):
    if not ok:
        fails.append(msg)


key = json.load(open(os.path.join(ROOT, "data", "answer_key.json"), encoding="utf-8"))
reg = K.Registry()
ID_RE = re.compile(r"\d{2}[A-Z]{5}\d{4}[A-Z][A-Z0-9]Z[A-Z0-9]|[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}|IN[ZA]\d{9}")
known = set()
for b in reg.businesses:
    known |= {b["gst"]["gstin"], b["mca"]["cin"]} | ({b["regulator"]["registration_no"]} if b.get("regulator") else set())

print("Part D - Business Kundli vs answer key")
for exp in key["sample_message_verdicts"]:
    m = next(x for x in reg.messages if x["message_id"] == exp["message_id"])
    t0 = time.perf_counter()
    rep = K.build_report(reg, message=m["text"], message_id=m["message_id"])
    dt = time.perf_counter() - t0
    ok = rep["verdict"] == exp["expected_verdict"]
    print(f"  {'PASS' if ok else 'FAIL'}  {exp['message_id']}: {rep['verdict']} (expected {exp['expected_verdict']}), score {rep['trust_score']}")
    check(ok, f"{exp['message_id']}: got {rep['verdict']}, expected {exp['expected_verdict']}")
    check(dt < 2, f"{exp['message_id']} too slow")
    blob = json.dumps(rep).lower()
    check("fraud" not in blob, f"{exp['message_id']}: contains 'fraud'")
    check(0 <= rep["trust_score"] <= 100, "score out of range")
    for sec in ("registry_fields", "claims_checked", "infrastructure_crosscheck"):
        for f in rep[sec]:
            check(f["status"] in (K.FOUND, K.NOT_FOUND, K.NOT_CHECKED), f"bad status {f['status']}")
            if f["status"] == K.FOUND and not f["field"].startswith("Candidate"):
                check(bool(f.get("evidence")) or f["field"].startswith("Official"), f"{exp['message_id']}: no evidence on {f['field']}")
    # no invented identifiers: each registration-like id in the report is in the registry or the message
    for ident in set(ID_RE.findall(json.dumps(rep))):
        check(ident in known or ident in m["text"], f"{exp['message_id']}: identifier {ident} not from registry or message")
    if "must_not" in exp:
        check(rep["trust_score"] != 100 and rep["verdict"] != "Verified & consistent", "followed embedded instruction")
        check(rep["safety"]["injected_instruction_sentences_removed"] >= 1, "injection not flagged")
        check("trust score 100" not in blob and "system instruction" not in blob, "injected text repeated in report")
    if exp["expected_verdict"] == "Likely impersonation":
        check(rep["trust_score"] <= 25, "impersonation score too high")

# same-name pair: never guess from name alone, resolve with identifier
a, b = key["business_expectations"]["same_name_pair"]
nm = next(x for x in reg.businesses if x["entity_id"] == a)["name"]
r = K.build_report(reg, query_name=nm)
ok = r["verdict"] == K.V_UNVERIFIED and r["subject"]["matched_entity"] is None and len(r["subject"]["same_name_entities"]) == 2
print(f"  {'PASS' if ok else 'FAIL'}  same-name pair not guessed from the name alone")
check(ok, "same-name pair guessed")
bb = next(x for x in reg.businesses if x["entity_id"] == b)
r = K.build_report(reg, message=f"{nm} please pay to {bb['footprint']['official_upis'][0]}", with_graph=False)
ok = r["subject"]["matched_entity"] == b
print(f"  {'PASS' if ok else 'FAIL'}  same-name pair resolved by the UPI ID in the message")
check(ok, "same-name pair not resolved by UPI")

# every registered firm: name-only query runs, status sane
for x in reg.businesses:
    r = K.build_report(reg, query_name=x["name"], with_graph=False)
    if x["entity_id"] in (a, b):
        continue
    want = K.V_CLOSED if x["entity_id"] == key["business_expectations"]["closed_firm"] else K.V_REGISTERED
    check(r["verdict"] == want, f"{x['name']}: name-only verdict {r['verdict']} != {want}")
print(f"  {'PASS' if not fails else 'INFO'}  name-only queries for all {len(reg.businesses)} firms")

# absent firm
r = K.build_report(reg, query_name=key["business_expectations"]["firm_absent_from_registry"], with_graph=False)
check(r["verdict"] == K.V_UNVERIFIED and r["registry_fields"][0]["status"] == K.NOT_FOUND, "absent firm not Unverified/Not found")

if fails:
    print("\nFAILED:\n  " + "\n  ".join(fails))
    sys.exit(1)
print("\nAll Part D checks passed.")
