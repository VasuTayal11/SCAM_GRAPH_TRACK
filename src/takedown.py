#!/usr/bin/env python3
"""
Bonus - Draft takedown emails.

Turns each case file (out/cases/CASE-*.json) into ready-to-edit emails, one per
organisation that is asked to act: payment banks, registrars, hosting providers,
telecom circles, Telegram.  Output: out/takedown/<case id>/NN_<recipient>.txt
plus out/takedown/<case id>/drafts.json.

Rules built into the drafts:
  * DRAFTS ONLY.  Nothing is sent.  An officer must review, sign and send.
  * No invented contact details: To/From are placeholders to fill from official channels.
  * Wording is "may be used", "review", "if confirmed", never "fraud" or "scammer".
  * Infrastructure only: no person is named, located or described.
  * Every listed item carries the evidence and observation ID it came from.
  * Hosting providers also get the "do not block shared IP" cautions from the case file,
    so a takedown does not hit unrelated sites.

Usage:
  python src/takedown.py            # all cases in out/cases/
  python src/takedown.py out/cases/CASE-9B26FF17.json
"""
import argparse
import glob
import json
import os
import re
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "out", "takedown")

ITEM_WORD = {"Payment service banks": "UPI payment ID(s)", "Domain registrars": "domain(s) registered through you",
             "Hosting providers": "website(s) hosted by you", "Telecom operators": "phone number(s)",
             "Telegram": "channel(s)"}


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:40]


def role_key(role):
    for k in ITEM_WORD:
        if role.startswith(k):
            return k
    return role


def build_drafts(case):
    ind = {i["id"]: i for i in case.get("indicators", [])}
    by_value = {i["value"]: i for i in case.get("indicators", [])}
    glance = case["summary"]["at_a_glance"]
    conf = case["summary"]["confidence"]["level"]
    span = f"{glance['first_seen'][:10]} to {glance['last_seen'][:10]}"
    cautions = [c for c in case.get("cautions", []) if c["title"].lower().startswith("do not block")]
    drafts = []
    for act in case["actions"]:
        for who in act["who"]:
            rk = role_key(who["role"])
            for t in who["targets"]:
                items = t.get("items", [])
                lines = []
                for v in items:
                    rec = by_value.get(v)
                    if rec and rec.get("evidence"):
                        ev = rec["evidence"] + (f" [{rec['observation_id']}]" if rec.get("observation_id") else "")
                    else:
                        ev = "see the case file for the evidence trail"
                    lines.append((v, ev))
                n = len(items) or t.get("count", 0)
                what = ITEM_WORD.get(rk, "item(s)")
                subject = (f"[{case['case_id']}] Request to review {n} {what} linked to a suspected phishing / payment-collection "
                           f"operation")
                body = [
                    f"To: [{rk} abuse / nodal contact for {t['entity']}: take the address from {t['entity']}'s official "
                    f"published channel, not from this draft]",
                    "From: [investigating officer, unit, official contact details]",
                    f"Subject: {subject}",
                    "",
                    f"Dear {t['entity']} team,",
                    "",
                    f"We are reviewing a set of connected internet infrastructure (case reference {case['case_id']}). "
                    f"{case['summary']['plain_language'].split('Confidence')[0].strip()} "
                    f"The items below are linked by shared technical fingerprints; our confidence that they belong together is "
                    f"{conf}. This is a technical finding about websites, payment IDs, numbers and channels. It does not identify "
                    f"any person, and it is not a legal finding.",
                    "",
                    f"What we ask: {act['what']}",
                    f"Why we ask: {act['why']}",
                    f"Period of interest: {span}.",
                    "",
                    f"Items for your review ({len(lines)}):",
                ]
                for v, ev in lines:
                    body.append(f"  - {v}")
                    body.append(textwrap.fill("Evidence: " + ev, 92, initial_indent="      ", subsequent_indent="      "))
                if rk in ("Hosting providers", "Domain registrars") and cautions:
                    body += ["", "Please take care: some shared infrastructure also serves unrelated sites and is NOT part of this "
                             "request:"]
                    for c in cautions[:4]:
                        body.append(textwrap.fill("  - " + c["detail"], 92, subsequent_indent="    "))
                body += ["",
                         "Please verify these items against your own records before acting, and preserve relevant account, "
                         "registration, hosting and transaction logs for the period above.",
                         "Please reply to the contact above with the action taken or the reason none was taken.",
                         "",
                         "Regards,",
                         "[Name, rank/designation, unit]  [official email and phone]",
                         "",
                         f"-- DRAFT generated by the Scam Graph tool from {case['case_id']}. Review and edit before sending. --"]
                drafts.append({"case_id": case["case_id"], "recipient_role": who["role"], "recipient": t["entity"],
                               "action_priority": act["priority"], "subject": subject, "items": items, "body": "\n".join(body)})
    return drafts


def main():
    ap = argparse.ArgumentParser(description="Draft takedown emails from case files (drafts only; nothing is sent).")
    ap.add_argument("cases", nargs="*", help="case JSON files (default: all in out/cases/)")
    ap.add_argument("--out-dir", default=OUT)
    a = ap.parse_args()
    files = a.cases or sorted(glob.glob(os.path.join(ROOT, "out", "cases", "CASE-*.json")))
    if not files:
        print("No case files found. Run: python src/casefile.py --all")
        raise SystemExit(2)
    total = 0
    for f in files:
        with open(f, encoding="utf-8") as fh:
            case = json.load(fh)
        drafts = build_drafts(case)
        d = os.path.join(a.out_dir, case["case_id"])
        os.makedirs(d, exist_ok=True)
        for old in glob.glob(os.path.join(d, "*.txt")):
            os.remove(old)
        for n, dr in enumerate(drafts, 1):
            with open(os.path.join(d, f"{n:02d}_{slug(dr['recipient'])}.txt"), "w", encoding="utf-8") as fh:
                fh.write(dr["body"] + "\n")
        with open(os.path.join(d, "drafts.json"), "w", encoding="utf-8") as fh:
            json.dump({"case_id": case["case_id"], "status": "DRAFTS - not sent", "drafts": drafts}, fh, indent=2)
        total += len(drafts)
        print(f"{case['case_id']}: {len(drafts)} draft(s) -> {os.path.relpath(d, ROOT)}/")
    print(f"{total} draft email(s) written. They are drafts only; an officer must review and send.")


if __name__ == "__main__":
    main()
