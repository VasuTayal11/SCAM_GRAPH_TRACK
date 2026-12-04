#!/usr/bin/env python3
"""
Bonus - An investigator agent that explains each step.

Given one seed it runs the pivot engine and then narrates the investigation the
way an analyst would talk it through: where it started, each hop it took and why
it trusted that link, the clues it deliberately did NOT follow, and how sure it is.

Honest note: this is a deterministic, rule-based narrator.  It uses no LLM and no
network; every sentence is built from a recorded observation id, so each step can
be checked against the evidence.  Page text is never quoted.

Usage:
  python src/explain.py parivahan-fine-01.example
  python src/explain.py +91-00000-10001 --json
  python src/explain.py challan.pay01@mockbank.example --feeds
"""
import argparse
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pivot import DEFAULT_WORLD, NOUN, PivotEngine, SeedNotFound  # noqa: E402

TYPE_WORD = {"domain": "website", "ip": "hosting IP", "ssl_cert_hash": "TLS certificate", "phone": "phone number",
             "upi_id": "UPI payment ID", "telegram_channel": "Telegram channel", "tracking_id": "analytics tracking ID",
             "favicon_hash": "favicon", "js_lib_hash": "JavaScript library", "phishing_kit_hash": "phishing kit"}


def _level(c):
    return "high" if c >= 0.8 else "medium" if c >= 0.6 else "low"


def short(v, n=46):
    return v if len(v) <= n else v[:n - 1] + "…"


def explain(res):
    seed = res["seed"]
    sm = res["summary"]
    steps = []

    def add(kind, title, text, conf=None, evidence=None):
        steps.append({"step": len(steps) + 1, "kind": kind, "title": title, "explanation": text,
                      "confidence": conf, "evidence_ids": evidence or []})

    add("start", "Start from the seed",
        f"I start from the {TYPE_WORD.get(seed['type'], seed['type'])} {seed['value']}, first seen {seed['first_seen'][:10]} "
        f"and last seen {seed['last_seen'][:10]}. Nothing else is assumed about it.", 1.0)

    for note in res.get("notes", []):
        if "weak clue" in note:
            add("not_followed", "This seed is a weak clue",
                note + " Shared infrastructure is not evidence that the sites are related, so I do not treat them as one operation.", None)
    by_hop = defaultdict(list)
    for c in res["connections"]:
        by_hop[c["hop"]].append(c)
    for hop in sorted(by_hop):
        cs = sorted(by_hop[hop], key=lambda c: -c["confidence"])
        kinds = defaultdict(int)
        for c in cs:
            kinds[TYPE_WORD.get(c["type"], c["type"])] += 1
        mix = ", ".join(f"{n} {k}{'s' if n > 1 and not k.endswith('y') else ''}" for k, n in sorted(kinds.items(), key=lambda x: -x[1]))
        best = cs[0]
        rv = best["reached_via"]
        weakest = min(c["confidence"] for c in cs)
        text = (f"{len(cs)} new item(s) at hop {hop}: {mix}. Strongest: {short(best['value'])} "
                f"(reached from {short(rv['from_value'])} through its {rv['relation_label']}). "
                f"Why I trust it: {rv['reason']} Evidence: \"{rv['evidence']}\" ")
        if hop > 1:
            text += (f"Each extra hop can only keep or lower confidence, so the weakest item at this hop is {weakest:.2f}.")
        add("hop", f"Hop {hop}: follow strong fingerprints", text.strip(), best["confidence"],
            [c["reached_via"]["edge_id"] for c in cs[:5]])

    multi = [c for c in res["connections"] if c["corroborating_links"] >= 2]
    if multi:
        add("corroboration", "Look for independent confirmation",
            f"{len(multi)} item(s) are confirmed by two or more independent links (for example {short(multi[0]['value'])}). "
            f"I score those higher, because two different fingerprints agreeing is much harder to explain by chance.",
            None)

    for w in res["weak_context"][:4]:
        add("not_followed", f"Did NOT follow {TYPE_WORD.get(w['type'], w['type'])}", w["reason"] +
            (f" {w['note']}" if w.get("note") else ""), w["confidence"])
    if len(res["weak_context"]) > 4:
        add("not_followed", "More weak clues set aside",
            f"{len(res['weak_context']) - 4} further shared-infrastructure clue(s) were listed as context only and not followed.", None)
    for s in res["suppressed"][:3]:
        add("suppressed", f"Refused to merge on {TYPE_WORD.get(s['type'], s['type'])}", s["reason"], s["confidence"])

    n = sm["connected_indicators"]
    weakest_all = min([c["confidence"] for c in res["connections"]] or [1.0])
    if n:
        verdict = (f"I found {n} connected item(s) across {len(sm['by_type'])} kind(s) of fingerprint, active from "
                   f"{sm['time_span'][0][:10]} to {sm['time_span'][1][:10]}. The weakest accepted item scores {weakest_all:.2f} "
                   f"({_level(weakest_all)}). This is a finding about shared infrastructure, not about any person, and "
                   f"it should be verified against the originating records before anyone acts on it.")
    else:
        verdict = ("No strong fingerprint connects this seed to anything else. That means 'no evidence of a link in this dataset', "
                   "not 'safe'.")
    add("conclusion", "Where this leaves us", verdict, weakest_all if n else None)
    return {"seed": seed["value"], "seed_type": seed["type"], "steps": steps,
            "counts": {"connected": n, "weak_not_followed": len(res["weak_context"]), "suppressed": len(res["suppressed"])}}


def render_text(ex):
    import textwrap
    out = [f"Investigation walkthrough for {ex['seed']}  ({ex['counts']['connected']} connected, "
           f"{ex['counts']['weak_not_followed']} weak clue(s) not followed)", ""]
    for s in ex["steps"]:
        mark = {"not_followed": "x", "suppressed": "x", "conclusion": "="}.get(s["kind"], ">")
        head = f"[{mark}] Step {s['step']}: {s['title']}" + (f"  (confidence {s['confidence']:.2f})" if s["confidence"] else "")
        out.append(head)
        out.append(textwrap.fill(s["explanation"], 96, initial_indent="    ", subsequent_indent="    "))
        out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Narrate a pivot investigation step by step.")
    ap.add_argument("seed")
    ap.add_argument("--world", default=DEFAULT_WORLD)
    ap.add_argument("--feeds", action="store_true", help="include committed feeds from data/feeds/")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    feeds = None
    if a.feeds:
        from ingest import feed_files
        feeds = feed_files()
    try:
        res = PivotEngine(a.world, feeds=feeds).pivot(a.seed)
    except SeedNotFound as ex:
        print(f"error: {ex}", file=sys.stderr)
        sys.exit(2)
    ex = explain(res)
    print(json.dumps(ex, indent=2) if a.json else render_text(ex))


if __name__ == "__main__":
    main()
