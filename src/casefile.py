#!/usr/bin/env python3
"""
Part C - The case file.

One seed (domain, UPI ID, phone number, or any indicator) in; a one-click
evidence pack out, as JSON (for machines / other tools) and PDF (for people):

  1. a short plain-language summary a non-technical reader can follow
  2. THREE prioritised actions, each saying WHO should do WHAT
  3. a timeline of how the operation grew
  4. every indicator with its evidence (observation id, reason, confidence)
  5. cautions (shared hosting you must not block, look-alike clues not used)
  6. limits: what this file does and does not claim

Design rules (same as the rest of the tool)
  * Infrastructure only: websites, payment IDs, phone numbers, channels.  No
    person is named, located or profiled.
  * Everything comes from data/world.json.  No live lookups, no invented IDs.
  * Wording is careful: "likely", "supporting evidence", "Unverified".  The
    file never calls anything "fraud"; it reports linked infrastructure.
  * Page text is untrusted data.  It is never copied into the case file; only
    the NUMBER of pages with instruction-like text is reported.
  * The answer key is never read.

Usage
    python src/casefile.py parivahan-fine-01.example
    python src/casefile.py +91-00000-10001 --out-dir out/cases
    python src/casefile.py --all              # one case file per campaign

The PDF needs reportlab (pip install reportlab).  Without it the JSON is still
written and a one-line notice is printed.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from xml.sax.saxutils import escape

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cluster as cl  # noqa: E402
from pivot import DEFAULT_WORLD, ROOT, SeedNotFound, WEAK_TYPES, PivotEngine  # noqa: E402

SCHEMA = "1.0"
ACTIVE_WINDOW_DAYS = 30
TYPE_LABEL = {
    "domain": "Website", "upi_id": "UPI payment ID", "phone": "Phone number",
    "telegram_channel": "Telegram channel", "tracking_id": "Analytics tracking ID",
    "ssl_cert_hash": "TLS certificate", "favicon_hash": "Favicon", "ip": "Hosting IP",
    "phishing_kit_hash": "Phishing kit", "js_lib_hash": "JavaScript library",
}
TYPE_ORDER = ["domain", "upi_id", "phone", "telegram_channel", "tracking_id",
              "ssl_cert_hash", "favicon_hash", "ip", "phishing_kit_hash", "js_lib_hash"]
FMT = "%Y-%m-%dT%H:%M:%SZ"


def pdate(t):
    return datetime.strptime(t, FMT)


def nice(t):
    return pdate(t).strftime("%d %b %Y")


def short(v, n=36):
    return v if len(v) <= n else v[:20] + "..." + v[-8:]


def clean(s, n=80):
    return re.sub(r"[\x00-\x1f]", " ", str(s))[:n]


def plural(n, one, many=None):
    return f"{n} {one if n == 1 else (many or one + 's')}"


def join_and(items):
    items = list(items)
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


# ---------------------------------------------------------------------------
# Build the case (pure data; both JSON and PDF are rendered from this dict)
# ---------------------------------------------------------------------------
def build_case(eng, clus, seed):
    t0 = time.perf_counter()
    sid = eng.resolve_seed(seed)
    seed_ind = eng.by_id[sid]
    cid = clus["assignments"].get(sid)
    camp = next((c for c in clus["campaigns"] if c["cluster_id"] == cid), None) if cid else None
    params = clus["parameters"]
    if camp is None:
        case = _no_operation(eng, clus, sid)
    else:
        case = _operation(eng, clus, camp, sid)
    case["generated_from"] = {
        "dataset": os.path.relpath(DEFAULT_WORLD, ROOT).replace(os.sep, "/"),
        "data_snapshot": eng.snapshot,
        "parameters": params,
        "seed": {"id": sid, "type": seed_ind["type"], "value": seed_ind["value"]},
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
    }
    return case


def _no_operation(eng, clus, sid):
    ind = eng.by_id[sid]
    res = eng.pivot(ind["value"], min_conf=clus["parameters"]["min_confidence"],
                    hub_limit=clus["parameters"]["hub_limit"])
    n = len(res["connections"])
    min_dom = clus["parameters"]["min_domains"]
    notes = [s["reason"] for s in res["suppressed"]]
    notes += [w["reason"] for w in res["weak_context"] if w["other_domains_not_followed"] > 0]
    summary = (
        f"Starting from {ind['value']}, the tool found {plural(n, 'directly connected indicator')} using "
        f"strong shared fingerprints. That is not enough to describe a connected operation (it needs at "
        f"least {min_dom} linked websites). This is NOT a finding that the item is safe, and it is not a "
        f"finding that it is harmful: the status is Unverified. No action is recommended on this evidence alone."
    )
    return {
        "schema_version": SCHEMA,
        "case_id": "CASE-" + hashlib.sha1(("none:" + ind["value"]).encode()).hexdigest()[:8].upper(),
        "status": "no_connected_operation",
        "verdict": "Unverified",
        "headline": f"No connected operation found for {ind['value']}",
        "summary": {"plain_language": summary, "confidence": {"level": "Not applicable",
                    "explanation": "No operation was identified."}},
        "actions": [],
        "timeline": [],
        "indicators": [{
            "id": sid, "type": ind["type"], "type_label": TYPE_LABEL.get(ind["type"], ind["type"]),
            "value": ind["value"], "strength": "starting point", "confidence": 1.0,
            "how_linked": "Starting point you provided.", "evidence": "Provided as the seed.",
            "first_seen": ind["first_seen"], "last_seen": ind["last_seen"],
        }] + [_conn_entry(eng, c) for c in res["connections"]],
        "cautions": [{"title": "Why nothing larger was linked", "detail": d} for d in notes],
        "limits": _limits(0),
        "handling_notes": {"pages_with_instruction_like_text": 0},
    }


def _conn_entry(eng, c):
    v = c["reached_via"]
    d = {
        "id": c["id"], "type": c["type"], "type_label": TYPE_LABEL.get(c["type"], c["type"]),
        "value": c["value"], "strength": "strong", "confidence": c["confidence"],
        "how_linked": v["reason"], "evidence": v["evidence"],
        "observation_id": v["edge_id"], "observed_at": v["observed_at"],
        "linked_through": v["from_value"], "link_kind": v["relation_label"],
        "first_seen": c["first_seen"], "last_seen": c["last_seen"],
    }
    if c["type"] == "domain" and c["metadata"].get("page_title"):
        d["page_title"] = clean(c["metadata"]["page_title"])
    for k in ("registrar", "provider", "psp_bank", "telecom_circle"):
        if k in c["metadata"]:
            d[k] = c["metadata"][k]
    return d


def _operation(eng, clus, camp, sid):
    by = eng.by_id
    seed_ind = by[sid]
    members = camp["indicator_ids"]
    strong_ids = [m for m in members if by[m]["type"] not in WEAK_TYPES]
    weak_ids = [m for m in members if by[m]["type"] in WEAK_TYPES]
    doms = [m for m in members if by[m]["type"] == "domain"]
    snapshot = pdate(eng.snapshot) if eng.snapshot else max(pdate(by[d]["last_seen"]) for d in doms)

    # anchor for the evidence walk: the seed if it is a strong clue, else the earliest site
    anchor = sid if seed_ind["type"] not in WEAK_TYPES else camp["waves"][0]["domain_ids"][0]
    res = eng.pivot(by[anchor]["value"], min_conf=clus["parameters"]["min_confidence"],
                    hub_limit=clus["parameters"]["hub_limit"])

    # ---- indicators with evidence
    entries = {}
    a = res["seed"]
    entries[anchor] = {
        "id": anchor, "type": a["type"], "type_label": TYPE_LABEL.get(a["type"], a["type"]),
        "value": a["value"], "strength": "starting point", "confidence": 1.0,
        "how_linked": ("Starting point you provided." if anchor == sid
                       else "Earliest site in the operation; used as the walking start for the evidence."),
        "evidence": "Seed of the investigation.", "first_seen": a["first_seen"], "last_seen": a["last_seen"],
    }
    if a["type"] == "domain" and a["metadata"].get("page_title"):
        entries[anchor]["page_title"] = clean(a["metadata"]["page_title"])
    for k in ("registrar", "provider", "psp_bank", "telecom_circle"):
        if k in a["metadata"]:
            entries[anchor][k] = a["metadata"][k]
    for c in res["connections"]:
        entries[c["id"]] = _conn_entry(eng, c)

    supporting = []
    for w in weak_ids:
        ind = by[w]
        edges = eng.adj[w]
        used_by = {eng._other(e, w) for e in edges}
        e0 = sorted(edges, key=lambda e: e["at"])[0]
        total = len(used_by)
        inside = sum(1 for d in used_by if d in set(doms))
        supporting.append({
            "id": w, "type": ind["type"], "type_label": TYPE_LABEL.get(ind["type"], ind["type"]),
            "value": ind["value"], "strength": "supporting", "confidence": 0.4,
            "how_linked": (f"Used only by websites in this operation ({inside} of {total}). Supporting "
                           f"evidence only; shared infrastructure is never used to link sites."),
            "evidence": e0["evidence"], "observation_id": e0["id"], "observed_at": e0["at"],
            "first_seen": ind["first_seen"], "last_seen": ind["last_seen"],
            "provider": ind["metadata"].get("provider"),
        })

    indicators = sorted(entries.values(), key=lambda e: (TYPE_ORDER.index(e["type"]), e["first_seen"], e["value"]))
    supporting.sort(key=lambda e: e["value"])

    # ---- crosscheck (pivot vs clustering are independent code paths)
    pivot_set = set(entries)
    strong_set = set(strong_ids)
    crosscheck = {
        "pivot_found": len(pivot_set), "clustering_found": len(strong_set),
        "agree": pivot_set == strong_set,
        "only_in_pivot": sorted(pivot_set - strong_set), "only_in_clustering": sorted(strong_set - pivot_set),
    }

    # ---- counts / activity
    counts = Counter(by[m]["type"] for m in strong_ids)
    first_seen = min(by[m]["first_seen"] for m in members)
    last_seen = max(by[m]["last_seen"] for m in members)
    cutoff = snapshot - timedelta(days=ACTIVE_WINDOW_DAYS)
    active = sorted((d for d in doms if pdate(by[d]["last_seen"]) >= cutoff), key=lambda d: by[d]["value"])

    # ---- confidence
    confs = [e["confidence"] for e in entries.values() if e["strength"] == "strong"]
    kinds = sorted({e["link_kind"] for e in entries.values() if e.get("link_kind")})
    rel_types = Counter()
    for e in res["links"]:
        rel_types[e["relation"]] += 1
    n_kinds = len(rel_types)
    share = sum(1 for c in confs if c >= 0.8) / len(confs) if confs else 0
    weakest = min(confs) if confs else 0
    level = "High" if (share >= 0.9 and weakest >= 0.7) else ("Medium" if weakest >= 0.5 else "Low")
    confidence = {
        "level": level, "weakest_link": round(weakest, 3), "share_at_or_above_0.80": round(share, 3),
        "independent_evidence_kinds": n_kinds,
        "explanation": (f"{n_kinds} different kinds of shared evidence connect these items; "
                        f"{round(share * 100)}% of the links score 0.80 or higher and the weakest scores "
                        f"{weakest:.2f}. This is confidence that the items belong together, not proof of intent."),
    }

    # ---- waves, timeline
    wave_of = {}
    for w in camp["waves"]:
        for d in w["domain_ids"]:
            wave_of[d] = w["wave"]

    def asset_wave(m):
        ws = [wave_of[eng._other(e, m)] for e in eng.adj[m] if eng._other(e, m) in wave_of]
        return min(ws) if ws else None

    per_wave = defaultdict(Counter)
    for m in strong_ids:
        if by[m]["type"] != "domain":
            per_wave[asset_wave(m)][by[m]["type"]] += 1
    events = []
    for w in camp["waves"]:
        k = w["wave"]
        extra = per_wave.get(k, Counter())
        bits = [plural(w["domains"], "website")]
        if extra.get("upi_id"):
            bits.append(plural(extra["upi_id"], "payment ID"))
        if extra.get("phone"):
            bits.append(plural(extra["phone"], "phone number"))
        if extra.get("telegram_channel"):
            bits.append(plural(extra["telegram_channel"], "Telegram channel"))
        events.append({
            "date": w["first_seen"][:10], "kind": "wave",
            "event": f"Wave {k} begins: {join_and(bits)} first seen (for example {w['sample_domains'][0]}).",
            "refs": w["domain_ids"][:3],
        })
    for b in camp["bridge_fingerprints"]:
        lw = b["links_waves"]
        later = [x for x in lw[1:]]
        edges = sorted(eng.adj[b["asset_id"]], key=lambda e: e["at"])
        hit = next((e for e in edges if wave_of.get(eng._other(e, b["asset_id"])) in later), None)
        if not hit:
            continue
        dom = eng._other(hit, b["asset_id"])
        events.append({
            "date": hit["at"][:10], "kind": "reuse",
            "event": (f"A wave-{wave_of[dom]} site ({by[dom]['value']}) re-uses the "
                      f"{TYPE_LABEL[b['type']].lower()} {short(b['fingerprint'], 28)} first used in wave "
                      f"{lw[0]}. This re-use is what links the waves."),
            "refs": [dom, b["asset_id"]], "observation_id": hit["id"],
        })
    events.append({"date": last_seen[:10], "kind": "latest",
                   "event": "Most recent sighting of any item in this operation.", "refs": []})
    if eng.snapshot:
        events.append({"date": eng.snapshot[:10], "kind": "snapshot",
                       "event": f"Data snapshot: {plural(len(active), 'site')} seen within the previous "
                                f"{ACTIVE_WINDOW_DAYS} days.", "refs": []})
    order = {"wave": 0, "reuse": 1, "latest": 2, "snapshot": 3}
    events.sort(key=lambda e: (e["date"], order[e["kind"]]))
    gaps = [(pdate(camp["waves"][i + 1]["first_seen"]) - pdate(camp["waves"][i]["first_seen"])).days
            for i in range(len(camp["waves"]) - 1)]
    cadence = round(sum(gaps) / len(gaps)) if gaps else None

    # ---- plain-language summary
    title = camp["name"]
    n_w = len(camp["waves"])
    s1 = (f"This case file describes one connected operation: {plural(counts['domain'], 'website')}, "
          f"{plural(counts.get('upi_id', 0), 'UPI payment ID')}, {plural(counts.get('phone', 0), 'phone number')} "
          f"and {plural(counts.get('telegram_channel', 0), 'Telegram channel')}, tied together by shared "
          f"tracking codes, certificates, payment IDs and phone numbers. The pages present themselves as "
          f"\u201c{title}\u201d.")
    s2 = (f"The sites appeared in {n_w} waves between {nice(first_seen)} and {nice(last_seen)}"
          + (f", about every {cadence} days" if cadence else "")
          + (". Each wave replaced the last but re-used some of the same payment IDs, phone numbers or "
             "tracking codes, which is how the waves can be linked." if camp["bridge_fingerprints"] else "."))
    if active:
        s3a = (f"{len(active)} of the {counts['domain']} sites were still being seen in the {ACTIVE_WINDOW_DAYS} days "
               f"before the latest data ({nice(eng.snapshot) if eng.snapshot else nice(last_seen)}). ")
    else:
        s3a = (f"None of the {counts['domain']} sites has been seen since {nice(last_seen)}, so they may already "
               f"be offline; keeping records matters as much as takedown. ")
    s3 = (s3a + f"Confidence that these items belong together: {level}. "
          f"This is a finding about websites, payment IDs and phone numbers only; it does not identify any person.")
    summary = " ".join([s1, s2, s3])

    # ---- three actions
    upis = sorted((m for m in strong_ids if by[m]["type"] == "upi_id"), key=lambda m: by[m]["value"])
    phones = sorted((m for m in strong_ids if by[m]["type"] == "phone"), key=lambda m: by[m]["value"])
    chans = sorted((m for m in strong_ids if by[m]["type"] == "telegram_channel"), key=lambda m: by[m]["value"])
    md = lambda m, k: by[m]["metadata"].get(k, "unknown")  # noqa: E731

    def who(ids, key):
        return [{"entity": e, "count": n, "items": [by[m]["value"] for m in ids if md(m, key) == e]}
                for e, n in Counter(md(m, key) for m in ids).most_common()]

    act_sites = active or doms
    a1_who = who(upis, "psp_bank")
    a2_reg, a2_host = who(act_sites, "registrar"), who(act_sites, "provider")
    a3_phone = who(phones, "telecom_circle")
    for _t in a3_phone:
        _t["entity"] = f"{_t['entity']} circle"
    actions = [
        {"priority": 1, "title": "Stop the money",
         "who": [{"role": "Payment service banks (UPI)", "targets": a1_who}],
         "what": (f"Review and, if confirmed, restrict collection on these {plural(len(upis), 'UPI ID')} and keep "
                  f"account and transaction records from {nice(first_seen)} to {nice(last_seen)}."),
         "why": "Every one of these IDs was seen collecting payments on a site of this operation.",
         "indicator_ids": upis},
        {"priority": 2, "title": "Take the sites down, then watch for copies",
         "who": [{"role": "Domain registrars", "targets": a2_reg},
                 {"role": "Hosting providers", "targets": a2_host}],
         "what": ((f"Request suspension of the {plural(len(active), 'site')} still seen recently and keep "
                   f"registration and hosting logs for all {plural(len(doms), 'site')}. " if active else
                   f"Ask whether the {plural(len(doms), 'site')} are still live (none seen since {nice(last_seen)}), "
                   f"suspend any that are, and keep registration and hosting logs. ")
                  + (f"New sites appeared about every {cadence} days, so also watch for replacements that re-use "
                     f"the same tracking IDs, certificates or payment IDs." if cadence else "")),
         "why": "These are the pages victims are sent to. Do not block hosting IPs: see Cautions.",
         "indicator_ids": act_sites},
        {"priority": 3, "title": "Cut the contact lines",
         "who": [{"role": "Telecom operators (by circle)", "targets": a3_phone},
                 {"role": "Telegram", "targets": [{"entity": "Channel review team", "count": len(chans),
                                                    "items": [by[m]["value"] for m in chans]}]}],
         "what": (f"Review and, if confirmed, disable these {plural(len(phones), 'phone number')} and "
                  f"{plural(len(chans), 'Telegram channel')}."),
         "why": "Victims are told to call, message or join these; they connect the waves to each other.",
         "indicator_ids": phones + chans},
    ]
    who_table = [
        {"role": "Payment service banks", "acts_on": f"{plural(len(upis), 'UPI ID')}", "request": actions[0]["what"]},
        {"role": "Domain registrars and hosting providers", "acts_on": f"{plural(len(act_sites), 'site')}",
         "request": actions[1]["what"]},
        {"role": "Telecom operators and Telegram", "acts_on": f"{plural(len(phones), 'number')}, "
                                                              f"{plural(len(chans), 'channel')}",
         "request": actions[2]["what"]},
        {"role": "Investigating officer / cyber-crime cell",
         "acts_on": "the whole case",
         "request": ("Register one linked case. A complaint that mentions any item in this file belongs to this "
                     "operation. Use this file as the evidence index and send the JSON to the teams above.")},
    ]

    # ---- cautions
    cautions, seen = [], set()
    for w in res["weak_context"]:
        if w["other_domains_not_followed"] > 0:
            seen.add(w["value"])
            text = (f"{w['value']} is used by {w['total_domains']} websites, but only "
                    f"{len(w['used_by_reached_domains'])} belong to this operation. Blocking it would also hit "
                    f"{w['other_domains_not_followed']} unrelated sites. It was not used as evidence.")
            if w.get("note"):
                text += " " + w["note"]
            cautions.append({"title": f"Do not block {TYPE_LABEL.get(w['type'], w['type']).lower()} {w['value']}"
                             if w["type"] == "ip" else f"Shared {TYPE_LABEL.get(w['type'], w['type']).lower()}",
                             "detail": text})
    for s in res["suppressed"]:
        cautions.append({"title": f"Look-alike clue not followed: {TYPE_LABEL.get(s['type'], s['type']).lower()}",
                         "detail": s["reason"]})
    names = {c["cluster_id"]: c["name"] for c in clus["campaigns"]}
    for s in camp["shared_infrastructure"]:
        m = re.search(r"tooling overlap with (cluster_\d+)", s["status"])
        if m and s["value"] not in seen:
            other = m.group(1)
            cautions.append({"title": "Shared tooling with another operation",
                             "detail": (f"The {TYPE_LABEL.get(s['type'], s['type']).lower()} "
                                        f"{short(s['value'], 28)} is also used by a separate operation "
                                        f"(\u201c{names.get(other, other)}\u201d). The two were kept apart; the overlap "
                                        f"may point to a common toolkit and is worth asking investigators about.")})
    flagged = camp.get("untrusted_text_flags", 0)

    ident = sorted(by[m]["value"] for m in strong_ids)
    case_id = "CASE-" + hashlib.sha1("|".join(ident).encode()).hexdigest()[:8].upper()
    return {
        "schema_version": SCHEMA, "case_id": case_id, "status": "operation_found",
        "verdict": "Likely coordinated operation (infrastructure link)",
        "headline": f"{title}: {plural(counts['domain'], 'website')}, {plural(len(upis), 'payment ID')}, "
                    f"{plural(len(phones), 'phone number')}",
        "summary": {
            "plain_language": summary,
            "at_a_glance": {
                "websites": counts["domain"], "websites_recently_active": len(active),
                "upi_ids": len(upis), "phone_numbers": len(phones), "telegram_channels": len(chans),
                "tracking_ids": counts.get("tracking_id", 0), "certificates": counts.get("ssl_cert_hash", 0),
                "favicons": counts.get("favicon_hash", 0), "supporting_ips": len(supporting),
                "waves": n_w, "first_seen": first_seen, "last_seen": last_seen,
                "days_between_waves": cadence,
            },
            "confidence": confidence,
        },
        "confidence_meaning": ("Per-item confidence = strength of the weakest link on the chain from the "
                               "starting point to that item (1.00 strongest). 'how_linked' describes the last link."),
        "actions": actions, "who_acts_on_what": who_table, "timeline": events,
        "indicators": indicators, "supporting_infrastructure": supporting,
        "cautions": cautions, "limits": _limits(flagged),
        "handling_notes": {"pages_with_instruction_like_text": flagged,
                           "treatment": "Page text is untrusted data: never copied into this file, never acted on."},
        "crosscheck": crosscheck,
    }


def _limits(flagged):
    out = [
        "This file maps infrastructure (websites, payment IDs, phone numbers, channels). It does not name, "
        "locate or profile any person.",
        "Links come from technical fingerprints recorded in the dataset. Shared hosting, shared kits and common "
        "libraries are weak clues and were not used to link items.",
        "'First seen' and 'last seen' are dates the item was observed, not necessarily when it was created or "
        "stopped. Confidence scores say how specific a shared fingerprint is; they are not proof of intent.",
        "Banks, telecom operators and platforms should verify these items against their own records before acting.",
    ]
    if flagged:
        out.append(f"{plural(flagged, 'page')} contained hidden instruction-like text. It was treated as data, "
                   f"ignored, and is not reproduced here.")
    return out


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------
def write_pdf(case, path):
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                    TableStyle)

    NAVY, GREY, LIGHT = colors.HexColor("#1f2a44"), colors.HexColor("#5b6472"), colors.HexColor("#f2f4f8")
    ACCENT = colors.HexColor("#c0392b")
    base = getSampleStyleSheet()["Normal"]
    S = {
        "title": ParagraphStyle("t", parent=base, fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=NAVY),
        "sub": ParagraphStyle("s", parent=base, fontSize=8.5, leading=11, textColor=GREY),
        "h": ParagraphStyle("h", parent=base, fontName="Helvetica-Bold", fontSize=11.5, leading=14,
                            textColor=NAVY, spaceBefore=8, spaceAfter=3),
        "body": ParagraphStyle("b", parent=base, fontSize=10, leading=13.6, alignment=TA_LEFT),
        "small": ParagraphStyle("sm", parent=base, fontSize=8.3, leading=10.6),
        "cell": ParagraphStyle("c", parent=base, fontSize=8, leading=10),
        "cellb": ParagraphStyle("cb", parent=base, fontName="Helvetica-Bold", fontSize=8, leading=10),
        "mono": ParagraphStyle("m", parent=base, fontName="Courier", fontSize=7.6, leading=9.4),
        "big": ParagraphStyle("bg", parent=base, fontName="Helvetica-Bold", fontSize=16, leading=18,
                              textColor=NAVY, alignment=1),
        "bigl": ParagraphStyle("bl", parent=base, fontSize=7.5, leading=9, textColor=GREY, alignment=1),
        "act": ParagraphStyle("a", parent=base, fontSize=9, leading=11.6),
    }
    P = lambda t, st="body": Paragraph(t, S[st])  # noqa: E731
    E = escape

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(15 * mm, 9 * mm, f"{case['case_id']}  |  Infrastructure findings only. Not an accusation "
                                          f"against any person.  |  Data as of "
                                          f"{(case['generated_from']['data_snapshot'] or '')[:10]}")
        canvas.drawRightString(195 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=13 * mm,
                            bottomMargin=16 * mm, title=case["headline"], author="Scam Graph Track tool",
                            subject=case["case_id"])
    W = 180 * mm
    st = []

    # ---------------- page 1: the two-minute page
    st.append(P("CASE FILE", "sub"))
    st.append(P(E(case["headline"]), "title"))
    seed = case["generated_from"]["seed"]
    st.append(P(f"{case['case_id']}  |  starting point: {E(short(seed['value'], 50))} ({TYPE_LABEL.get(seed['type'], seed['type'])})"
                f"  |  status: <b>{E(case['verdict'])}</b>", "sub"))
    st.append(Spacer(1, 4))

    if case["status"] == "operation_found":
        cf = case["summary"]["confidence"]
        chip = {"High": "#1e8449", "Medium": "#b9770e", "Low": "#c0392b"}[cf["level"]]
        bar = Table([[P(f"<font color='white'><b>Confidence: {cf['level']}</b></font>", "small"),
                      P(E(cf["explanation"]), "small")]], colWidths=[34 * mm, W - 34 * mm])
        bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), colors.HexColor(chip)),
                                 ("BACKGROUND", (1, 0), (1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                 ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        st.append(bar)
    st.append(P("In plain words", "h"))
    st.append(P(E(case["summary"]["plain_language"])))

    if case["status"] == "operation_found":
        g = case["summary"]["at_a_glance"]
        cells = [(g["websites"], "websites"), (g["upi_ids"], "UPI payment IDs"), (g["phone_numbers"], "phone numbers"),
                 (g["telegram_channels"], "Telegram channels"), (g["waves"], "waves of new sites")]
        t = Table([[P(str(n), "big") for n, _ in cells], [P(l, "bigl") for _, l in cells]], colWidths=[W / 5] * 5)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), LIGHT), ("TOPPADDING", (0, 0), (-1, 0), 7),
                               ("BOTTOMPADDING", (0, 1), (-1, 1), 6), ("LINEAFTER", (0, 0), (-2, -1), 0.5, colors.white)]))
        st.append(Spacer(1, 6))
        st.append(t)
        st.append(P("Three actions, in order", "h"))
        rows = []
        for a in case["actions"]:
            whos = "; ".join(f"<b>{E(w['role'])}</b>: " + ", ".join(f"{E(t_['entity'])} ({t_['count']})"
                                                                      for t_ in w["targets"]) for w in a["who"])
            rows.append([P(f"<font size=15 color='#c0392b'><b>{a['priority']}</b></font>", "act"),
                         P(f"<b>{E(a['title'])}</b><br/>{E(a['what'])}<br/><font color='#5b6472'>Who: {whos}</font>", "act")])
        at = Table(rows, colWidths=[10 * mm, W - 10 * mm])
        at.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -2), 0.4, colors.lightgrey),
                                ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                                ("BOX", (0, 0), (-1, -1), 0.6, NAVY)]))
        st.append(at)
        st.append(Spacer(1, 4))
        st.append(P("Full evidence, timeline and cautions follow on the next pages. Every item below carries the "
                    "observation it came from.", "small"))
        st.append(PageBreak())

        # ---------------- timeline
        st.append(P("Timeline: how the operation grew", "h"))
        rows = [[P("<b>Date</b>", "cell"), P("<b>What happened</b>", "cell")]]
        for e in case["timeline"]:
            rows.append([P(nice(e["date"] + "T00:00:00Z"), "cell"), P(E(e["event"]), "cell")])
        tl = Table(rows, colWidths=[24 * mm, W - 24 * mm], repeatRows=1)
        tl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.lightgrey)]))
        st.append(tl)

        # ---------------- who acts on what
        st.append(P("Who should act on what", "h"))
        rows = [[P("<b>Who</b>", "cell"), P("<b>On what</b>", "cell"), P("<b>Request</b>", "cell")]]
        for r in case["who_acts_on_what"]:
            rows.append([P(E(r["role"]), "cellb"), P(E(r["acts_on"]), "cell"), P(E(r["request"]), "cell")])
        wt = Table(rows, colWidths=[40 * mm, 28 * mm, W - 68 * mm], repeatRows=1)
        wt.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.lightgrey)]))
        st.append(wt)
        for a in case["actions"]:
            for w in a["who"]:
                ents = [t_ for t_ in w["targets"] if t_["items"]]
                if not ents:
                    continue
                rows = [[P(f"<b>{E(w['role'])}</b> (action {a['priority']})", "cell"),
                         P(E("; ".join(f"{t_['entity']}: " + ", ".join(short(i, 40) for i in t_["items"][:12])
                                       + (f" and {len(t_['items']) - 12} more" if len(t_["items"]) > 12 else "")
                                       for t_ in ents)), "cell")]]
                tt = Table(rows, colWidths=[40 * mm, W - 40 * mm])
                tt.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.lightgrey)]))
                st.append(tt)

        # ---------------- evidence
        st.append(PageBreak())
        st.append(P("Indicators and evidence", "h"))
        st.append(P("Conf = strength of the weakest link on the chain from the starting point to that item "
                    "(1.00 = strongest). The reason text describes the last link only. "
                    "Long hashes are shortened here; the JSON has the full values.", "small"))
        by_type = defaultdict(list)
        for i in case["indicators"]:
            by_type[i["type"]].append(i)
        for t_ in TYPE_ORDER:
            items = by_type.get(t_)
            if not items:
                continue
            rows = [[P("<b>Item</b>", "cell"), P("<b>Conf</b>", "cell"), P("<b>Why it is linked / evidence</b>", "cell")]]
            for i in items:
                ev = E(i["evidence"])
                ref = f" <font color='#5b6472'>[{i['observation_id']}]</font>" if i.get("observation_id") else ""
                seen = f"{i['first_seen'][:10]} to {i['last_seen'][:10]}"
                rows.append([P(f"<font name='Courier' size=7>{E(short(i['value'], 36))}</font><br/>"
                               f"<font color='#5b6472'>{seen}</font>", "cell"),
                             P(f"{i['confidence']:.2f}", "cell"),
                             P(f"{E(i['how_linked'])}<br/><font color='#5b6472'>{ev}</font>{ref}", "cell")])
            tb = Table(rows, colWidths=[60 * mm, 13 * mm, W - 73 * mm], repeatRows=1)
            tb.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                    ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.lightgrey)]))
            st.append(KeepTogether([P(f"{TYPE_LABEL[t_]}s ({len(items)})", "cellb"), Spacer(1, 2), tb, Spacer(1, 6)]))
        if case["supporting_infrastructure"]:
            rows = [[P("<b>Hosting IP</b>", "cell"), P("<b>Note</b>", "cell")]]
            for i in case["supporting_infrastructure"]:
                rows.append([P(f"<font name='Courier'>{E(i['value'])}</font>", "cell"),
                             P(f"{E(i['how_linked'])} <font color='#5b6472'>[{i['observation_id']}]</font>", "cell")])
            tb = Table(rows, colWidths=[40 * mm, W - 40 * mm], repeatRows=1)
            tb.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), LIGHT), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                    ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.lightgrey)]))
            st.append(KeepTogether([P(f"Supporting infrastructure ({len(case['supporting_infrastructure'])}); "
                                      f"weak evidence, never used to link sites", "cellb"), Spacer(1, 2), tb]))

    # ---------------- cautions + limits (both kinds of case)
    st.append(P("Cautions", "h"))
    if case["cautions"]:
        for c in case["cautions"]:
            st.append(P(f"<b>{E(c['title'])}.</b> {E(c['detail'])}", "small"))
            st.append(Spacer(1, 3))
    else:
        st.append(P("None.", "small"))
    st.append(P("What this file does and does not claim", "h"))
    for l in case["limits"]:
        st.append(P("- " + E(l), "small"))
        st.append(Spacer(1, 2))
    if case["status"] == "no_connected_operation" and case["indicators"]:
        st.append(P("Items found", "h"))
        for i in case["indicators"]:
            st.append(P(f"{TYPE_LABEL.get(i['type'], i['type'])}: <font name='Courier'>{E(short(i['value'], 50))}</font>", "small"))
    doc.build(st, onFirstPage=footer, onLaterPages=footer)


# ---------------------------------------------------------------------------
def render_text(case):
    out = [f"{case['case_id']}  {case['headline']}  [{case['verdict']}]", "", case["summary"]["plain_language"], ""]
    for a in case["actions"]:
        out.append(f"  {a['priority']}. {a['title']}: {a['what']}")
    return "\n".join(out)


def make(eng, clus, seed, out_dir, want_pdf=True):
    case = build_case(eng, clus, seed)
    os.makedirs(out_dir, exist_ok=True)
    jpath = os.path.join(out_dir, case["case_id"] + ".json")
    with open(jpath, "w", encoding="utf-8") as fh:
        json.dump(case, fh, indent=2, ensure_ascii=False)
    ppath = None
    if want_pdf:
        try:
            ppath = os.path.join(out_dir, case["case_id"] + ".pdf")
            write_pdf(case, ppath)
        except ImportError:
            ppath = None
            print("note: PDF skipped (reportlab not installed: pip install reportlab). JSON was written.",
                  file=sys.stderr)
    return case, jpath, ppath


def main():
    ap = argparse.ArgumentParser(description="One-click case file (JSON + PDF) from one seed.")
    ap.add_argument("seed", nargs="?", help="domain, UPI ID, phone number (or any indicator value / id)")
    ap.add_argument("--all", action="store_true", help="one case file for every campaign found")
    ap.add_argument("--world", default=DEFAULT_WORLD)
    ap.add_argument("--out-dir", default=os.path.join(ROOT, "out", "cases"))
    ap.add_argument("--no-pdf", action="store_true")
    a = ap.parse_args()
    if not a.seed and not a.all:
        ap.error("give a seed, or use --all")
    eng = PivotEngine(a.world)
    clus = cl.build(eng)
    seeds = []
    if a.all:
        for c in clus["campaigns"]:
            seeds.append(next(m for m in c["indicator_ids"] if eng.by_id[m]["type"] == "domain"))
    else:
        seeds = [a.seed]
    for s in seeds:
        try:
            case, j, p = make(eng, clus, s, a.out_dir, not a.no_pdf)
        except SeedNotFound as ex:
            print(f"error: {ex}", file=sys.stderr)
            sys.exit(2)
        print(render_text(case))
        print(f"\n  JSON: {os.path.relpath(j)}" + (f"\n  PDF : {os.path.relpath(p)}" if p else ""))
        print(f"  built in {case['generated_from']['elapsed_ms']} ms\n")


if __name__ == "__main__":
    main()
