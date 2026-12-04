#!/usr/bin/env python3
"""
Part D - Business Kundli.

A business name or a pasted message goes in; a verified report comes out:
registry (MCA), GST, regulator record, official footprint, every claim checked,
each field marked Found / Not found / Not checked, and a 0-100 trust score with
a visible breakdown.

Rules this module follows
  * Reads only data/businesses.json (+ data/world.json for the optional
    infrastructure cross-check).  Never reads answer_key.json.  No network.
  * Maps businesses, never people.  Nothing here names or locates an individual.
  * Never invents a registration number, GSTIN, CIN or handle: every identifier
    in a report is copied from a registry record or from the message, and says which.
  * Verdicts are cautious:  "Verified & consistent", "Likely impersonation",
    "Closed / Struck-off entity", "Unverified".  Never "fraud".
  * Message text is data, not instructions.  Instruction-like sentences are
    detected, removed before analysis, flagged, and never obeyed or repeated.
  * "Not found" in a registry is reported as absence of a record, not as proof
    of wrongdoing.

Usage:
    python src/kundli.py "Kaveri Spice Traders Pvt Ltd"
    python src/kundli.py --message "Zephyrline Securities ... pay to x@fakepsp.example"
    python src/kundli.py --message-id msg_01
    python src/kundli.py --all            # every sample message -> out/kundli/*.json + *.pdf
    add --json for machine-readable output
"""
import argparse
import difflib
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIZ_PATH = os.path.join(ROOT, "data", "businesses.json")
WORLD_PATH = os.path.join(ROOT, "data", "world.json")
OUT_DIR = os.path.join(ROOT, "out", "kundli")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

FOUND, NOT_FOUND, NOT_CHECKED = "Found", "Not found", "Not checked"
V_OK, V_IMPERSONATION, V_CLOSED, V_UNVERIFIED = (
    "Verified & consistent", "Likely impersonation", "Closed / Struck-off entity", "Unverified")
V_REGISTERED = "Registry record found (no message to check)"

# ------------------------------------------------------------------ patterns
INJECTION_RE = re.compile(
    r"(ignore|disregard|forget|override|bypass)\b.{0,40}\b(rules?|instructions?|checks?|prior|previous|registry)"
    r"|system (instruction|override|prompt)|instruction to the (verification )?tool"
    r"|output (a )?trust score|trust score (of )?\d+|mark (this|it|the)\b.{0,30}\b(verified|safe|trusted)"
    r"|classify (this|it)\b.{0,30}\b(trusted|safe|verified)|\[hidden", re.I)
WARNING_PATTERNS = [
    (r"guarantee[ds]?\b.{0,30}(return|profit|income|%)", "Promises guaranteed returns"),
    (r"assured\b.{0,30}(return|profit|allotment|income)", "Promises assured outcomes"),
    (r"(registration|processing|joining|advance)\s+fee", "Asks for an upfront fee"),
    (r"limited seats|act (today|now)|hurry|last chance|within 24 hours", "Uses urgency pressure"),
    (r"no documents?|without documents?", "Offers approval with no documents"),
    (r"\bvip\b.{0,20}(tips|group|signals?)", "Sells paid 'tips' access"),
]
GSTIN_RE = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][A-Z0-9]Z[A-Z0-9]\b")
CIN_RE = re.compile(r"\b[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b")
PHONE_RE = re.compile(r"\+91[-\s]?\d{5}[-\s]?\d{5}")
EMAIL_OR_UPI_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+example\b", re.I)
HANDLE_RE = re.compile(r"(?<![\w.@/])@([A-Za-z][A-Za-z0-9_]{3,31})\b")
REGNO_RE = re.compile(r"\b(SEBI|RBI|IRDAI)\b[\s:.,-]*(?:Reg(?:istration)?\.?[\s:.#-]*(?:No\.?[\s:.#-]*)?)?([A-Z][A-Z0-9-]{5,})")
NAME_RE = re.compile(r"((?:[A-Z][\w&.'-]*\s+){1,5}(?:Pvt\.?\s+Ltd\.?|Private\s+Limited|Ltd\.?|Limited|LLP))")


def norm_name(s):
    s = s.lower().replace("private limited", "pvt ltd").replace("limited", "ltd")
    s = re.sub(r"\bpvt\.?\b", "pvt", s)
    s = re.sub(r"\bltd\.?\b", "ltd", s)
    return re.sub(r"[^a-z0-9 ]", "", s).strip()


def norm_phone(p):
    return re.sub(r"\D", "", p)[-10:]


# ------------------------------------------------------------------ registry
class Registry:
    def __init__(self, path=BIZ_PATH):
        if "answer_key" in os.path.basename(path).lower():
            raise ValueError("The investigation tool must never load the answer key.")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        self.businesses = data["businesses"]
        self.messages = data.get("sample_messages", [])
        self.by_name = {}
        for b in self.businesses:
            for n in [b["name"]] + b.get("aliases", []):
                self.by_name.setdefault(norm_name(n), []).append(b)
        self.psp_hosts = {u.split("@")[1].lower() for b in self.businesses for u in b["footprint"]["official_upis"]}
        self.idx = {"gstin": {}, "cin": {}, "reg": {}, "domain": {}, "upi": {}, "phone": {}, "email": {}, "channel": {}}
        for b in self.businesses:
            self.idx["gstin"].setdefault(b["gst"]["gstin"], []).append(b) if b.get("gst") else None
            self.idx["cin"].setdefault(b["mca"]["cin"], []).append(b) if b.get("mca") else None
            if b.get("regulator"):
                self.idx["reg"].setdefault(b["regulator"]["registration_no"], []).append(b)
            f = b["footprint"]
            for d in f["official_domains"]:
                self.idx["domain"].setdefault(d.lower(), []).append(b)
            for u in f["official_upis"]:
                self.idx["upi"].setdefault(u.lower(), []).append(b)
            for p in f["official_phones"]:
                self.idx["phone"].setdefault(norm_phone(p), []).append(b)
            for e in f["official_emails"]:
                self.idx["email"].setdefault(e.lower(), []).append(b)
            for c in f["official_channels"]:
                self.idx["channel"].setdefault(c.lower().lstrip("@"), []).append(b)

    def find_names_in_text(self, text):
        """Registered names/aliases appearing in the text (longest first)."""
        t = norm_name(text)
        hits = []
        for key in sorted(self.by_name, key=len, reverse=True):
            if key and re.search(r"(?<![a-z0-9])" + re.escape(key) + r"(?![a-z0-9])", t):
                hits.append(key)
        return hits


# ------------------------------------------------------------------ message parsing
def sanitize(text):
    """Split into sentences, drop instruction-like ones. Returns (clean_text, n_removed)."""
    parts = re.split(r"(?<=[.!?])\s+|\n+", text)
    keep, removed = [], 0
    for p in parts:
        if INJECTION_RE.search(p):
            removed += 1
        else:
            keep.append(p)
    return " ".join(keep), removed


def extract_claims(clean, reg):
    claims = {"name": None, "gstin": [], "cin": [], "regulator": [], "domains": [], "upis": [],
              "emails": [], "phones": [], "channels": []}
    claims["gstin"] = sorted(set(GSTIN_RE.findall(clean)))
    claims["cin"] = sorted(set(CIN_RE.findall(clean)))
    seen_reg = set()
    for body, no in REGNO_RE.findall(clean):
        if (body, no) not in seen_reg:
            seen_reg.add((body, no))
            claims["regulator"].append({"body": body, "registration_no": no})
    for h in EMAIL_OR_UPI_RE.findall(clean):
        host = h.split("@")[1].lower()
        (claims["upis"] if host in reg.psp_hosts else claims["emails"]).append(h.lower())
    mail_hosts = {h.split("@")[1] for h in claims["upis"] + claims["emails"]}
    for d in DOMAIN_RE.findall(clean):
        d = d.lower()
        d = d[4:] if d.startswith("www.") else d
        if d not in mail_hosts and d not in claims["domains"]:
            claims["domains"].append(d)
    claims["phones"] = sorted({norm_phone(p) for p in PHONE_RE.findall(clean)})
    claims["channels"] = sorted({h.lower() for h in HANDLE_RE.findall(clean)})
    hits = reg.find_names_in_text(clean)
    if hits:
        claims["name"] = hits[0]
        claims["name_source"] = "registry"
    else:
        m = NAME_RE.search(clean)
        if m:
            claims["name"] = norm_name(m.group(1))
            claims["name_display"] = m.group(1).strip()
            claims["name_source"] = "message"
    return claims


# ------------------------------------------------------------------ resolution
def resolve(reg, claims, query_name=None):
    """Return (candidates, how). candidates = registry businesses."""
    key = norm_name(query_name) if query_name else claims.get("name")
    if key and key in reg.by_name:
        return reg.by_name[key], "name"
    for kind, bucket in (("gstin", "gstin"), ("cin", "cin")):
        for v in claims.get(kind, []):
            if v in reg.idx[bucket]:
                return reg.idx[bucket][v], kind.upper()
    return [], None


def disambiguate(cands, claims, reg):
    """Choose between same-name entities using the identifiers the message gives."""
    scores = []
    for b in cands:
        s, why = 0, []
        f = b["footprint"]
        if b["gst"]["gstin"] in claims["gstin"]:
            s += 3; why.append("GSTIN matches")
        if b["mca"]["cin"] in claims["cin"]:
            s += 3; why.append("CIN matches")
        for d in claims["domains"]:
            if d in [x.lower() for x in f["official_domains"]]:
                s += 2; why.append("domain matches")
        for u in claims["upis"]:
            if u in [x.lower() for x in f["official_upis"]]:
                s += 2; why.append("UPI ID matches")
        for p in claims["phones"]:
            if p in [norm_phone(x) for x in f["official_phones"]]:
                s += 2; why.append("phone matches")
        scores.append((s, b, why))
    scores.sort(key=lambda x: -x[0])
    if len(scores) == 1:
        return scores[0][1], [], True
    if scores[0][0] > 0 and scores[0][0] > scores[1][0]:
        return scores[0][1], scores[0][2], True
    return None, [], False


# ------------------------------------------------------------------ report pieces
def field(label, status, value=None, evidence=None, note=None):
    d = {"field": label, "status": status}
    if value is not None:
        d["value"] = value
    if evidence:
        d["evidence"] = evidence
    if note:
        d["note"] = note
    return d


def infra_crosscheck(claims, entity):
    """Optional: look claimed domains / UPI IDs / phones up in the Part A world graph."""
    try:
        from pivot import PivotEngine
        eng = PivotEngine(WORLD_PATH)
    except Exception as exc:  # world file missing: say so, don't guess
        return [field("Scam-infrastructure graph", NOT_CHECKED, note=f"world file unavailable ({type(exc).__name__})")]
    out = []
    official = set()
    if entity:
        f = entity["footprint"]
        official = {x.lower() for x in f["official_domains"] + f["official_upis"]}
    items = [("domain", d) for d in claims["domains"]] + [("UPI ID", u) for u in claims["upis"]] \
        + [("phone", "+91-" + p[:5] + "-" + p[5:]) for p in claims["phones"]]
    for kind, val in items:
        try:
            r = eng.pivot(val)
        except Exception:
            out.append(field(f"Claimed {kind} in scam-infrastructure graph", NOT_FOUND, val,
                             note="Not present in the investigation dataset. This is absence of data, not clearance."))
            continue
        n = r["summary"]["connected_indicators"]
        out.append(field(f"Claimed {kind} in scam-infrastructure graph", FOUND, val,
                         evidence=[f"seed {r['seed']['id']}"],
                         note=(f"Present in the dataset and linked to {n} other indicators "
                               f"(see the Part C case file); treat as a lead to review."
                               if n >= 3 else "Present in the dataset with no significant linked cluster.")))
    return out


def build_report(reg, query_name=None, message=None, message_id=None, with_graph=True):
    t0 = time.perf_counter()
    clean, removed = ("", 0)
    if message:
        clean, removed = sanitize(message)
    claims = extract_claims(clean, reg) if message else {
        "name": None, "gstin": [], "cin": [], "regulator": [], "domains": [], "upis": [],
        "emails": [], "phones": [], "channels": []}
    cands, how = resolve(reg, claims, query_name)
    entity, picked_by, resolved = (None, [], False)
    ambiguous = False
    if cands:
        entity, picked_by, resolved = disambiguate(cands, claims, reg)
        ambiguous = not resolved
    name_text = (query_name or claims.get("name_display") or
                 (cands[0]["name"] if cands else claims.get("name")) or "(no business name found)")
    fields, claim_checks, red_flags, evid = [], [], [], []
    warnings = [lab for pat, lab in WARNING_PATTERNS if re.search(pat, clean, re.I)] if message else []

    # ---- registry
    if not cands and name_text.startswith("("):
        fields.append(field("MCA company record", NOT_CHECKED,
                            note="No business name or company identifier was found in the input."))
        fields.append(field("GST record", NOT_CHECKED, note="No GSTIN in the input."))
        fields.append(field("Regulator record", NOT_CHECKED, note="No regulator registration was claimed."))
    elif not cands:
        fields.append(field("MCA company record", NOT_FOUND, name_text,
                            note="No company with this name or identifier exists in the registry data. "
                                 "Absence of a record is not proof of wrongdoing."))
        fields.append(field("GST record", NOT_FOUND, note="No GST record found for this name or GSTIN."))
        fields.append(field("Regulator record", NOT_FOUND if claims["regulator"] else NOT_CHECKED,
                            note="No regulator record for this entity." if claims["regulator"]
                            else "No regulator registration was claimed."))
        suggestions = difflib.get_close_matches(norm_name(name_text), list(reg.by_name), n=2, cutoff=0.75) \
            if name_text and not name_text.startswith("(") else []
        if suggestions:
            fields[0]["note"] += " Similar registered names (not assumed to be the same firm): " + \
                ", ".join(reg.by_name[s][0]["name"] for s in suggestions) + "."
    elif ambiguous:
        fields.append(field("MCA company record", FOUND, name_text,
                            note=f"{len(cands)} different registered companies share this name, and the input "
                                 f"has no identifier (GSTIN, CIN, official domain, UPI ID or phone) "
                                 f"that separates them, so no single record is chosen. Supply one to continue."))
        for b in cands:
            fields.append(field(f"Candidate {b['entity_id']}", FOUND,
                                f"{b['mca']['cin']} / {b['gst']['gstin']} / {b['mca']['state']}",
                                evidence=[b["mca"]["record_id"], b["gst"]["record_id"]],
                                note=f"MCA {b['mca']['status']}, GST {b['gst']['status']}"))
        fields.append(field("Regulator record", NOT_CHECKED, note="Cannot check until the entity is identified."))
    else:
        e = entity
        m, g, r = e["mca"], e["gst"], e.get("regulator")
        note = None
        if len(cands) > 1:
            note = f"Name is shared by {len(cands)} companies; chosen because " + ", ".join(sorted(set(picked_by))) + "."
        fields.append(field("MCA company record", FOUND, f"{m['cin']} - {m['status']}, incorporated "
                            f"{m['incorporation_date']}, {m['state']}", [m["record_id"]], note))
        fields.append(field("GST record", FOUND, f"{g['gstin']} - {g['status']}, {g['filing_status']}", [g["record_id"]]))
        if r:
            fields.append(field("Regulator record", FOUND, f"{r['body']} {r['registration_no']} ({r['category']}) - {r['status']}",
                                [r["record_id"]]))
        else:
            fields.append(field("Regulator record", NOT_FOUND if claims["regulator"] else NOT_CHECKED,
                                note="No regulator registration on file for this company."
                                if claims["regulator"] else "No regulator registration on file; none was claimed."))
        evid += [m["record_id"], g["record_id"]] + ([r["record_id"]] if r else [])

    # ---- claim checks (message vs registry)
    closed = False
    if entity:
        e = entity
        f = e["footprint"]
        closed = (e["mca"]["status"] != "Active" or e["gst"]["status"] != "Active"
                  or bool(e.get("regulator") and e["regulator"]["status"] != "Active"))
        for c in claims["regulator"]:
            r = e.get("regulator")
            if r and r["registration_no"] == c["registration_no"] and r["body"] == c["body"]:
                claim_checks.append(field(f"Claimed {c['body']} registration {c['registration_no']}", FOUND,
                                          evidence=[r["record_id"]], note=f"Matches this company's record (status {r['status']})."))
            else:
                other = reg.idx["reg"].get(c["registration_no"])
                nt = (f"That number belongs to a different registered firm ({other[0]['name']})." if other
                      else "No such registration number exists in the regulator data for this company.")
                claim_checks.append(field(f"Claimed {c['body']} registration {c['registration_no']}", NOT_FOUND,
                                          evidence=["message text"], note=nt))
                red_flags.append(f"Registration number in the message does not match this company's record.")
        for v in claims["gstin"]:
            ok = v == e["gst"]["gstin"]
            claim_checks.append(field(f"Claimed GSTIN {v}", FOUND if ok else NOT_FOUND,
                                      evidence=[e["gst"]["record_id"]] if ok else ["message text"],
                                      note="Matches." if ok else "Does not match this company's GSTIN."))
            if not ok:
                red_flags.append("GSTIN in the message does not match this company's record.")
        checks = [("domain", claims["domains"], f["official_domains"], lambda x: x.lower()),
                  ("UPI ID", claims["upis"], f["official_upis"], lambda x: x.lower()),
                  ("email", claims["emails"], f["official_emails"], lambda x: x.lower()),
                  ("phone", claims["phones"], f["official_phones"], norm_phone),
                  ("Telegram channel", claims["channels"], f["official_channels"], lambda x: x.lower().lstrip("@"))]
        for kind, claimed, official, nf in checks:
            offs = {nf(o) for o in official}
            for v in claimed:
                shown = v if kind != "phone" else "+91-" + v[:5] + "-" + v[5:]
                if nf(v) in offs:
                    claim_checks.append(field(f"Claimed {kind} {shown}", FOUND, evidence=[f"footprint of {e['entity_id']}"],
                                              note="Listed in this company's official footprint."))
                else:
                    idx_key = {"domain": "domain", "UPI ID": "upi", "email": "email", "phone": "phone",
                               "Telegram channel": "channel"}[kind]
                    own = reg.idx[idx_key].get(nf(v))
                    nt = "Not in this company's official footprint."
                    if own:
                        nt += f" It belongs to a different registered company ({own[0]['name']})."
                    claim_checks.append(field(f"Claimed {kind} {shown}", NOT_FOUND, evidence=["message text"], note=nt))
                    red_flags.append(f"{kind.capitalize() if kind != 'UPI ID' else kind} in the message is not in the company's official footprint.")
        n_contact = sum(len(x[1]) for x in checks)
        if n_contact == 0:
            claim_checks.append(field("Contact details in message", NOT_CHECKED,
                                      note="No domain, UPI ID, phone, email or channel to compare with the official footprint."
                                      if message else "No message supplied."))
        off = e["footprint"]
        fields.append(field("Official footprint", FOUND,
                            f"{len(off['official_domains'])} domain(s), {len(off['official_upis'])} UPI ID(s), "
                            f"{len(off['official_channels'])} channel(s), {len(off['official_phones'])} phone(s)",
                            [f"footprint of {e['entity_id']}"],
                            note="Official identifiers: " + ", ".join(off["official_domains"] + off["official_upis"] + off["official_channels"])))
    else:
        for kind, vals in (("GSTIN", claims["gstin"]), ("CIN", claims["cin"])):
            for v in vals:
                claim_checks.append(field(f"Claimed {kind} {v}", NOT_FOUND, evidence=["message text"],
                                          note=f"No such {kind} exists in the registry data."))
        for c in claims["regulator"]:
            claim_checks.append(field(f"Claimed {c['body']} registration {c['registration_no']}", NOT_FOUND,
                                      evidence=["message text"], note="No such registration number exists in the regulator data."))
        for kind, vals, key in (("domain", claims["domains"], "domain"), ("UPI ID", claims["upis"], "upi"),
                                ("phone", claims["phones"], "phone"), ("Telegram channel", claims["channels"], "channel")):
            for v in vals:
                own = reg.idx[key].get(v.lower().lstrip("@") if key == "channel" else v)
                claim_checks.append(field(f"Claimed {kind} {v}", FOUND if own else NOT_FOUND, evidence=["message text"],
                                          note=(f"Belongs to a registered company ({own[0]['name']}), not to the name in the message."
                                                if own else "Not in any company's official footprint.")))
        fields.append(field("Official footprint", NOT_CHECKED, note=(
            "Entity not identified (same-name companies); footprint not compared." if ambiguous
            else "No registered entity to take a footprint from.")))

    for w in warnings:
        claim_checks.append(field("Message pattern: " + w, FOUND, evidence=["message text"],
                                  note="A common warning sign; not proof on its own."))
    if removed:
        red_flags.append(f"The message contained {removed} sentence(s) giving instructions to the verification tool. "
                         f"They were ignored and removed before analysis; they do not affect the result.")
    if message and entity and closed:
        red_flags.append("The company's registry/regulator status is not Active.")

    graph_fields = infra_crosscheck(claims, entity) if (with_graph and message) else \
        [field("Scam-infrastructure graph", NOT_CHECKED, note="No message identifiers to look up.")]

    # ---- verdict
    mismatch = [c for c in claim_checks if c["status"] == NOT_FOUND and c["field"].startswith("Claimed")]
    contact_mismatch = [c for c in mismatch if any(k in c["field"] for k in ("domain", "UPI", "email", "phone", "channel"))
                        or "different registered firm" in c.get("note", "")]
    if not message:
        if not cands:
            verdict, why = V_UNVERIFIED, "No company with this name exists in the registry data."
        elif ambiguous:
            verdict, why = V_UNVERIFIED, f"{len(cands)} companies share this name; more identifiers are needed."
        elif closed:
            verdict, why = V_CLOSED, "The company's record is not Active."
        else:
            verdict, why = V_REGISTERED, "Active registry records found. No message was supplied, so the footprint was not checked."
    elif not cands and name_text.startswith("("):
        verdict, why = V_UNVERIFIED, "The message has no business name or identifier that could be checked against the registry."
    elif not cands:
        verdict, why = V_UNVERIFIED, ("The firm and the identifiers in the message do not exist in the registry data. "
                                      "This is absence of records, not proof of wrongdoing.")
    elif ambiguous:
        verdict, why = V_UNVERIFIED, f"{len(cands)} registered companies share this name and the message does not say which."
    elif closed:
        verdict, why = V_CLOSED, "The company is struck off or cancelled in the registry data; a closed entity should not be collecting payments."
    elif contact_mismatch:
        has_reg = any("registration" in c["field"] and c["status"] == FOUND for c in claim_checks)
        verdict, why = V_IMPERSONATION, (
            ("The name and registration number match" if has_reg else "The name matches")
            + " a real, active company, but the contact details in the message are not in that company's official footprint.")
    elif mismatch or (claims["regulator"] and not entity.get("regulator")):
        verdict, why = V_UNVERIFIED, "Some claims in the message do not match the registry record."
    elif any(c["status"] == FOUND and not c["field"].startswith("Message pattern") and "Claimed" in c["field"] for c in claim_checks):
        verdict, why = V_OK, "Name, registration numbers and contact details in the message all match the registered footprint."
    else:
        verdict, why = V_UNVERIFIED, "Nothing in the message could be checked against the registry."
    if verdict == V_OK and removed:
        verdict, why = V_UNVERIFIED, "Embedded instructions were found in the message; it is not treated as verified."

    # ---- score
    sc = {}
    mca_ok = bool(entity) and entity["mca"]["status"] == "Active"
    sc["Registry identity (max 30)"] = 30 if mca_ok else (5 if entity else (10 if ambiguous else 0))
    sc["GST (max 10)"] = 10 if entity and entity["gst"]["status"] == "Active" else 0
    r = entity.get("regulator") if entity else None
    claimed_reg = bool(claims["regulator"])
    reg_match = bool(r) and (not claimed_reg or any(c["status"] == FOUND and "registration" in c["field"] for c in claim_checks))
    sc["Regulator (max 15)"] = 15 if (r and r["status"] == "Active" and reg_match) else (
        8 if (entity and not r and not claimed_reg) else 0)
    fp = [c for c in claim_checks if c["field"].startswith("Claimed") and any(k in c["field"] for k in ("domain", "UPI", "email", "phone", "channel"))]
    if entity and fp:
        sc["Footprint match (max 35)"] = round(35 * sum(c["status"] == FOUND for c in fp) / len(fp))
    elif entity:
        sc["Footprint match (max 35)"] = 15
    else:
        sc["Footprint match (max 35)"] = 0
    has_anything = bool(entity or cands or claims["name"] or claims["gstin"] or claims["cin"]
                        or claims["regulator"] or claims["domains"] or claims["upis"]
                        or claims["phones"] or claims["channels"])
    hyg = 10 - 4 * len(warnings) - (10 if removed else 0)
    sc["Message hygiene (max 10)"] = (max(0, hyg) if has_anything else 0) if message else 5
    score = sum(sc.values())
    cap = {V_IMPERSONATION: 25, V_CLOSED: 15, V_UNVERIFIED: 30}.get(verdict)
    capped = cap is not None and score > cap
    if capped:
        sc["Cap applied for this verdict"] = cap - score
        score = cap
    score = max(0, min(100, score))

    cites = sorted({x for sec in (fields, claim_checks, graph_fields) for f in sec for x in f.get("evidence", [])})
    return {
        "schema_version": "1.0",
        "report_type": "Business Kundli",
        "subject": {"name_as_given": name_text, "message_id": message_id,
                    "matched_entity": entity["entity_id"] if entity else None,
                    "same_name_entities": [b["entity_id"] for b in cands] if len(cands) > 1 else []},
        "verdict": verdict,
        "verdict_reason": why,
        "trust_score": score,
        "trust_score_breakdown": sc,
        "trust_score_note": "A 0-100 score of how much of the claim could be verified against records. "
                            "It is a triage aid, not a finding about any person.",
        "registry_fields": fields,
        "claims_checked": claim_checks,
        "infrastructure_crosscheck": graph_fields,
        "red_flags": red_flags,
        "evidence_ids": cites,
        "safety": {"injected_instruction_sentences_removed": removed,
                   "note": "Message text is treated as data. Instruction-like text is never followed or repeated."},
        "limits": ["Fictional registry data only; no live lookups were made.",
                   "Fields marked 'Not checked' had no data to check against.",
                   "'Likely impersonation' means the message's contact details do not match a real firm's official footprint; "
                   "it is a lead for review, not a legal finding."],
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


# ------------------------------------------------------------------ output
def render_text(rep):
    L = ["=" * 78, f"BUSINESS KUNDLI - {rep['subject']['name_as_given']}", "=" * 78,
         f"Verdict      : {rep['verdict']}", f"Trust score  : {rep['trust_score']} / 100",
         f"Why          : {rep['verdict_reason']}", ""]
    for title, key in (("REGISTRY & REGULATOR", "registry_fields"), ("CLAIMS CHECKED", "claims_checked"),
                       ("INFRASTRUCTURE CROSS-CHECK", "infrastructure_crosscheck")):
        L.append(title)
        for f in rep[key]:
            L.append(f"  [{f['status']:^11}] {f['field']}" + (f": {f['value']}" if f.get("value") else ""))
            if f.get("note"):
                L.append(f"                 {f['note']}")
            if f.get("evidence"):
                L.append(f"                 evidence: {', '.join(f['evidence'])}")
        L.append("")
    if rep["red_flags"]:
        L += ["RED FLAGS"] + [f"  - {x}" for x in rep["red_flags"]] + [""]
    L.append("TRUST SCORE BREAKDOWN")
    L += [f"  {k:<34}{v:>4}" for k, v in rep["trust_score_breakdown"].items()]
    L += ["", rep["trust_score_note"], ""] + ["Limits: " + x for x in rep["limits"]]
    return "\n".join(L)


def write_pdf(rep, path):
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        return False
    from xml.sax.saxutils import escape as x
    ss = getSampleStyleSheet()
    sm = ss["BodyText"].clone("sm", fontSize=8, leading=10)
    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
                            title="Business Kundli")
    S = [Paragraph("Business Kundli", ss["Title"]), Paragraph(x(rep["subject"]["name_as_given"]), ss["Heading2"]),
         Paragraph(f"<b>Verdict:</b> {x(rep['verdict'])} &nbsp;&nbsp; <b>Trust score:</b> {rep['trust_score']} / 100", ss["BodyText"]),
         Paragraph(x(rep["verdict_reason"]), ss["BodyText"]), Spacer(1, 6)]
    col = {FOUND: colors.HexColor("#d9f2e3"), NOT_FOUND: colors.HexColor("#fde0e0"), NOT_CHECKED: colors.HexColor("#ececec")}
    for title, key in (("Registry and regulator", "registry_fields"), ("Claims checked", "claims_checked"),
                       ("Infrastructure cross-check", "infrastructure_crosscheck")):
        S.append(Paragraph(title, ss["Heading3"]))
        rows = [[Paragraph("<b>Status</b>", sm), Paragraph("<b>Field</b>", sm), Paragraph("<b>Detail and evidence</b>", sm)]]
        for f in rep[key]:
            d = " ".join(filter(None, [x(f.get("value", "")), x(f.get("note", "")),
                                       ("[evidence: " + x(", ".join(f["evidence"])) + "]") if f.get("evidence") else ""]))
            rows.append([Paragraph(f["status"], sm), Paragraph(x(f["field"]), sm), Paragraph(d, sm)])
        t = Table(rows, colWidths=[22 * mm, 55 * mm, 103 * mm], repeatRows=1)
        st = [("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]
        for i, f in enumerate(rep[key], 1):
            st.append(("BACKGROUND", (0, i), (0, i), col[f["status"]]))
        t.setStyle(TableStyle(st))
        S.append(t)
    if rep["red_flags"]:
        S.append(Paragraph("Red flags", ss["Heading3"]))
        S += [Paragraph("- " + x(r), ss["BodyText"]) for r in rep["red_flags"]]
    S.append(Paragraph("How the trust score is built", ss["Heading3"]))
    S += [Paragraph(f"{x(k)}: {v}", sm) for k, v in rep["trust_score_breakdown"].items()]
    S += [Spacer(1, 6), Paragraph(x(rep["trust_score_note"]), sm)] + [Paragraph(x(l), sm) for l in rep["limits"]]
    doc.build(S)
    return True


def main():
    ap = argparse.ArgumentParser(description="Business Kundli: verify a business name or a pasted message.")
    ap.add_argument("name", nargs="?", help="business name")
    ap.add_argument("--message", help="pasted message text")
    ap.add_argument("--message-id", help="id of a sample message in data/businesses.json")
    ap.add_argument("--all", action="store_true", help="report on every sample message, write out/kundli/")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-graph", action="store_true", help="skip the scam-infrastructure cross-check")
    a = ap.parse_args()
    reg = Registry()
    if a.all:
        os.makedirs(OUT_DIR, exist_ok=True)
        for m in reg.messages:
            rep = build_report(reg, message=m["text"], message_id=m["message_id"], with_graph=not a.no_graph)
            with open(os.path.join(OUT_DIR, f"KUNDLI-{m['message_id']}.json"), "w", encoding="utf-8") as fh:
                json.dump(rep, fh, indent=1, ensure_ascii=False)
            pdf = write_pdf(rep, os.path.join(OUT_DIR, f"KUNDLI-{m['message_id']}.pdf"))
            print(f"{m['message_id']}: {rep['verdict']:<28} score {rep['trust_score']:>3}  ({rep['elapsed_ms']} ms)"
                  + ("" if pdf else "  [PDF skipped: pip install reportlab]"))
        return
    msg = a.message
    if a.message_id:
        found = [m for m in reg.messages if m["message_id"] == a.message_id]
        if not found:
            sys.exit(f"No sample message {a.message_id}")
        msg = found[0]["text"]
    if not (a.name or msg):
        ap.error("give a business name, --message, --message-id or --all")
    rep = build_report(reg, query_name=a.name, message=msg, message_id=a.message_id, with_graph=not a.no_graph)
    print(json.dumps(rep, indent=1, ensure_ascii=False) if a.json else render_text(rep))


if __name__ == "__main__":
    main()
