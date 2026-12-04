#!/usr/bin/env python3
"""
Bonus - Take in new data without rebuilding.

New sightings arrive as small JSON "feed" files.  They are checked, then merged
on top of data/world.json when the engine loads (PivotEngine(feeds=...)).
data/world.json is never rewritten and the world generator is never re-run.

Feed format (indicators and observations refer to each other by VALUE):
  {
    "feed_name": "sightings-2026-08-02",
    "indicators":   [{"type": "domain", "value": "x.example", "first_seen": "...", "metadata": {...}}],
    "observations": [{"source": "x.example", "target": "UA-9100101-1",
                      "relation": "uses_tracking_id", "observed_at": "...",
                      "evidence": "Page source of x.example contains analytics tag UA-9100101-1."}]
  }

Every record is checked against the investigator's code before it is accepted:
  * stays inside the fictional world: .example domains, documentation IP ranges,
    +91-00000-xxxxx numbers, UPI IDs ending .example  (no live-internet values)
  * infrastructure only: records carrying person-like fields are rejected
  * every observation needs evidence text, a known relation and sensible endpoint types
  * page text is data: instruction-like text is flagged and never acted on

Usage:
  python src/ingest.py data/feeds_demo/new_sightings.json            # preview only
  python src/ingest.py data/feeds_demo/new_sightings.json --commit   # keep it in data/feeds/
  python src/ingest.py --list                                        # feeds currently loaded
"""
import argparse
import copy
import glob
import json
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
FEEDS_DIR = os.path.join(ROOT, "data", "feeds")

DOC_IP = ("192.0.2.", "198.51.100.", "203.0.113.")
PERSON_KEYS = {"owner", "owner_name", "person", "registrant", "registrant_name", "name", "full_name", "address",
               "home_address", "email", "aadhaar", "pan", "dob", "victim", "suspect", "location", "gps"}
FORMAT = {
    "domain": re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.example$"),
    "phone": re.compile(r"^\+91-00000-\d{5}$"),
    "upi_id": re.compile(r"^[a-z0-9._-]+@[a-z0-9-]+\.example$"),
    "telegram_channel": re.compile(r"^@[A-Za-z0-9_]{4,32}$"),
    "tracking_id": re.compile(r"^UA-\d{7}-\d$"),
    "ssl_cert_hash": re.compile(r"^[0-9a-f]{64}$"),
    "js_lib_hash": re.compile(r"^[0-9a-f]{64}$"),
    "phishing_kit_hash": re.compile(r"^[0-9a-f]{64}$"),
    "favicon_hash": re.compile(r"^[0-9a-f]{32}$"),
}
RELATION_TYPES = {  # relation -> (source type, target type)
    "resolves_to": ("domain", "ip"), "uses_ssl_cert": ("domain", "ssl_cert_hash"),
    "uses_tracking_id": ("domain", "tracking_id"), "collects_payment_via_upi": ("domain", "upi_id"),
    "lists_phone": ("domain", "phone"), "promotes_channel": ("domain", "telegram_channel"),
    "uses_favicon": ("domain", "favicon_hash"), "loads_js_lib": ("domain", "js_lib_hash"),
    "uses_phishing_kit": ("domain", "phishing_kit_hash"),
}
INJECT_RE = re.compile(r"(ignore|disregard|forget|override|bypass)\b.{0,40}\b(rules?|instructions?|checks?|prior|previous|registry)"
                       r"|mark (this|it|the)\b.{0,30}\b(verified|safe|trusted)|trust score", re.I)
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _check_value(t, v):
    if not isinstance(v, str) or not v:
        return "value is empty"
    if t == "ip":
        ok = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", v) and v.startswith(DOC_IP)
        return None if ok else "IP is outside the documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x); live-internet values are not allowed"
    pat = FORMAT.get(t)
    if pat is None:
        return f"unknown indicator type '{t}'"
    if not pat.match(v):
        hint = {"domain": "must be a .example domain", "phone": "must look like +91-00000-NNNNN",
                "upi_id": "must end in .example", "telegram_channel": "must look like @channel_name",
                "tracking_id": "must look like UA-1234567-1"}.get(t, "wrong format for this type")
        return f"{t} value rejected: {hint}"
    return None


def _norm(t, v):
    return v.lower() if t in ("domain", "upi_id") else v


def validate_feed(feed, world):
    """Returns (indicators, observations, rejected, flagged). Pure function: does not change `world`."""
    meta_types = set(world["world_meta"]["indicator_types"])
    meta_rels = set(world["world_meta"]["relations"])
    known = {(i["type"], _norm(i["type"], i["value"])) for i in world["indicators"]}
    known_by_value = {_norm(i["type"], i["value"]): i["type"] for i in world["indicators"]}
    rejected, flagged, inds, obs = [], [], [], []
    feed_vals = {}
    for n, r in enumerate(feed.get("indicators", []), 1):
        tag = f"indicator #{n}"
        t, v = r.get("type"), r.get("value")
        if t not in meta_types:
            rejected.append((tag, f"unknown type '{t}'")); continue
        bad = _check_value(t, v)
        if bad:
            rejected.append((f"{tag} ({v})", bad)); continue
        md = r.get("metadata") or {}
        pk = sorted(k for k in md if k.lower() in PERSON_KEYS)
        if pk:
            rejected.append((f"{tag} ({v})", f"carries person-like field(s) {pk}; this tool maps infrastructure, never people")); continue
        for ts in ("first_seen", "last_seen"):
            if ts in r and not TS_RE.match(str(r[ts])):
                rejected.append((f"{tag} ({v})", f"{ts} must look like 2026-08-02T10:00:00Z")); break
        else:
            pt = md.get("page_text")
            if pt and INJECT_RE.search(pt):
                flagged.append((f"{tag} ({v})", "page text contains instruction-like wording; kept as data, never acted on"))
            key = _norm(t, v)
            if key in known_by_value and known_by_value[key] != t:
                rejected.append((f"{tag} ({v})", "value already exists in the world with a different type")); continue
            feed_vals[key] = t
            if (t, key) not in known:
                inds.append({"type": t, "value": v, "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"),
                             "metadata": md})
    types_by_value = dict(known_by_value)
    types_by_value.update(feed_vals)
    for n, o in enumerate(feed.get("observations", []), 1):
        tag = f"observation #{n}"
        rel = o.get("relation")
        if rel not in meta_rels or rel not in RELATION_TYPES:
            rejected.append((tag, f"unknown relation '{rel}'")); continue
        ev = o.get("evidence")
        if not isinstance(ev, str) or len(ev.strip()) < 15:
            rejected.append((tag, "no evidence text; every claim needs evidence")); continue
        if not TS_RE.match(str(o.get("observed_at", ""))):
            rejected.append((tag, "observed_at must look like 2026-08-02T10:00:00Z")); continue
        s, t_ = str(o.get("source", "")), str(o.get("target", ""))
        st, tt = RELATION_TYPES[rel]
        sk, tk = _norm(st, s), _norm(tt, t_)
        if types_by_value.get(sk) != st or types_by_value.get(tk) != tt:
            rejected.append((tag, f"'{rel}' needs a {st} source and a {tt} target that exist in the world or in this feed "
                                  f"(or one of them was rejected)")); continue
        obs.append({"source": s, "target": t_, "relation": rel, "observed_at": o["observed_at"], "evidence": ev.strip()})
    return inds, obs, rejected, flagged


def merge_feeds(world, feed_paths):
    """Return a NEW world dict with every valid record from the feeds added. Deterministic ids ind_x0001 / obs_x00001."""
    w = copy.deepcopy(world)
    by_val = {(i["type"], _norm(i["type"], i["value"])): i["id"] for i in w["indicators"]}
    n_i = n_o = 0
    seen_obs = {(o["source_id"], o["target_id"], o["relation"]) for o in w["observations"]}
    log = []
    for p in sorted(feed_paths):
        with open(p, encoding="utf-8") as fh:
            feed = json.load(fh)
        inds, obs, rejected, flagged = validate_feed(feed, w)
        added_i = added_o = 0
        for r in inds:
            n_i += 1
            iid = f"ind_x{n_i:04d}"
            t = r["type"]
            w["indicators"].append({"id": iid, "type": t, "value": r["value"],
                                    "first_seen": r["first_seen"] or "", "last_seen": r["last_seen"] or "",
                                    "metadata": r["metadata"], "source_feed": feed.get("feed_name", os.path.basename(p))})
            by_val[(t, _norm(t, r["value"]))] = iid
            added_i += 1
        types = {i["id"]: i["type"] for i in w["indicators"]}
        val_to_id = {k[1]: v for k, v in by_val.items()}
        by_id = {i["id"]: i for i in w["indicators"]}
        for o in obs:
            st, tt = RELATION_TYPES[o["relation"]]
            sid, tid = val_to_id[_norm(st, o["source"])], val_to_id[_norm(tt, o["target"])]
            if (sid, tid, o["relation"]) in seen_obs:
                continue
            seen_obs.add((sid, tid, o["relation"]))
            n_o += 1
            w["observations"].append({"id": f"obs_x{n_o:05d}", "source_id": sid, "target_id": tid, "relation": o["relation"],
                                      "observed_at": o["observed_at"], "evidence": o["evidence"],
                                      "source_feed": feed.get("feed_name", os.path.basename(p))})
            added_o += 1
            for k in (sid, tid):  # fill missing first/last seen from the observation, never overwrite
                ind = by_id[k]
                if not ind.get("first_seen"):
                    ind["first_seen"] = o["observed_at"]
                if not ind.get("last_seen"):
                    ind["last_seen"] = o["observed_at"]
        for i in w["indicators"]:
            if i["id"].startswith("ind_x"):
                i["first_seen"] = i["first_seen"] or w["world_meta"].get("snapshot_at", "")
                i["last_seen"] = i["last_seen"] or i["first_seen"]
        log.append({"file": os.path.basename(p), "feed_name": feed.get("feed_name"), "indicators_added": added_i,
                    "observations_added": added_o, "rejected": len(rejected), "flagged": len(flagged)})
    w["world_meta"]["feeds"] = log
    w["world_meta"]["counts"] = {"indicators": len(w["indicators"]), "observations": len(w["observations"])}
    return w, log


def feed_files():
    return sorted(glob.glob(os.path.join(FEEDS_DIR, "*.json")))


def main():
    from pivot import DEFAULT_WORLD, PivotEngine  # lazy: pivot imports this module too
    import cluster as cl
    ap = argparse.ArgumentParser(description="Validate a feed of new sightings and show what it changes.")
    ap.add_argument("feed", nargs="?", help="path to a feed JSON file")
    ap.add_argument("--commit", action="store_true", help="keep the feed in data/feeds/ so every tool loads it")
    ap.add_argument("--list", action="store_true", help="list feeds currently loaded from data/feeds/")
    ap.add_argument("--world", default=DEFAULT_WORLD)
    a = ap.parse_args()
    if a.list or not a.feed:
        fs = feed_files()
        print(f"{len(fs)} committed feed(s) in data/feeds/" + (":" if fs else "."))
        for f in fs:
            print("  -", os.path.relpath(f, ROOT))
        return
    with open(a.world, encoding="utf-8") as fh:
        world = json.load(fh)
    base_feeds = feed_files()
    base_world, _ = merge_feeds(world, base_feeds)
    with open(a.feed, encoding="utf-8") as fh:
        feed = json.load(fh)
    inds, obs, rejected, flagged = validate_feed(feed, base_world)
    print(f"Feed: {feed.get('feed_name', os.path.basename(a.feed))}")
    print(f"  accepted: {len(inds)} new indicator(s), {len(obs)} observation(s)")
    for what, why in rejected:
        print(f"  REJECTED  {what}: {why}")
    for what, why in flagged:
        print(f"  FLAGGED   {what}: {why}")
    tmp_feeds = base_feeds + [os.path.abspath(a.feed)]
    before = cl.build(PivotEngine(a.world, feeds=base_feeds))
    eng_after = PivotEngine(a.world, feeds=tmp_feeds)
    after = cl.build(eng_after)
    names = {c["cluster_id"]: c["name"] for c in after["campaigns"]}
    new_ids = [i for i in eng_after.by_id if i.startswith("ind_x") and eng_after.by_id[i].get("source_feed") ==
               feed.get("feed_name", os.path.basename(a.feed))]
    print(f"\nWhat changes (no world rebuild; {eng_after.n_indicators} indicators now, {eng_after.n_observations} observations):")
    for i in new_ids:
        ind = eng_after.by_id[i]
        cid = after["assignments"].get(i)
        where = f"joins campaign '{names[cid]}'" if cid else "stays outside every campaign (" + \
            after["unassigned_reasons"].get(i, "no strong link").split(";")[0] + ")"
        print(f"  {ind['type']:<17} {ind['value'][:44]:<44} {where}")
    print(f"\nCampaigns: {before['summary']['campaigns']} before, {after['summary']['campaigns']} after.")
    if a.commit:
        os.makedirs(FEEDS_DIR, exist_ok=True)
        dest = os.path.join(FEEDS_DIR, os.path.basename(a.feed))
        shutil.copyfile(a.feed, dest)
        print(f"Committed to {os.path.relpath(dest, ROOT)}. Use --feeds with pivot.py, or PivotEngine(feeds=ingest.feed_files()).")
    else:
        print("Preview only. Add --commit to keep it.")


if __name__ == "__main__":
    main()
