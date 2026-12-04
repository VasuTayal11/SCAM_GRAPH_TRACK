#!/usr/bin/env python3
"""
Part B - Unmask the campaigns.

Groups every indicator into a campaign and writes a profile for each one.
It reads only data/world.json (never the answer key; scoring lives in
eval/score_bcubed.py).

How it works
  1. Link: only STRONG fingerprints (tracking ID, UPI, phone, TLS cert, Telegram
     channel, favicon) join indicators, using the same specificity-scaled
     confidence as the pivot engine.  Fingerprints that are shared too widely or
     score below --min-conf are ignored.
  2. Group: connected groups with at least --min-domains domains are campaigns.
     Everything else is "unassigned" (standalone sites, shared infrastructure).
  3. Place weak clues (IP / phishing kit / JS library) with a campaign ONLY if
     every domain using them belongs to that one campaign, they are not shared
     by a crowd, and their hosting history has no long gap.  Otherwise they stay
     unassigned and the reason is recorded.  This is what stops shared hosting,
     the shared phishing kit, the common JS library and the reassigned IP from
     fooling the result.
  4. Profile: waves (by first-seen gaps), bridge fingerprints that connect the
     waves, key fingerprints, infrastructure, and shared-infrastructure
     warnings (including tooling overlap with other campaigns).

Page text is untrusted and is never used; only counts of flagged pages appear.

Usage:
    python src/cluster.py
    python src/cluster.py --json --out out/campaigns.json
"""
import argparse
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pivot import DEFAULT_WORLD, NOUN, STRONG_BASE, WEAK_TYPES, PivotEngine, spec_factor  # noqa: E402

FMT = "%Y-%m-%dT%H:%M:%SZ"
STRONG_TYPES = {"tracking_id", "upi_id", "phone", "ssl_cert_hash", "favicon_hash", "telegram_channel"}


def parse(t):
    return datetime.strptime(t, FMT)


def build(eng, min_conf=0.6, hub_limit=8, min_domains=3, wave_gap_days=20, naive=False):
    """Cluster the world. naive=True links on EVERY relation with no safeguards
    (used by the evaluation as a baseline to show what the decoys do)."""
    t0 = time.perf_counter()
    ids = list(eng.by_id)
    parent = {i: i for i in ids}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        parent[find(a)] = find(b)

    is_dom = lambda i: eng.by_id[i]["type"] == "domain"  # noqa: E731
    hubs = {}
    clones = {} if naive else eng.clone_bridges(min_conf, hub_limit)
    strong_edges = []
    for node, edges in eng.adj.items():
        for e in edges:
            if e["src"] != node:
                continue
            if naive:
                union(e["src"], e["tgt"])
                continue
            if e["rel"] not in STRONG_BASE:
                continue
            asset = eng._asset_of(e)
            n = eng.deg[asset]
            c = round(STRONG_BASE[e["rel"]] * spec_factor(n), 3)
            if asset in clones:
                hubs[asset] = n
                continue
            if n > hub_limit or c < min_conf:
                hubs[asset] = n
                continue
            strong_edges.append((e, c, n))
            union(e["src"], e["tgt"])

    comps = defaultdict(list)
    for i in ids:
        comps[find(i)].append(i)
    camp = [m for m in comps.values() if sum(is_dom(x) for x in m) >= min_domains]
    camp.sort(key=lambda m: (-len(m), min(eng.by_id[x]["first_seen"] for x in m)))

    assign, reasons = {}, {}
    for k, members in enumerate(camp, 1):
        for x in members:
            assign[x] = f"cluster_{k:02d}"

    # weak clues (IP / kit / JS) are placed only when unambiguous
    if not naive:
        for i in ids:
            if i in assign:
                continue
            ind = eng.by_id[i]
            if ind["type"] not in WEAK_TYPES:
                reasons[i] = "standalone: its linked group has fewer than %d domains" % min_domains
                continue
            doms = {eng._other(e, i) for e in eng.adj[i]}
            groups = {assign.get(d) for d in doms}
            real = sorted(g for g in groups if g)
            if len(doms) > hub_limit:
                reasons[i] = f"shared infrastructure: used by {len(doms)} domains; too widely shared to link anything"
            elif None in groups:
                reasons[i] = (f"shared infrastructure: used by {len(doms)} domains, some outside any campaign; "
                              f"not used as evidence")
            elif len(real) > 1:
                reasons[i] = (f"shared tooling: used by {len(real)} different campaigns "
                              f"({', '.join(real)}); not a reason to merge them")
            else:
                note = eng._ip_note(i) if ind["type"] == "ip" else None
                if note:
                    reasons[i] = "hosting history gap: " + note
                else:
                    assign[i] = real[0]
    for i in ids:
        if i not in assign:
            reasons.setdefault(i, "standalone: its linked group has fewer than %d domains" % min_domains)
    for a, info in clones.items():
        reasons[a] = (f"cloned brand asset: shared by {info['domains']} domains from {info['groups']} "
                      f"independent groups; a favicon is easy to copy, so it does not merge them")

    # ------------------------------------------------------------ profiles
    clusters = defaultdict(list)
    for i, c in assign.items():
        clusters[c].append(i)
    campaigns = []
    for cid in sorted(clusters):
        campaigns.append(_profile(eng, cid, clusters[cid], assign, strong_edges, wave_gap_days, hub_limit))

    n_unassigned = len(ids) - len(assign)
    return {
        "parameters": {"min_confidence": min_conf, "hub_limit": hub_limit,
                       "min_domains": min_domains, "wave_gap_days": wave_gap_days},
        "summary": {
            "indicators": len(ids), "campaigns": len(campaigns),
            "assigned_to_campaigns": len(assign), "unassigned": n_unassigned,
            "suppressed_fingerprints": len(hubs),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        },
        "campaigns": campaigns,
        "assignments": {i: assign.get(i) for i in sorted(ids)},
        "unassigned_reasons": {i: r for i, r in sorted(reasons.items())},
        "unassigned_by_reason": dict(Counter(r.split(":")[0] for r in reasons.values())),
    }


def _profile(eng, cid, members, assign, strong_edges, wave_gap_days, hub_limit):
    by = eng.by_id
    doms = sorted((m for m in members if by[m]["type"] == "domain"), key=lambda d: by[d]["first_seen"])
    # waves = bursts of new domains separated by quiet gaps
    waves = [[doms[0]]]
    for d in doms[1:]:
        if (parse(by[d]["first_seen"]) - parse(by[waves[-1][-1]]["first_seen"])).days > wave_gap_days:
            waves.append([d])
        else:
            waves[-1].append(d)
    wave_of = {d: k + 1 for k, w in enumerate(waves) for d in w}

    # strong fingerprints and which domains they tie together
    fp = defaultdict(set)
    for e, c, n in strong_edges:
        if assign.get(e["src"]) == cid:
            fp[eng._asset_of(e)].add(e["src"] if by[e["src"]]["type"] == "domain" else e["tgt"])
    key_fp = sorted(((a, ds) for a, ds in fp.items() if len(ds) >= 2),
                    key=lambda x: (-len(x[1]), by[x[0]]["value"]))
    bridges = []
    for a, ds in key_fp:
        ws = sorted({wave_of[d] for d in ds})
        if len(ws) > 1:
            bridges.append({"asset_id": a, "fingerprint": by[a]["value"], "type": by[a]["type"],
                            "links_waves": ws, "domains": len(ds)})

    meta = lambda t, k: Counter(by[m]["metadata"].get(k) for m in members  # noqa: E731
                                if by[m]["type"] == t and by[m]["metadata"].get(k))
    titles = Counter(by[d]["metadata"].get("page_title") for d in doms if by[d]["metadata"].get("page_title"))
    stems = Counter(re.sub(r"-\d+\.example$", "", by[d]["value"]) for d in doms)
    flagged = sum(1 for d in doms if eng._flags(by[d]))

    # weak clues touching this campaign's domains (never used as evidence)
    shared = {}
    for d in doms:
        for e in eng.adj[d]:
            a = eng._other(e, d)
            if by[a]["type"] in WEAK_TYPES:
                shared.setdefault(a, set()).add(d)
    infra = []
    for a, ds in shared.items():
        all_doms = {eng._other(e, a) for e in eng.adj[a]}
        others = sorted({assign.get(x) for x in all_doms if assign.get(x) and assign.get(x) != cid})
        outside = sum(1 for x in all_doms if not assign.get(x))
        if assign.get(a) == cid and not others and not outside:
            status = "dedicated to this campaign"
        elif outside or len(all_doms) > hub_limit:
            status = (f"shared with {len(all_doms) - len(ds)} other domain(s) "
                      f"({outside} outside any campaign); too widely shared, ignored as evidence")
        else:
            status = f"tooling overlap with {', '.join(others)}; campaigns kept separate"
        infra.append({"type": by[a]["type"], "value": by[a]["value"],
                      "domains_in_campaign": len(ds), "total_domains": len(all_doms), "status": status})
    infra.sort(key=lambda x: (x["status"] == "dedicated to this campaign", x["type"], x["value"]))

    type_counts = Counter(by[m]["type"] for m in members)
    inner = [c for e, c, n in strong_edges if assign.get(e["src"]) == cid]
    return {
        "cluster_id": cid,
        "name": (titles.most_common(1)[0][0] if titles else "unnamed"),
        "size": len(members),
        "indicators_by_type": dict(sorted(type_counts.items())),
        "indicator_ids": sorted(members),
        "active": [min(by[m]["first_seen"] for m in members), max(by[m]["last_seen"] for m in members)],
        "cohesion": round(sum(inner) / len(inner), 3) if inner else 0.0,
        "waves": [{
            "wave": k + 1, "domains": len(w),
            "first_seen": by[w[0]]["first_seen"], "last_seen": max(by[d]["last_seen"] for d in w),
            "sample_domains": [by[d]["value"] for d in w[:3]], "domain_ids": list(w),
        } for k, w in enumerate(waves)],
        "bridge_fingerprints": bridges,
        "key_fingerprints": [{"type": by[a]["type"], "value": by[a]["value"], "domains": len(ds)}
                             for a, ds in key_fp[:6]],
        "name_patterns": [s for s, _ in stems.most_common(4)],
        "registrars": dict(meta("domain", "registrar").most_common(3)),
        "hosting_providers": dict(meta("domain", "provider").most_common(3)),
        "payment_banks": dict(meta("upi_id", "psp_bank").most_common(3)),
        "telecom_circles": dict(meta("phone", "telecom_circle").most_common(3)),
        "shared_infrastructure": infra,
        "untrusted_text_flags": flagged,
    }


def render_text(res):
    sm = res["summary"]
    out = []
    w = out.append
    w("=" * 78)
    w(" CAMPAIGN REPORT")
    w("=" * 78)
    w(f" {sm['indicators']} indicators -> {sm['campaigns']} campaigns "
      f"({sm['assigned_to_campaigns']} assigned, {sm['unassigned']} unassigned) in {sm['elapsed_ms']} ms")
    for c in res["campaigns"]:
        w("")
        w("-" * 78)
        w(f" {c['cluster_id']}  \"{c['name']}\"")
        w("-" * 78)
        w(f" size {c['size']}   cohesion {c['cohesion']:.2f}   active {c['active'][0][:10]} -> {c['active'][1][:10]}")
        w(" indicators: " + ", ".join(f"{k} {v}" for k, v in c["indicators_by_type"].items()))
        w(" name patterns: " + ", ".join(c["name_patterns"]))
        w(" waves:")
        for x in c["waves"]:
            w(f"   wave {x['wave']}: {x['domains']} domains, {x['first_seen'][:10]} -> {x['last_seen'][:10]}  "
              f"e.g. {x['sample_domains'][0]}")
        w(" bridge fingerprints (how the waves connect):")
        for b in c["bridge_fingerprints"]:
            w(f"   {b['type']:<17} {b['fingerprint']}  links waves {b['links_waves']} ({b['domains']} domains)")
        w(" infrastructure: " + "; ".join(f"{k}: {', '.join(v)}" for k, v in [
            ("registrars", c["registrars"]), ("hosts", c["hosting_providers"]),
            ("payment", c["payment_banks"])] if v))
        for s in c["shared_infrastructure"]:
            if not s["status"].startswith("dedicated"):
                w(f"   ! {s['type']} {s['value'][:40]} ({s['domains_in_campaign']}/{s['total_domains']} domains): {s['status']}")
        if c["untrusted_text_flags"]:
            w(f"   ! {c['untrusted_text_flags']} page(s) contain instruction-like text; ignored as untrusted")
    w("")
    w(f" Unassigned: {sm['unassigned']} indicators  " + str(res["unassigned_by_reason"]))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Group indicators into campaigns and profile them.")
    ap.add_argument("--world", default=DEFAULT_WORLD)
    ap.add_argument("--min-conf", type=float, default=0.6)
    ap.add_argument("--hub-limit", type=int, default=8)
    ap.add_argument("--min-domains", type=int, default=3)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", help="write JSON result to this file")
    a = ap.parse_args()
    res = build(PivotEngine(a.world), a.min_conf, a.hub_limit, a.min_domains)
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)
    print(json.dumps(res, indent=2) if a.json else render_text(res))


if __name__ == "__main__":
    main()
