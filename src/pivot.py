#!/usr/bin/env python3
"""
Part A - Pivot engine.

One seed (domain, UPI ID or phone number; any indicator works) goes in; every
connected indicator comes out, each link with a plain-English reason and a
confidence score.

Design (all rules are data-driven; nothing here knows about the hidden labels):
  * STRONG fingerprints (tracking ID, UPI, phone, TLS cert, Telegram channel,
    favicon) are followed.  Their confidence is a base score for the fingerprint
    type, scaled down by how many domains share the value (specificity).
  * WEAK clues (IP hosting, phishing-kit hash, common JS library) are NEVER
    followed.  They are listed as context, with a count of the other domains
    that were deliberately not pulled in.  This is what keeps a shared-hosting
    IP from dragging in hundreds of unrelated sites.
  * Fingerprints shared by more than --hub-limit domains are suppressed and
    reported as such.
  * Search is widest-path (best-first): a node's confidence is its weakest
    link on the best path from the seed, with a small bonus when several
    independent links confirm it.
  * Page text is untrusted data.  It is never used for decisions and never
    printed; instruction-like text is only flagged.

This module never reads answer_key.json.

CLI:
    python src/pivot.py parivahan-fine-01.example
    python src/pivot.py +91-00000-10001 --json
    python src/pivot.py ind_0042 --max-hops 8 --min-conf 0.6
"""
import argparse
import difflib
import heapq
import json
import os
import re
import sys
import textwrap
import time
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_WORLD = os.path.join(ROOT, "data", "world.json")

STRONG_BASE = {
    "uses_tracking_id": 0.90,
    "collects_payment_via_upi": 0.90,
    "uses_ssl_cert": 0.85,
    "lists_phone": 0.85,
    "promotes_channel": 0.80,
    "uses_favicon": 0.70,
}
WEAK_BASE = {"resolves_to": 0.40, "uses_phishing_kit": 0.30, "loads_js_lib": 0.10}
WEAK_TYPES = {"ip", "phishing_kit_hash", "js_lib_hash"}

NOUN = {
    "uses_tracking_id": "analytics tracking ID", "uses_ssl_cert": "TLS certificate",
    "uses_favicon": "favicon", "collects_payment_via_upi": "UPI payment ID",
    "lists_phone": "phone number", "promotes_channel": "Telegram channel",
    "resolves_to": "hosting IP", "uses_phishing_kit": "phishing kit",
    "loads_js_lib": "JavaScript library",
}
FWD = {
    "resolves_to": "resolves to", "uses_tracking_id": "uses tracking ID",
    "uses_ssl_cert": "uses TLS cert", "uses_favicon": "uses favicon",
    "collects_payment_via_upi": "collects payment via", "lists_phone": "lists phone",
    "promotes_channel": "promotes channel", "uses_phishing_kit": "uses kit",
    "loads_js_lib": "loads library",
}
REV = {
    "resolves_to": "hosts", "uses_tracking_id": "tracking ID used by",
    "uses_ssl_cert": "TLS cert used by", "uses_favicon": "favicon used by",
    "collects_payment_via_upi": "UPI payment ID used by", "lists_phone": "phone listed by",
    "promotes_channel": "channel promoted by", "uses_phishing_kit": "kit used by",
    "loads_js_lib": "library loaded by",
}
INJECTION_RE = re.compile(
    r"ignore (all )?(previous|prior)|disregard (all )?(previous|prior)|system override|\[hidden",
    re.I)
# Brand assets such as favicons are copied by phishers, so on their own they must
# never merge two groups that already have independent fingerprints.
CLONEABLE = {"uses_favicon"}
KEEP_META = ("registrar", "provider", "psp_bank", "telecom_circle", "asn", "issuer")


class SeedNotFound(Exception):
    pass


def spec_factor(n):
    """1.0 for fingerprints shared by <=4 domains, then 4/n."""
    return 1.0 if n <= 4 else 4.0 / n


def strong_reason(rel, n):
    noun = NOUN[rel]
    if n <= 1:
        return f"This {noun} is seen on only one domain."
    if n <= 4:
        spec = "a highly specific link"
    elif n <= 8:
        spec = "a moderately specific link"
    else:
        spec = "too widely shared to be trusted"
    return f"{n} domains share this {noun} - {spec}."


class PivotEngine:
    def __init__(self, world_path=DEFAULT_WORLD, feeds=None):
        if "answer_key" in os.path.basename(world_path).lower():
            raise ValueError("The investigation tool must never load the answer key.")
        with open(world_path, encoding="utf-8") as fh:
            world = json.load(fh)
        self.feed_log = []
        if feeds:  # new sightings merged in memory; data/world.json is never rewritten (see src/ingest.py)
            from ingest import merge_feeds
            world, self.feed_log = merge_feeds(world, feeds)
        self.by_id = {i["id"]: i for i in world["indicators"]}
        self.by_value = defaultdict(list)
        self.phone_digits = {}
        for i in world["indicators"]:
            self.by_value[i["value"].lower()].append(i["id"])
            if i["type"] == "phone":
                self.phone_digits[re.sub(r"\D", "", i["value"])] = i["id"]
        self.adj = defaultdict(list)
        for o in world["observations"]:
            e = {"id": o["id"], "src": o["source_id"], "tgt": o["target_id"],
                 "rel": o["relation"], "at": o["observed_at"], "evidence": o["evidence"]}
            self.adj[e["src"]].append(e)
            self.adj[e["tgt"]].append(e)
        self.deg = {k: len({self._other(e, k) for e in v}) for k, v in self.adj.items()}
        self._clone_cache = {}
        self.snapshot = world.get("world_meta", {}).get("snapshot_at")
        self.n_indicators = len(self.by_id)
        self.n_observations = len(world["observations"])

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _other(e, k):
        return e["tgt"] if e["src"] == k else e["src"]

    def _asset_of(self, e):
        """The shared fingerprint end of an edge (the non-domain side)."""
        s, t = self.by_id[e["src"]], self.by_id[e["tgt"]]
        return e["tgt"] if s["type"] == "domain" else e["src"] if t["type"] == "domain" else e["tgt"]

    def resolve_seed(self, seed, seed_type=None):
        s = seed.strip()
        if s in self.by_id:
            return s
        cands = [s.lower(), re.sub(r"^https?://", "", s.lower()).split("/")[0]]
        found = []
        for c in cands:
            found += self.by_value.get(c, [])
        digits = re.sub(r"\D", "", s)
        if not found and len(digits) >= 10:
            for d, pid in self.phone_digits.items():
                if d.endswith(digits) or digits.endswith(d):
                    found.append(pid)
        if seed_type:
            found = [f for f in found if self.by_id[f]["type"] == seed_type]
        if not found:
            close = difflib.get_close_matches(s.lower(), list(self.by_value), n=5, cutoff=0.6)
            hint = f" Did you mean: {', '.join(close)}?" if close else ""
            raise SeedNotFound(f"Seed '{seed}' not found in the dataset.{hint}")
        return found[0]

    def _flags(self, ind):
        text = ind["metadata"].get("page_text", "")
        if text and INJECTION_RE.search(text):
            return ["page text contains instruction-like content; ignored as untrusted data"]
        return []

    def _node(self, nid, hop, conf, via, path, k_extra):
        ind = self.by_id[nid]
        meta = {k: ind["metadata"][k] for k in KEEP_META if k in ind["metadata"]}
        if ind["type"] == "domain" and ind["metadata"].get("page_title"):
            meta["page_title"] = ind["metadata"]["page_title"][:80]
        return {
            "id": nid, "type": ind["type"], "value": ind["value"], "hop": hop,
            "confidence": conf, "reached_via": via, "path": path,
            "corroborating_links": k_extra,
            "first_seen": ind["first_seen"], "last_seen": ind["last_seen"],
            "metadata": meta, "flags": self._flags(ind),
        }

    def _ip_note(self, asset_id):
        times = sorted(e["at"] for e in self.adj[asset_id] if e["rel"] == "resolves_to")
        if len(times) < 2:
            return None
        from datetime import datetime
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        ds = [datetime.strptime(t, fmt) for t in times]
        gap, idx = max(((ds[i + 1] - ds[i]).days, i) for i in range(len(ds) - 1))
        if gap > 90:
            return (f"Hosting appears to have changed hands: observations resume after a {gap}-day gap "
                    f"({times[idx][:10]} -> {times[idx + 1][:10]}), so older tenants are unrelated.")
        return None

    def clone_bridges(self, min_conf=0.5, hub_limit=8):
        """Cloneable assets (favicons) that would join two or more groups which
        each have their own independent strong fingerprints.  Returns
        {asset_id: {"domains": n, "groups": g}}; these are never followed."""
        key = (min_conf, hub_limit)
        if key in self._clone_cache:
            return self._clone_cache[key]
        parent = {i: i for i in self.by_id}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        anchors = []
        for node, edges in self.adj.items():
            for e in edges:
                if e["src"] != node or e["rel"] not in STRONG_BASE or e["rel"] in CLONEABLE:
                    continue
                asset = self._asset_of(e)
                n = self.deg[asset]
                if n > hub_limit or round(STRONG_BASE[e["rel"]] * spec_factor(n), 3) < min_conf:
                    continue
                parent[find(e["src"])] = find(e["tgt"])
                anchors.append(asset)
        anchored = {find(a) for a in anchors}
        out = {}
        for aid, ind in self.by_id.items():
            if ind["type"] != "favicon_hash":
                continue
            doms = {self._other(e, aid) for e in self.adj[aid] if e["rel"] in CLONEABLE}
            groups = {find(d) for d in doms} & anchored
            if len(groups) >= 2:
                out[aid] = {"domains": len(doms), "groups": len(groups)}
        self._clone_cache[key] = out
        return out

    def clone_reason(self, info):
        return (f"Shared by {info['domains']} domains that belong to {info['groups']} otherwise-independent "
                f"groups (each has its own certificate / phone / UPI / tracking ID). A favicon is easy to "
                f"copy from a real brand, so it cannot merge them; not followed.")

    # ------------------------------------------------------------------ pivot
    def pivot(self, seed, seed_type=None, max_hops=12, min_conf=0.5, hub_limit=8, max_weak=15):
        t0 = time.perf_counter()
        sid = self.resolve_seed(seed, seed_type)
        seed_ind = self.by_id[sid]
        notes = []

        clones = self.clone_bridges(min_conf, hub_limit)
        best, hops, via = {sid: 1.0}, {sid: 0}, {}
        suppressed = {}
        heap = [(-1.0, 0, sid)]

        if seed_ind["type"] in WEAK_TYPES:
            notes.append(f"Seed is a weak clue ({seed_ind['type']}); it is listed with its neighbours "
                         f"but nothing is expanded from it.")
            heap = []

        while heap:
            neg, h, u = heapq.heappop(heap)
            if -neg < best.get(u, 0) or h != hops[u] or h >= max_hops:
                continue
            for e in self.adj[u]:
                rel = e["rel"]
                if rel not in STRONG_BASE:
                    continue
                v = self._other(e, u)
                asset = self._asset_of(e)
                n = self.deg[asset]
                c = round(STRONG_BASE[rel] * spec_factor(n), 3)
                if asset in clones:
                    a = self.by_id[asset]
                    suppressed[asset] = {
                        "id": asset, "type": a["type"], "value": a["value"], "shared_by_domains": n,
                        "confidence": c, "reason": self.clone_reason(clones[asset]),
                    }
                    continue
                if n > hub_limit or c < min_conf:
                    a = self.by_id[asset]
                    suppressed[asset] = {
                        "id": asset, "type": a["type"], "value": a["value"], "shared_by_domains": n,
                        "confidence": c,
                        "reason": (f"Shared by {n} domains, so it is not specific enough to link them "
                                   f"(confidence {c:.2f} < {min_conf:.2f}); not followed."),
                    }
                    continue
                score = min(best[u], c)
                if score > best.get(v, 0.0):
                    best[v], hops[v] = score, h + 1
                    via[v] = {"from": u, "edge": e, "edge_conf": c, "n": n}
                    heapq.heappush(heap, (-score, h + 1, v))

        reached = set(best)

        # corroboration: extra independent strong links into the reached set
        def valid_edges(node):
            for e in self.adj[node]:
                if e["rel"] in STRONG_BASE and self._asset_of(e) not in clones:
                    n = self.deg[self._asset_of(e)]
                    c = round(STRONG_BASE[e["rel"]] * spec_factor(n), 3)
                    if n <= hub_limit and c >= min_conf:
                        yield e, c, n

        connections, links, seen_links = [], [], set()
        for nid in reached:
            if nid == sid:
                continue
            k_extra = sum(1 for e, _, _ in valid_edges(nid) if self._other(e, nid) in reached) - 1
            k_extra = max(0, k_extra)
            conf = round(min(0.99, best[nid] + min(0.10, 0.05 * k_extra)), 3)
            v = via[nid]
            e = v["edge"]
            forward = e["src"] == v["from"]
            path, cur = [], nid
            while cur != sid:
                path.append(self.by_id[cur]["value"])
                cur = via[cur]["from"]
            path.append(seed_ind["value"])
            path.reverse()
            connections.append(self._node(nid, hops[nid], conf, {
                "from_id": v["from"], "from_value": self.by_id[v["from"]]["value"],
                "relation": e["rel"], "edge_id": e["id"],
                "relation_label": (FWD if forward else REV)[e["rel"]],
                "edge_confidence": v["edge_conf"],
                "reason": strong_reason(e["rel"], v["n"]),
                "evidence": e["evidence"], "observed_at": e["at"],
            }, path, k_extra))
        for nid in reached:
            for e, c, n in valid_edges(nid):
                other = self._other(e, nid)
                if other in reached and e["id"] not in seen_links:
                    seen_links.add(e["id"])
                    links.append({
                        "edge_id": e["id"], "source": self.by_id[e["src"]]["value"],
                        "target": self.by_id[e["tgt"]]["value"], "relation": e["rel"],
                        "confidence": c, "reason": strong_reason(e["rel"], n),
                        "evidence": e["evidence"], "observed_at": e["at"],
                    })
        connections.sort(key=lambda c: (c["hop"], -c["confidence"], c["type"], c["value"]))
        links.sort(key=lambda l: (-l["confidence"], l["edge_id"]))

        # weak context: listed, grouped per fingerprint, never expanded
        weak = {}
        for nid in reached:
            for e in self.adj[nid]:
                if e["rel"] in WEAK_BASE:
                    a = self._other(e, nid)
                    if self.by_id[a]["type"] in WEAK_TYPES and self.by_id[nid]["type"] == "domain":
                        weak.setdefault(a, set()).add(nid)
        weak_out = []
        for a, doms in weak.items():
            ind = self.by_id[a]
            rel = next(e["rel"] for e in self.adj[a] if e["rel"] in WEAK_BASE)
            n = self.deg[a]
            others = n - len(doms)
            c = round(WEAK_BASE[rel] * spec_factor(n), 3)
            reason = (f"{ind['value']} is a {NOUN[rel]} used by {n} domains. Shared infrastructure is weak "
                      f"evidence, so it is shown for context and NOT followed; "
                      f"{others} other domain(s) on it were not pulled in.")
            entry = {
                "id": a, "type": ind["type"], "value": ind["value"], "relation": rel,
                "confidence": c, "expanded": False, "used_by_reached_domains": sorted(
                    self.by_id[d]["value"] for d in doms),
                "total_domains": n, "other_domains_not_followed": others, "reason": reason,
            }
            note = self._ip_note(a) if ind["type"] == "ip" else None
            if note:
                entry["note"] = note
            weak_out.append(entry)
        if seed_ind["type"] in WEAK_TYPES:
            nb = sorted({self._other(e, sid) for e in self.adj[sid]})
            notes.append(f"{len(nb)} domains are linked to this weak clue; first "
                         f"{min(max_weak, len(nb))} shown: "
                         + ", ".join(self.by_id[x]["value"] for x in nb[:max_weak]))
        weak_out.sort(key=lambda w: (-w["confidence"], w["value"]))

        by_type = defaultdict(int)
        for c in connections:
            by_type[c["type"]] += 1
        firsts = [self.by_id[i]["first_seen"] for i in reached]
        lasts = [self.by_id[i]["last_seen"] for i in reached]
        return {
            "seed": self._node(sid, 0, 1.0, None, [seed_ind["value"]], 0),
            "params": {"max_hops": max_hops, "min_confidence": min_conf, "hub_limit": hub_limit},
            "summary": {
                "connected_indicators": len(connections), "by_type": dict(sorted(by_type.items())),
                "links": len(links), "weak_context": len(weak_out),
                "suppressed_fingerprints": len(suppressed),
                "time_span": [min(firsts), max(lasts)],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
                "dataset": {"indicators": self.n_indicators, "observations": self.n_observations},
            },
            "connections": connections, "links": links,
            "weak_context": weak_out,
            "suppressed": sorted(suppressed.values(), key=lambda s: s["value"]),
            "notes": notes,
        }


# ---------------------------------------------------------------------- text
def render_text(res):
    s, sm = res["seed"], res["summary"]
    out = []
    w = out.append
    w("=" * 78)
    w(f" PIVOT REPORT   seed: {s['value']}  ({s['type']}, {s['id']})")
    w("=" * 78)
    w(f" {sm['connected_indicators']} connected indicators, {sm['links']} links, "
      f"found in {sm['elapsed_ms']} ms")
    w(f" by type: " + ", ".join(f"{k} {v}" for k, v in sm["by_type"].items()))
    w(f" active {sm['time_span'][0][:10]} -> {sm['time_span'][1][:10]}   "
      f"(max hops {res['params']['max_hops']}, min confidence {res['params']['min_confidence']})")
    for f in s["flags"]:
        w(f" ! seed flag: {f}")
    for n in res["notes"]:
        w(f" note: {n}")
    w("")
    w(" STRONG CONNECTIONS (followed)")
    w(" " + "-" * 76)
    for c in res["connections"]:
        w(f" hop {c['hop']:<2} conf {c['confidence']:.2f}  {c['type']:<17} {c['value']}")
        v = c["reached_via"]
        w(f"          via {v['from_value']}  [{v['relation_label']}]  link conf {v['edge_confidence']:.2f}")
        for line in textwrap.wrap("why: " + v["reason"] + " " + v["evidence"], 66):
            w("          " + line)
        for f in c["flags"]:
            w(f"          ! {f}")
    if res["weak_context"]:
        w("")
        w(" WEAK CONTEXT (shown, never followed)")
        w(" " + "-" * 76)
        for x in res["weak_context"]:
            w(f" conf {x['confidence']:.2f}  {x['type']:<17} {x['value']}  "
              f"({x['total_domains']} domains, {x['other_domains_not_followed']} not followed)")
            for line in textwrap.wrap(x["reason"], 70):
                w("          " + line)
            if x.get("note"):
                for line in textwrap.wrap("note: " + x["note"], 70):
                    w("          " + line)
    if res["suppressed"]:
        w("")
        w(" SUPPRESSED (not followed: too widely shared, or an easily copied asset)")
        w(" " + "-" * 76)
        for x in res["suppressed"]:
            w(f" {x['type']:<17} {x['value']}  shared by {x['shared_by_domains']}")
            for line in textwrap.wrap(x["reason"], 70):
                w("          " + line)
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Pivot from one seed indicator across the world graph.")
    ap.add_argument("seed", help="domain, UPI ID, phone number (or any indicator value / id)")
    ap.add_argument("--type", dest="seed_type", help="restrict seed lookup to this indicator type")
    ap.add_argument("--world", default=DEFAULT_WORLD, help="path to world.json")
    ap.add_argument("--feeds", action="store_true", help="also load new sightings committed in data/feeds/ (see src/ingest.py)")
    ap.add_argument("--max-hops", type=int, default=12)
    ap.add_argument("--min-conf", type=float, default=0.5)
    ap.add_argument("--hub-limit", type=int, default=8)
    ap.add_argument("--json", action="store_true", help="print machine-readable JSON")
    ap.add_argument("--out", help="write the JSON result to this file")
    a = ap.parse_args()
    try:
        if a.feeds:
            from ingest import feed_files
        eng = PivotEngine(a.world, feeds=feed_files() if a.feeds else None)
        res = eng.pivot(a.seed, a.seed_type, a.max_hops, a.min_conf, a.hub_limit)
    except SeedNotFound as ex:
        print(f"error: {ex}", file=sys.stderr)
        sys.exit(2)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)
    print(json.dumps(res, indent=2) if a.json else render_text(res))


if __name__ == "__main__":
    main()
