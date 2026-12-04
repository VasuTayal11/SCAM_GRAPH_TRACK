#!/usr/bin/env python3
"""
Bonus - Interactive graph explorer.

Writes ONE self-contained HTML file (out/explorer.html): no server, no external
scripts, fonts or images, nothing fetched.  Open it in any browser.

  * the whole world as a graph, coloured by the campaign the tool found (never the answer key)
  * click any node to pivot: every connected indicator lights up with its confidence
  * the side panel gives each link's reason + evidence, and the step-by-step walkthrough
  * sliders for minimum confidence and maximum hops; weak (shared-infrastructure) links are
    hidden by default and shown dashed when switched on, because they are never followed
  * search by domain, UPI ID, phone number or any indicator; download the current view as JSON

Usage:
  python src/explorer.py
  python src/explorer.py --feeds        # include sightings committed with src/ingest.py
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cluster as cl  # noqa: E402
from explain import explain  # noqa: E402
from pivot import DEFAULT_WORLD, ROOT, STRONG_BASE, WEAK_BASE, WEAK_TYPES, PivotEngine, spec_factor, strong_reason  # noqa: E402

SEED_TYPES = {"domain", "upi_id", "phone"}


def build_data(eng, clus):
    names = {c["cluster_id"]: c["name"] for c in clus["campaigns"]}
    nodes, edges = [], []
    for i, ind in eng.by_id.items():
        nodes.append({"id": i, "type": ind["type"], "value": ind["value"], "camp": clus["assignments"].get(i),
                      "first": (ind.get("first_seen") or "")[:10], "last": (ind.get("last_seen") or "")[:10],
                      "new": i.startswith("ind_x")})
    seen = set()
    for lst in eng.adj.values():
        for e in lst:
            if e["id"] in seen:
                continue
            seen.add(e["id"])
            fp = e["tgt"] if eng.by_id[e["tgt"]]["type"] != "domain" else e["src"]
            n = eng.deg[fp]
            weak = e["rel"] in WEAK_BASE
            if weak:
                conf = round(WEAK_BASE[e["rel"]] * spec_factor(n), 3)
                reason = (f"{eng.by_id[fp]['value'][:40]} is shared infrastructure used by {n} domains: weak evidence, "
                          f"shown for context and never followed.")
            else:
                conf = round(STRONG_BASE[e["rel"]] * spec_factor(n), 3)
                reason = strong_reason(e["rel"], n)
            edges.append({"id": e["id"], "s": e["src"], "t": e["tgt"], "rel": e["rel"], "weak": weak, "conf": conf,
                          "reason": reason, "ev": e["evidence"], "at": e["at"][:10]})
    pivots, walk = {}, {}
    for i in eng.by_id:
        res = eng.pivot(i)
        entry = {"c": [[c["id"], c["confidence"], c["hop"], c["reached_via"]["edge_id"]] for c in res["connections"]],
                 "w": [w["id"] for w in res["weak_context"]]}
        if eng.by_id[i]["type"] in WEAK_TYPES:
            entry["n"] = sorted({eng._other(e, i) for e in eng.adj[i]})[:60]
            entry["nn"] = len({eng._other(e, i) for e in eng.adj[i]})
        pivots[i] = entry
        if eng.by_id[i]["type"] in SEED_TYPES:
            walk[i] = [[s["title"], s["explanation"], s["kind"], s["confidence"]] for s in explain(res)["steps"]]
    return {"meta": {"indicators": len(nodes), "observations": eng.n_observations,
                     "snapshot": eng.snapshot, "feeds": [f["feed_name"] for f in eng.feed_log]},
            "campaigns": [{"id": c["cluster_id"], "name": c["name"], "size": c["size"]} for c in clus["campaigns"]],
            "nodes": nodes, "edges": edges, "pivots": pivots, "walk": walk}


def main():
    ap = argparse.ArgumentParser(description="Write the interactive graph explorer (one HTML file).")
    ap.add_argument("--world", default=DEFAULT_WORLD)
    ap.add_argument("--feeds", action="store_true", help="include committed feeds from data/feeds/")
    ap.add_argument("--out", default=os.path.join(ROOT, "out", "explorer.html"))
    a = ap.parse_args()
    feeds = None
    if a.feeds:
        from ingest import feed_files
        feeds = feed_files()
    t0 = time.perf_counter()
    eng = PivotEngine(a.world, feeds=feeds)
    clus = cl.build(eng)
    data = build_data(eng, clus)
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "explorer_template.html"), encoding="utf-8") as fh:
        html = fh.read()
    blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    html = html.replace("/*__DATA__*/", blob)
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(html)
    print(f"Wrote {os.path.relpath(a.out, ROOT)}  ({len(html) / 1024:.0f} KB, {len(data['nodes'])} nodes, "
          f"{len(data['edges'])} links, {time.perf_counter() - t0:.1f}s). Open it in a browser; it needs no server.")


if __name__ == "__main__":
    main()
