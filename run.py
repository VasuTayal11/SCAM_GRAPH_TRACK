#!/usr/bin/env python3
"""
One command for the whole project:

    python run.py

Steps (each uses the same Python that runs this file; nothing needs a venv):
  1. build the fictional world      data/generate_world.py   (deterministic, seed 42)
  2. Part A  pivot engine checks    eval/check_pivot.py
  3. Part B  campaigns + B-cubed    src/cluster.py, eval/score_bcubed.py
  4. Part C  case files             src/casefile.py --all, eval/check_casefile.py

  5. Part D  Business Kundli  src/kundli.py --all, eval/check_kundli.py
  6. Bonus   explorer (out/explorer.html), takedown drafts (out/takedown/), eval/check_bonus.py
             (new data without rebuilding: src/ingest.py; step-by-step explainer: src/explain.py)

Outputs: out/campaigns.json, out/kundli/*.json and out/cases/*.json (+ *.pdf when reportlab is installed:
pip install -r requirements.txt).  Exit code is 0 only if every check passed.

Options:  --skip-world   reuse the existing data/*.json instead of regenerating
          --no-open      do not open out/explorer.html in the browser at the end
"""
import importlib.util
import json
import webbrowser
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
STEPS = [
    ("World built (data/generate_world.py)", ["data/generate_world.py"], "world"),
    ("Part A  pivot engine", ["eval/check_pivot.py"], None),
    ("Part B  campaigns written to out/campaigns.json", ["src/cluster.py", "--json", "--out", "out/campaigns.json"], "quiet"),
    ("Part B  B-cubed score vs answer key", ["eval/score_bcubed.py"], None),
    ("Part C  case files written to out/cases/", ["src/casefile.py", "--all"], "quiet"),
    ("Part C  case file checks", ["eval/check_casefile.py"], None),
    ("Part D  Business Kundli reports written to out/kundli/", ["src/kundli.py", "--all"], "quiet"),
    ("Part D  Kundli checks vs answer key", ["eval/check_kundli.py"], None),
    ("Bonus   interactive graph explorer written to out/explorer.html", ["src/explorer.py"], None),
    ("Bonus   draft takedown emails written to out/takedown/", ["src/takedown.py"], "quiet"),
    ("Bonus   checks (ingest, explainer, explorer, takedown)", ["eval/check_bonus.py"], None),
]



def show_results(open_browser):
    """Print a short summary of what was produced and open the graph explorer."""
    out = os.path.join(ROOT, "out")

    def load(*parts):
        try:
            with open(os.path.join(out, *parts), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    print("\n" + "=" * 70 + "\n RESULTS (all files are in the out/ folder)\n" + "=" * 70)
    camps = load("campaigns.json")
    if camps:
        print(f"\n Campaigns found: {camps['summary']['campaigns']}")
        for c in camps["campaigns"]:
            print(f"   - {c['name']}: {c['size']} indicators")
    cdir = os.path.join(out, "cases")
    if os.path.isdir(cdir):
        print("\n Case files (out/cases/*.pdf and .json):")
        for f in sorted(x for x in os.listdir(cdir) if x.endswith(".json")):
            c = load("cases", f)
            if c:
                print(f"   - {c['case_id']}: {c['headline']}")
    kdir = os.path.join(out, "kundli")
    if os.path.isdir(kdir):
        print("\n Business Kundli verdicts (out/kundli/):")
        for f in sorted(x for x in os.listdir(kdir) if x.endswith(".json")):
            k = load("kundli", f)
            if k:
                print(f"   - {f[:-5]}: {k['verdict']} (trust score {k['trust_score']})")
    tdir = os.path.join(out, "takedown")
    if os.path.isdir(tdir):
        n = sum(len([x for x in os.listdir(os.path.join(tdir, d)) if x.endswith(".txt")]) for d in os.listdir(tdir)
                if os.path.isdir(os.path.join(tdir, d)))
        print(f"\n Draft takedown emails: {n} (out/takedown/, drafts only, nothing is sent)")
    page = os.path.join(out, "explorer.html")
    if os.path.exists(page):
        print(f"\n Interactive graph: {os.path.relpath(page, ROOT)}")
        if open_browser:
            try:
                ok = webbrowser.open("file://" + page.replace(os.sep, "/") if os.sep == "/" else "file:///" + page.replace(os.sep, "/"))
            except Exception:  # noqa: BLE001
                ok = False
            print("   (opened in your browser)" if ok else "   (could not open a browser here; open the file yourself)")


def main():
    skip_world = "--skip-world" in sys.argv
    have_pdf = importlib.util.find_spec("reportlab") is not None
    print(f"Python {sys.version.split()[0]}   PDF output: {'on' if have_pdf else 'off (pip install -r requirements.txt)'}\n")
    results, t_all = [], time.perf_counter()
    for name, args, mode in STEPS:
        if mode == "world" and skip_world:
            results.append((name, "SKIPPED", 0, ""))
            continue
        t0 = time.perf_counter()
        p = subprocess.run([PY] + args, cwd=ROOT, capture_output=True, text=True)
        ok = p.returncode == 0
        tail = [l for l in (p.stdout + p.stderr).strip().splitlines() if l.strip()]
        results.append((name, "PASS" if ok else "FAIL", time.perf_counter() - t0, "\n".join(tail[-12:]) if not ok else
                        (tail[-1].strip() if tail and mode is None else "")))
    width = max(len(r[0]) for r in results)
    for name, status, secs, note in results:
        print(f"  [{status:^7}] {name:<{width}}  {secs:5.1f}s" + (f"   {note}" if note and status == "PASS" else ""))
        if status == "FAIL":
            print("\n".join("      " + l for l in note.splitlines()))
    failed = [r for r in results if r[1] == "FAIL"]
    print(f"\n{'ALL STEPS PASSED' if not failed else str(len(failed)) + ' STEP(S) FAILED'}  ({time.perf_counter() - t_all:.1f}s)")
    if not failed:
        cases = os.path.join(ROOT, "out", "cases")
        n = len(os.listdir(cases)) if os.path.isdir(cases) else 0
        print(f"Open the results in: out/cases/ ({n} files) and out/campaigns.json")
        show_results("--no-open" not in sys.argv)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
