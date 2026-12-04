#!/usr/bin/env python3
"""
One command for the whole project:

    python run.py

Steps (each uses the same Python that runs this file; nothing needs a venv):
  1. build the fictional world      data/generate_world.py   (deterministic, seed 42)
  2. Part A  pivot engine checks    eval/check_pivot.py
  3. Part B  campaigns + B-cubed    src/cluster.py, eval/score_bcubed.py
  4. Part C  case files             src/casefile.py --all, eval/check_casefile.py

Outputs: out/campaigns.json, out/kundli/*.json and out/cases/*.json (+ *.pdf when reportlab is installed:
pip install -r requirements.txt).  Exit code is 0 only if every check passed.

Options:  --skip-world   reuse the existing data/*.json instead of regenerating
"""
import importlib.util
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
]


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
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
