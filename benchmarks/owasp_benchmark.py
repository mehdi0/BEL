"""Run BEL on the OWASP Benchmark for Java and score it like the official scorecard.

    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git
    python3 benchmarks/owasp_benchmark.py BenchmarkJava [--workers 2] [--sample 40] [--json out.json]

Every test case is one servlet, labelled vulnerable or not in expectedresults-1.2.csv. A case counts as
reported when BEL reports a finding (any confidence, second order included) whose CWE belongs to the case's
category. Per category: TPR = TP / (TP + FN), FPR = FP / (FP + TN), score = TPR - FPR (Youden index, the number
the OWASP scorecard plots: 0 is random guessing, 1 is perfect).

Categories BEL does not model (LDAP and XPath injection, secure cookie flag, trust boundary) are listed with
their counts: a tool that never reports them scores 0 there, which is the honest result.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys
import time
from concurrent.futures import ProcessPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

CWES = {"cmdi": {77, 78}, "pathtraver": {22, 23, 36}, "sqli": {89, 564, 943}, "xss": {79, 80},
        "weakrand": {330, 338}, "hash": {327, 328, 916}, "crypto": {326, 327}, "ldapi": {90},
        "xpathi": {643}, "securecookie": {614}, "trustbound": {501}}
MODELLED = ("cmdi", "pathtraver", "sqli", "xss", "weakrand", "hash", "crypto")


def _one(args):
    path, timeout = args
    from bel import results
    from bel.classify import Classifier
    spec = json.load(open(os.path.join(ROOT, "specs", "default.json"), encoding="utf-8"))
    t = time.time()
    try:
        R = results.run(path, spec, Classifier(), entry_timeout=timeout)
        cwes = sorted({f.cls.get("cwe") for _, _, f in R.findings(show_all=True) if f.cls.get("cwe")})
        partial = any(an.incomplete for _, an in R.analyzers)
        return os.path.basename(path)[:-5], cwes, partial, round(time.time() - t, 2), None
    except Exception as e:                                         # a crash counts as "not reported"
        return os.path.basename(path)[:-5], [], True, round(time.time() - t, 2), f"{type(e).__name__}: {e}"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("bench", help="folder of a BenchmarkJava clone")
    p.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    p.add_argument("--sample", type=int, default=0, help="cases per category (0 = all 2740)")
    p.add_argument("--timeout", type=float, default=10.0, help="seconds per entry point")
    p.add_argument("--json", help="save every result and the scorecard")
    a = p.parse_args(argv)

    expected = {}
    with open(os.path.join(a.bench, "expectedresults-1.2.csv"), encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if row and not row[0].startswith("#"):
                expected[row[0]] = (row[1], row[2].strip() == "true", int(row[3]))
    names = sorted(expected)
    if a.sample:
        rnd = random.Random(7)
        by = {}
        for n in names:
            by.setdefault(expected[n][0], []).append(n)
        names = sorted(x for v in by.values() for x in rnd.sample(v, min(a.sample, len(v))))
    code = os.path.join(a.bench, "src", "main", "java", "org", "owasp", "benchmark", "testcode")
    jobs = [(os.path.join(code, n + ".java"), a.timeout) for n in names]

    t0 = time.time()
    res = {}
    with ProcessPoolExecutor(max_workers=a.workers) as ex:
        for i, (name, cwes, partial, secs, err) in enumerate(ex.map(_one, jobs, chunksize=8), 1):
            res[name] = {"cwes": cwes, "partial": partial, "seconds": secs, "error": err}
            if i % 100 == 0:
                print(f"  {i}/{len(jobs)} cases, {time.time() - t0:.0f} s", file=sys.stderr)

    score = {}
    for name, r in res.items():
        cat, vuln, _ = expected[name]
        hit = bool(set(r["cwes"]) & CWES[cat])
        s = score.setdefault(cat, {"TP": 0, "FN": 0, "FP": 0, "TN": 0})
        s["TP" if vuln and hit else "FN" if vuln else "FP" if hit else "TN"] += 1
    rows = []
    for cat in sorted(score):
        s = score[cat]
        tpr = s["TP"] / max(1, s["TP"] + s["FN"])
        fpr = s["FP"] / max(1, s["FP"] + s["TN"])
        s.update(TPR=round(tpr, 3), FPR=round(fpr, 3), score=round(tpr - fpr, 3), modelled=cat in MODELLED)
        rows.append((cat, s))
    mod = [s for c, s in rows if s["modelled"]]
    avg_mod = sum(s["score"] for s in mod) / max(1, len(mod))
    avg_all = sum(s["score"] for _, s in rows) / max(1, len(rows))

    print(f"\nOWASP Benchmark for Java 1.2: {len(res)} cases in {time.time() - t0:.0f} s "
          f"({sum(1 for r in res.values() if r['partial'])} partial, "
          f"{sum(1 for r in res.values() if r['error'])} errors)\n")
    print(f"| Category | Cases | TP | FN | FP | TN | TPR | FPR | Score |")
    print(f"|---|---|---|---|---|---|---|---|---|")
    for cat, s in rows:
        n = s["TP"] + s["FN"] + s["FP"] + s["TN"]
        tag = "" if s["modelled"] else " (not modelled)"
        print(f"| {cat}{tag} | {n} | {s['TP']} | {s['FN']} | {s['FP']} | {s['TN']} | {s['TPR']:.0%} | "
              f"{s['FPR']:.0%} | {s['score']:+.2f} |")
    print(f"\naverage score, modelled categories: {avg_mod:+.2f}; all categories: {avg_all:+.2f}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"cases": res, "scorecard": score, "average_modelled": avg_mod, "average_all": avg_all},
                      fh, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
