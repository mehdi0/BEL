"""Run BEL on the OWASP Benchmark for Java and score it like the official scorecard.

    git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git
    python3 benchmarks/owasp_benchmark.py BenchmarkJava --sample 30        # a random sample, some minutes
    python3 benchmarks/owasp_benchmark.py BenchmarkJava --resume run.jsonl  # all 2 740 cases; run it again to continue

Every test case is one servlet, labelled vulnerable or not in expectedresults-1.2.csv. Two scores are given,
because BEL reports two kinds of finding:
  direct  a case counts as reported when BEL reports a finding whose CWE belongs to the case's category and that
          the client controls directly (what `bel analyze` shows and fails the build on);
  any     also the findings shown only with --show-all: second-order paths (stored data) and values of unknown
          provenance. This is the number a reviewer who reads every reported path would get.
Per category: TPR = TP / (TP + FN), FPR = FP / (FP + TN), score = TPR - FPR (Youden index, the number
the OWASP scorecard plots: 0 is random guessing, 1 is perfect).

Each case is analysed alone, as in the runs of the earlier versions; --helpers adds the helper classes of the Benchmark
(org.owasp.benchmark.helpers), which is closer to the real application and several times slower. Only findings in the case
itself count. The trust boundary category is reported by BEL as an advisory
note, so it counts in "any" and not in "direct".
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import multiprocessing as mp
import os
import random
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

CWES = {"cmdi": {77, 78}, "pathtraver": {22, 23, 36}, "sqli": {89, 564, 943}, "xss": {79, 80},
        "weakrand": {330, 338}, "hash": {327, 328, 916}, "crypto": {326, 327}, "ldapi": {90},
        "xpathi": {643}, "securecookie": {614}, "trustbound": {501}}


def _one(args):
    path, timeout, helpers = args
    from bel import results
    from bel.classify import Classifier
    spec = json.load(open(os.path.join(ROOT, "specs", "default.json"), encoding="utf-8"))
    t = time.time()
    name = os.path.basename(path)[:-5]
    try:
        with tempfile.TemporaryDirectory(prefix="belbench-") as d:
            case = os.path.join(d, os.path.basename(path))
            shutil.copy(path, case)
            if helpers:
                shutil.copytree(helpers, os.path.join(d, "helpers"))
            R = results.run(d, spec, Classifier(), entry_timeout=timeout, touching={os.path.realpath(case)})
            mine = [(f, show) for show in (True, False) for _, _, f in R.findings(show) if os.path.basename(f.file) == name + ".java"]
            cwes = sorted({f.cls.get("cwe") for f, show in mine if show and f.cls.get("cwe")})
            direct = sorted({f.cls.get("cwe") for f, show in mine if not show and f.cls.get("cwe")})
            partial = any(an.incomplete for _, an in R.analyzers)
            tiers = {}
            for _, (_, file, _), v in R.safe_sites():
                if os.path.basename(file) == name + ".java":
                    tiers.setdefault(R.classifier.classify(v["features"], v.get("explicit_cwe")).get("cwe"), set()).add(results.site_tier(v))
            proven = sorted(c for c, t in tiers.items() if c and t == {"proven"}) if not partial else []
        return name, cwes, direct, partial, round(time.time() - t, 2), None, proven
    except Exception as e:                                         # a crash counts as "not reported"
        return name, [], [], True, round(time.time() - t, 2), f"{type(e).__name__}: {e}", []


def _worker(conn):
    while True:
        job = conn.recv()
        if job is None:
            return
        conn.send(_one(job))


def run_jobs(jobs, workers, kill_after, recycle=40):
    """Yields the result of every job. A worker that does not answer in kill_after seconds is stopped and its case counts
    as not reported; every worker is replaced after `recycle` cases, so nothing accumulates."""
    todo, live = list(reversed(jobs)), []
    while todo or live:
        while todo and len(live) < workers:
            here, there = mp.Pipe()
            p = mp.Process(target=_worker, args=(there,), daemon=True)
            p.start()
            there.close()
            job = todo.pop()
            here.send(job)
            live.append([p, here, job, time.time(), 1])
        for w in list(live):
            p, conn, job, t0, n = w
            out = None
            try:
                if conn.poll(0.05):
                    out = conn.recv()
                elif time.time() - t0 > kill_after or not p.is_alive():
                    out = "dead"
            except (EOFError, OSError):
                out = "dead"
            if out is None:
                continue
            if out == "dead":
                p.kill()
                live.remove(w)
                yield os.path.basename(job[0])[:-5], [], [], True, round(time.time() - t0, 2), "stopped: no answer", []
                continue
            if n >= recycle or not todo:
                conn.send(None)
                live.remove(w)
            else:
                w[2], w[3], w[4] = todo.pop(), time.time(), n + 1
                conn.send(w[2])
            yield out


LABELS = {"cmdi": "Command injection", "crypto": "Weak encryption", "hash": "Weak hashing", "ldapi": "LDAP injection",
          "pathtraver": "Path traversal", "securecookie": "Insecure cookie", "sqli": "SQL injection",
          "trustbound": "Trust boundary", "weakrand": "Weak randomness", "xpathi": "XPath injection",
          "xss": "Cross-site scripting"}


def write_docs(cards, res, version, timeout):
    """Fills the parts between <!-- benchmark --> and <!-- /benchmark --> of the documentation."""
    score, avg = cards["direct"]
    tot = {k: sum(sc[k] for sc in score.values()) for k in ("TP", "FN", "FP", "TN")}
    right = 100 * tot["TP"] / max(1, tot["TP"] + tot["FP"])
    full = [f"BEL {version}, all {len(res):,} cases, {timeout:g} seconds per entry point.", "",
            "| Category | Cases | Detected | False positives | Score |", "|---|---|---|---|---|"]
    for cat in sorted(score, key=LABELS.get):
        sc = score[cat]
        full.append(f"| {LABELS[cat]} | {sc['TP'] + sc['FN'] + sc['FP'] + sc['TN']} | {sc['TPR']:.0%} | {sc['FPR']:.0%} | {sc['score']:+.2f} |")
    full += [f"| **Average** | | | | **{avg:+.2f}** |", "",
             f"- Correct reports: {tot['TP']:,}. False reports: {tot['FP']}. Precision: {right:.1f}%.",
             f"- Average score with every reported path (`--show-all`): {cards['cwes'][1]:+.2f}.",
             f"- Cases that reached the time limit: {sum(1 for r in res.values() if r['partial'])}."]
    short = [f"| Average score | Precision | Correct reports | False reports |", "|---|---|---|---|",
             f"| **{avg:+.2f}** | {right:.1f}% | {tot['TP']:,} | {tot['FP']} |", "",
             f"BEL {version}, all {len(res):,} cases."]
    for path, lines in (("docs/BENCHMARK.md", full), ("README.md", short)):
        path = os.path.join(ROOT, path)
        text = open(path, encoding="utf-8").read()
        a, b = "<!-- benchmark -->", "<!-- /benchmark -->"
        if a in text and b in text:
            text = text[:text.index(a) + len(a)] + "\n" + "\n".join(lines) + "\n" + text[text.index(b):]
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"updated {os.path.relpath(path, ROOT)}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("bench", help="folder of a BenchmarkJava clone")
    p.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    p.add_argument("--sample", type=int, default=0, help="cases per category (0 = all 2740)")
    p.add_argument("--timeout", type=float, default=10.0, help="seconds per entry point")
    p.add_argument("--helpers", action="store_true", help="analyse each case with the helper classes (slower)")
    p.add_argument("--kill-after", type=float, default=90.0, help="stop a case that does not answer in this many seconds")
    p.add_argument("--resume", metavar="FILE", help="keep each result in this file, and skip the cases already there")
    p.add_argument("--json", help="save every result and the scorecard")
    p.add_argument("--docs", action="store_true", help="write the result in docs/BENCHMARK.md and in README.md (full run only)")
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
    helpers = os.path.join(a.bench, "src", "main", "java", "org", "owasp", "benchmark", "helpers") if a.helpers else None
    from bel import __version__
    head = {"bel": __version__, "timeout": a.timeout, "helpers": a.helpers}
    done = []
    if a.resume and os.path.exists(a.resume):
        lines = [json.loads(x) for x in open(a.resume, encoding="utf-8") if x.strip()]
        if not lines or lines[0] != head:
            p.error(f"{a.resume} was written by another version of BEL or with other options: use a new file")
        done = [r for r in lines[1:] if r[0] in set(names)]
    skip = {r[0] for r in done}
    jobs = [(os.path.join(code, n + ".java"), a.timeout, helpers) for n in names if n not in skip]

    t0 = time.time()
    res = {}
    keep = open(a.resume, "a", encoding="utf-8") if a.resume else None
    if keep and not keep.tell():
        keep.write(json.dumps(head) + "\n")
    for i, row in enumerate(itertools.chain(done, run_jobs(jobs, a.workers, a.kill_after)), 1):
        name, cwes, direct, partial, secs, err, proven = row
        res[name] = {"cwes": cwes, "direct": direct, "partial": partial, "seconds": secs, "error": err, "proven": proven}
        if keep and name not in skip:
            keep.write(json.dumps(row) + "\n")
            keep.flush()
        if i % 100 == 0:
            print(f"  {i}/{len(names)} cases, {time.time() - t0:.0f} s", file=sys.stderr)

    def scorecard(key):
        score = {}
        for name, r in res.items():
            cat, vuln, _ = expected[name]
            hit = bool(set(r[key]) & CWES[cat])
            sc = score.setdefault(cat, {"TP": 0, "FN": 0, "FP": 0, "TN": 0})
            sc["TP" if vuln and hit else "FN" if vuln else "FP" if hit else "TN"] += 1
        for cat, sc in score.items():
            tpr = sc["TP"] / max(1, sc["TP"] + sc["FN"])
            fpr = sc["FP"] / max(1, sc["FP"] + sc["TN"])
            sc.update(TPR=round(tpr, 3), FPR=round(fpr, 3), score=round(tpr - fpr, 3))
        return score, sum(sc["score"] for sc in score.values()) / max(1, len(score))

    cards = {k: scorecard(k) for k in ("direct", "cwes")}
    print(f"\nOWASP Benchmark for Java 1.2: {len(res)} cases in {time.time() - t0:.0f} s "
          f"({sum(1 for r in res.values() if r['partial'])} partial, "
          f"{sum(1 for r in res.values() if r['error'])} errors)\n")
    print("| Category | Cases | direct: TP | FN | FP | TN | Score | any: TP | FN | FP | TN | Score |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for cat in sorted(cards["direct"][0]):
        d, x = cards["direct"][0][cat], cards["cwes"][0][cat]
        n = d["TP"] + d["FN"] + d["FP"] + d["TN"]
        print(f"| {cat} | {n} | {d['TP']} | {d['FN']} | {d['FP']} | {d['TN']} | {d['score']:+.2f} | "
              f"{x['TP']} | {x['FN']} | {x['FP']} | {x['TN']} | {x['score']:+.2f} |")
    for k, label in (("direct", "direct findings"), ("cwes", "any finding (--show-all)")):
        print(f"average score, {label}: {cards[k][1]:+.2f}")
    # the promise that matters most: a vulnerable case must never be shown as proven on the model alone
    wrong = sorted(n for n, r in res.items() if expected[n][1] and not set(r["cwes"]) & CWES[expected[n][0]]
                   and set(r["proven"]) & CWES[expected[n][0]])
    print(f"missed cases to review by hand (every point of that kind is proven on the model alone): {len(wrong)} {' '.join(wrong)}")
    if a.docs:
        if len(res) != len(expected):
            print("--docs needs a full run: the documentation was not changed", file=sys.stderr)
        else:
            write_docs(cards, res, __version__, a.timeout)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"bel": __version__, "timeout_per_entry_s": a.timeout, "helpers": a.helpers, "cases": res,
                       "direct": {"scorecard": cards["direct"][0], "average": cards["direct"][1]},
                       "any": {"scorecard": cards["cwes"][0], "average": cards["cwes"][1]}}, fh, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
