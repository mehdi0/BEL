"""
SARIF 2.1.0 output, the format read by GitHub code scanning, GitLab and most IDEs.

Every exploitable finding (SAT) becomes a result, with:
  - the vulnerable point as its location,
  - the whole path (entry point -> sink) as a code flow,
  - witness, minimal conditions and fix in the message and in the properties.
Proven-safe and undecided points are not results: SARIF has no notion of a proof.
"""
from __future__ import annotations

import json

from . import __version__, attack
from .agent import fingerprint

INFO_URI = "https://github.com/mehdi0/BEL"


def _level(confidence: str) -> str:
    return "error" if confidence == "high" else "warning"


def _rule_of(f) -> tuple[str, dict]:
    cls = f.cls or {}
    rid = cls.get("id") or f.rule
    name = cls.get("name") or f.rule
    rule = {
        "id": rid,
        "name": "".join(w.capitalize() for w in str(name).replace("'", "").split()[:8]) or rid,
        "shortDescription": {"text": str(name)},
        "fullDescription": {"text": f"{name}. Reported by BEL only when the SMT solver finds a concrete input "
                                    f"that reaches the vulnerable point (SAT)."},
        "properties": {"tags": ["security"]},
    }
    cwe = cls.get("cwe")
    if cwe:
        rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{cwe}.html"
        rule["properties"]["tags"].append(f"external/cwe/cwe-{cwe}")
    return rid, rule


def sarif_report(R, show_all: bool = False) -> str:
    rules, index, results = [], {}, []
    for i, an, f in R.findings(show_all):
        rel = an.m.rel
        rid, rule = _rule_of(f)
        if rid not in index:
            index[rid] = len(rules)
            rules.append(rule)
        code = an.m.line_text(f.file, f.line)
        vec = attack.describe(f)
        props = rules[index[rid]]["properties"]                      # GitHub reads the severity from the rule
        props["security-severity"] = str(max(float(props.get("security-severity", 0)), vec["score"]))
        wit = "; ".join(f"{k} = {v}" for k, (cat, v) in f.witness.items() if cat == "attacker")
        cond = [c for k in ("attacker", "auth", "state") for c in f.conditions.get(k, [])]
        msg = f"{rule['shortDescription']['text']} at {rel(f.file)}:{f.line}"
        if f.power:
            msg += f". {f.power}"
        if wit:
            msg += f". Witness: {wit}"
        if f.guard:
            msg += f". Fix: {f.guard}"
        steps = [{"location": {
            "physicalLocation": {"artifactLocation": {"uri": rel(a), "uriBaseId": "SRCROOT"},
                                 "region": {"startLine": max(1, int(b or 1))}},
            "message": {"text": f"{fn or ''}: {n}".strip(": ")}}}
            for a, b, n, k, fn in f.trace]
        fp = fingerprint(an, f)
        results.append({
            "ruleId": rid,
            "ruleIndex": index[rid],
            "level": _level(f.confidence),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": rel(f.file), "uriBaseId": "SRCROOT"},
                "region": {"startLine": max(1, int(f.line or 1)), "snippet": {"text": code}}}}],
            "codeFlows": [{"threadFlows": [{"locations": steps}]}] if steps else [],
            "partialFingerprints": {"belSink/v1": fp},
            "properties": {
                "confidence": f.confidence,
                "evidence": f.evidence,
                "entry": f.entry,
                "conditions": cond,
                "witness": {k: v for k, (cat, v) in f.witness.items() if cat == "attacker"},
                "reproducer": f.reproducer,
                "attackVector": vec,
                "features": f.features,
            },
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "BEL", "version": __version__, "semanticVersion": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "originalUriBaseIds": {"SRCROOT": {"description": {"text": "root of the analysed folder"}}},
            "results": results,
            "properties": {"verdict": R.verdict()},
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False, default=str)
