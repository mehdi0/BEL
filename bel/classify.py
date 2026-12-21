"""
Dynamic classification of violations.

The engine only emits the *features* of a violation, for example:
    {"property": "bounds", "op": "write", "memory": "unsafe", "lang": "c"}
The rules in specs/classification.json (data, not code) map them to a CWE;
name, hierarchy and abstraction come from the MITRE catalog.

Outcome:
  - "specific":     precise rule (e.g. 787 Out-of-bounds Write)
  - "generic":      fallback rule (e.g. 119 generic memory error)
  - "explicit":     CWE forced by the spec author for that rule
  - "unclassified": no rule applies; the raw features are reported
"""
import json
import os

from .cwe import Catalog

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_PATH = os.path.join(ROOT, "specs", "classification.json")


class Classifier:
    def __init__(self, catalog: Catalog = None, rules_path: str = RULES_PATH):
        self.catalog = catalog or Catalog.load()
        self.rules = json.load(open(rules_path, encoding="utf-8"))["rules"]

    @staticmethod
    def _matches(when: dict, feats: dict) -> bool:
        for k, v in when.items():
            fv = feats.get(k)
            if isinstance(v, list):
                if fv not in v:
                    return False
            elif fv != v:
                return False
        return True

    def _entry(self, cwe: int, match: str, rule: str = "") -> dict:
        cat = self.catalog
        return {
            "cwe": cwe,
            "id": f"CWE-{cwe}",
            "name": cat.name(cwe),
            "abstraction": cat.abstraction(cwe),
            "chain": cat.chain(cwe),
            "chain_names": [f"CWE-{c} {cat.name(c)}" for c in cat.chain(cwe)],
            "match": match,
            "rule": rule,
            "in_catalog": cat.exists(cwe),
        }

    def classify(self, features: dict, explicit_cwe=None) -> dict:
        if explicit_cwe:
            return self._entry(int(str(explicit_cwe).replace("CWE-", "")), "explicit", "spec")
        for r in self.rules:
            if self._matches(r.get("when", {}), features):
                return self._entry(int(r["cwe"]), "generic" if r.get("generic") else "specific",
                                   r.get("name", ""))
        return {"cwe": None, "id": "UNCLASSIFIED", "name": "violation with no classification rule",
                "abstraction": "-", "chain": [], "chain_names": [], "match": "unclassified",
                "rule": "", "in_catalog": False,
                "features": features}
