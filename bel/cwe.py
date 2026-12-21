"""
CWE catalog (MITRE).

- `python3 -m bel update-cwe` downloads the full official catalog
  (https://cwe.mitre.org/data/xml/cwec_latest.xml.zip) and converts it into
  ~/.bel/cwe_catalog.json (id, name, abstraction, status, parents, description).
  A copy of the catalog ships in data/cwe_catalog.json and is used until then.
- Until the full catalog has been downloaded, a small built-in seed catalog
  (SEED) with the entries and hierarchy used by the default rules is used,
  so the tool also works offline.

The hierarchy is the "Research Concepts" view (View 1000), ChildOf relation,
preferring the parent with Ordinal="Primary".
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

MITRE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG_PATH = os.path.join(ROOT, "data", "cwe_catalog.json")          # shipped with the tool
USER_CATALOG = os.path.join(os.path.expanduser("~"), ".bel", "cwe_catalog.json")   # written by update-cwe

# minimal seed catalog: id -> (name, abstraction, primary parent in View 1000)
SEED = {
    98: ("Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')", "Variant", 706),
    915: ("Improperly Controlled Modification of Dynamically-Determined Object Attributes", "Base", 913),
    1321: ("Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')", "Variant", 915),
    1333: ("Inefficient Regular Expression Complexity", "Base", 407),
    407: ("Inefficient Algorithmic Complexity", "Class", 405),
    405: ("Asymmetric Resource Consumption (Amplification)", "Class", 400),
    400: ("Uncontrolled Resource Consumption", "Class", 664),
    611: ("Improper Restriction of XML External Entity Reference", "Base", 610),
    625: ("Permissive Regular Expression", "Base", 185),
    185: ("Incorrect Regular Expression", "Class", 697),
    697: ("Incorrect Comparison", "Pillar", None),
    942: ("Permissive Cross-domain Policy with Untrusted Domains", "Variant", 863),
    347: ("Improper Verification of Cryptographic Signature", "Base", 345),
    345: ("Insufficient Verification of Data Authenticity", "Class", 693),
    295: ("Improper Certificate Validation", "Base", 287),
    287: ("Improper Authentication", "Class", 284),
    489: ("Active Debug Code", "Base", 710),
    710: ("Improper Adherence to Coding Standards", "Pillar", None),
    328: ("Use of Weak Hash", "Base", 326),
    326: ("Inadequate Encryption Strength", "Class", 693),
    693: ("Protection Mechanism Failure", "Pillar", None),
    338: ("Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)", "Base", 330),
    330: ("Use of Insufficiently Random Values", "Class", 693),
    242: ("Use of Inherently Dangerous Function", "Base", 1177),
    1177: ("Use of Prohibited Code", "Class", 710),
    20: ("Improper Input Validation", "Class", 707),
    22: ("Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')", "Base", 706),
    74: ("Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')", "Class", 707),
    77: ("Improper Neutralization of Special Elements used in a Command ('Command Injection')", "Class", 74),
    78: ("Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')", "Base", 77),
    79: ("Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", "Base", 74),
    89: ("Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')", "Base", 943),
    94: ("Improper Control of Generation of Code ('Code Injection')", "Base", 74),
    113: ("Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Request/Response Splitting')", "Variant", 93),
    93: ("Improper Neutralization of CRLF Sequences ('CRLF Injection')", "Base", 74),
    117: ("Improper Output Neutralization for Logs", "Base", 116),
    116: ("Improper Encoding or Escaping of Output", "Class", 707),
    118: ("Incorrect Access of Indexable Resource ('Range Error')", "Class", 664),
    119: ("Improper Restriction of Operations within the Bounds of a Memory Buffer", "Class", 118),
    125: ("Out-of-bounds Read", "Base", 119),
    129: ("Improper Validation of Array Index", "Variant", 1285),
    134: ("Use of Externally-Controlled Format String", "Base", 668),
    284: ("Improper Access Control", "Pillar", None),
    285: ("Improper Authorization", "Class", 284),
    369: ("Divide By Zero", "Base", 682),
    190: ("Integer Overflow or Wraparound", "Base", 682),
    502: ("Deserialization of Untrusted Data", "Base", 913),
    601: ("URL Redirection to Untrusted Site ('Open Redirect')", "Base", 610),
    610: ("Externally Controlled Reference to a Resource in Another Sphere", "Class", 664),
    639: ("Authorization Bypass Through User-Controlled Key", "Base", 863),
    664: ("Improper Control of a Resource Through its Lifetime", "Pillar", None),
    668: ("Exposure of Resource to Wrong Sphere", "Class", 664),
    682: ("Incorrect Calculation", "Pillar", None),
    706: ("Use of Incorrectly-Resolved Name or Reference", "Class", 664),
    707: ("Improper Neutralization", "Pillar", None),
    787: ("Out-of-bounds Write", "Base", 119),
    862: ("Missing Authorization", "Class", 285),
    863: ("Incorrect Authorization", "Class", 285),
    913: ("Improper Control of Dynamically-Managed Code Resources", "Class", 664),
    918: ("Server-Side Request Forgery (SSRF)", "Base", 441),
    441: ("Unintended Proxy or Intermediary ('Confused Deputy')", "Class", 610),
    943: ("Improper Neutralization of Special Elements in Data Query Logic", "Class", 74),
    1285: ("Improper Validation of Specified Index, Position, or Offset in Input", "Base", 20),
    1336: ("Improper Neutralization of Special Elements Used in a Template Engine", "Base", 94),
}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_xml(data: bytes) -> dict:
    """Convert the MITRE XML catalog (schema cwe-7 or cwe-8) into a dict."""
    root = ET.fromstring(data)
    out = {"version": root.get("Version", "?"), "date": root.get("Date", "?"),
           "source": "MITRE", "weaknesses": {}}
    for el in root.iter():
        if _local(el.tag) != "Weakness":
            continue
        try:
            wid = int(el.get("ID"))
        except (TypeError, ValueError):
            continue
        parents, primary = [], None
        desc = ""
        for ch in el:
            t = _local(ch.tag)
            if t == "Description":
                desc = " ".join("".join(ch.itertext()).split())
            elif t == "Related_Weaknesses":
                for rw in ch:
                    if _local(rw.tag) != "Related_Weakness" or rw.get("Nature") != "ChildOf":
                        continue
                    if rw.get("View_ID") != "1000":
                        continue
                    pid = int(rw.get("CWE_ID"))
                    parents.append(pid)
                    if rw.get("Ordinal") == "Primary":
                        primary = pid
        out["weaknesses"][str(wid)] = {
            "name": el.get("Name", ""), "abstraction": el.get("Abstraction", ""),
            "status": el.get("Status", ""), "parents": parents,
            "primary_parent": primary if primary is not None else (parents[0] if parents else None),
            "description": desc[:400],
        }
    return out


def _download(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=120) as r:
            return r.read()
    except Exception as e:                       # common on macOS: missing Python certificates
        if shutil.which("curl"):
            with tempfile.TemporaryDirectory() as d:
                fn = os.path.join(d, "cwe.zip")
                subprocess.run(["curl", "-fsSL", "-o", fn, url], check=True, timeout=300)
                return open(fn, "rb").read()
        raise RuntimeError(f"download failed: {e}")


def update(url: str = MITRE_URL, path: str = USER_CATALOG) -> dict:
    raw = _download(url)
    if raw[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(raw))
        name = next(n for n in z.namelist() if n.endswith(".xml"))
        raw = z.read(name)
    cat = parse_xml(raw)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cat, fh, ensure_ascii=False)
    return cat


class Catalog:
    def __init__(self, data: dict):
        self.data = data
        self.w = data["weaknesses"]

    @classmethod
    def load(cls, path: str = None) -> "Catalog":
        if path is None:
            path = USER_CATALOG if os.path.exists(USER_CATALOG) else CATALOG_PATH
        if os.path.exists(path):
            return cls(json.load(open(path, encoding="utf-8")))
        seed = {str(k): {"name": n, "abstraction": a, "status": "seed",
                         "parents": [p] if p else [], "primary_parent": p, "description": ""}
                for k, (n, a, p) in SEED.items()}
        return cls({"version": "seed", "date": "-", "source": "SEED (built-in minimal catalog)",
                    "weaknesses": seed})

    @property
    def label(self) -> str:
        d = self.data
        return f"{d['source']}" + (f" v{d['version']}" if d['version'] != 'seed' else '') + f" ({len(self.w)} entries)"

    def exists(self, cid) -> bool:
        return str(cid) in self.w

    def name(self, cid) -> str:
        e = self.w.get(str(cid))
        return e["name"] if e else "(not in the catalog)"

    def abstraction(self, cid) -> str:
        e = self.w.get(str(cid))
        return e["abstraction"] if e else "?"

    def chain(self, cid, limit=8) -> list:
        """Chain to the root along the primary parent: [78, 77, 74, 707]."""
        out, cur = [], cid
        while cur is not None and len(out) < limit and str(cur) in self.w:
            out.append(int(cur))
            cur = self.w[str(cur)].get("primary_parent")
        if cur is not None and int(cur) not in out and len(out) < limit:
            out.append(int(cur))
        return out
