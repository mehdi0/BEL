"""
Secrets and indicators in source code (optional, `--secrets` / toggle in the web app).

This part is pattern matching, not formal verification: it looks for
  - secrets: private keys, cloud / SaaS tokens with a known format, JWTs, credentials inside
    connection strings, hard-coded passwords and high-entropy values assigned to secret-like names;
  - indicators: URLs, IP addresses and e-mail addresses (useful to map the attack surface).
Secret values are always MASKED in reports and exports (first 4 and last 2 characters); the web
app can reveal a value on demand, locally.
"""
import math
import os
import re

from .project import ALWAYS_SKIP, SKIP_DIRS, DEPS_DIRS

TEXT_EXT = {".c", ".h", ".cpp", ".hpp", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java", ".kt", ".go",
            ".rb", ".php", ".cs", ".rs", ".swift", ".scala", ".sh", ".bash", ".zsh", ".ps1", ".env", ".ini", ".cfg",
            ".conf", ".config", ".properties", ".toml", ".yaml", ".yml", ".json", ".xml", ".tf", ".tfvars", ".sql",
            ".gradle", ".pem", ".key", ".crt", ".txt", ".md", ".html", ".vue", ".svelte", ".dockerfile"}
TEXT_NAMES = {"Dockerfile", ".env", ".npmrc", ".pypirc", ".netrc", "docker-compose.yml", "docker-compose.yaml",
              "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "config"}

# (kind, severity, regex, description)
SECRET_PATTERNS = [
    ("private_key", "critical", re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
     "private key embedded in the code"),
    ("aws_access_key", "high", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b"), "AWS access key id"),
    ("aws_secret_key", "critical", re.compile(r"(?i)aws.{0,20}(?:secret|private).{0,20}['\"]([A-Za-z0-9/+=]{40})['\"]"),
     "AWS secret access key"),
    ("github_token", "critical", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
     "GitHub token"),
    ("gitlab_token", "critical", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), "GitLab personal access token"),
    ("slack_token", "high", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    ("slack_webhook", "high", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"), "Slack incoming webhook"),
    ("google_api_key", "high", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key"),
    ("stripe_key", "critical", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"), "Stripe live secret key"),
    ("openai_key", "critical", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,}\b"), "AI provider API key (OpenAI / Anthropic format)"),
    ("azure_storage_key", "critical", re.compile(r"AccountKey=[A-Za-z0-9+/=]{60,}"), "Azure storage account key"),
    ("twilio_key", "high", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "Twilio API key"),
    ("sendgrid_key", "high", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), "SendGrid API key"),
    ("npm_token", "high", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "npm access token"),
    ("jwt", "medium", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JSON Web Token"),
    ("url_credentials", "high", re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@'\"]{1,64}:([^@\s'\"/]{3,128})@[^\s'\"]+", re.I),
     "credentials inside a connection string / URL"),
]
ASSIGN_RX = re.compile(
    r"""(?ix)(?P<name>[a-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|
         client[_\-]?secret|auth[_\-]?key|credentials?|signing[_\-]?key|encryption[_\-]?key|salt)[a-z0-9_.\-]*)
         ['"]?\s*[:=]{1,2}\s*['"](?P<value>[^'"\s]{6,200})['"]""")
PLACEHOLDER_RX = re.compile(r"(?i)^(?:x+|\*+|\.+|changeme|change_me|password|secret|example|sample|dummy|test|todo|"
                            r"your[_\-]?.*|<.*>|\$\{.*\}|\{\{.*\}\}|%.*%|null|none|undefined|true|false|process\.env.*)$")
URL_RX = re.compile(r"\b(?:https?|wss?|ftp|s3|gs|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s'\"<>`)\]]+", re.I)
IPV4_RX = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])")
EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b")
IGNORE_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "test.com", "localhost", "domain.com", "email.com")
IGNORE_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}


def mask(v: str) -> str:
    if len(v) <= 8:
        return v[:1] + "*" * (len(v) - 1)
    return v[:4] + "*" * min(24, len(v) - 6) + v[-2:]


def entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())


def ip_scope(ip: str) -> str:
    a, b = (int(x) for x in ip.split(".")[:2])
    if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
        return "private"
    if a == 127:
        return "loopback"
    if a == 169 and b == 254:
        return "link-local / cloud metadata"
    if a >= 224:
        return "multicast / reserved"
    return "public"


def _files(root, include_tests, include_deps, exclude):
    if os.path.isfile(root):
        yield root
        return
    for d, dirs, files in os.walk(root):
        skip = ALWAYS_SKIP if include_deps else (SKIP_DIRS | DEPS_DIRS | ALWAYS_SKIP)
        dirs[:] = [x for x in dirs if x not in skip and x != ".git" and not any(x == e for e in exclude)
                   and (include_tests or x not in ("tests", "test", "__tests__"))]
        for f in files:
            ext = os.path.splitext(f)[1].lower()
            if ext in TEXT_EXT or f in TEXT_NAMES or f.startswith(".env"):
                if f.endswith((".map", ".min.js", ".lock")) or f in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
                    continue
                yield os.path.join(d, f)


def scan(root, include_tests=False, include_deps=False, exclude=(), max_files=20000):
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    secrets, indicators = [], {}
    n_files = 0
    for path in _files(root, include_tests, include_deps, exclude):
        n_files += 1
        if n_files > max_files:
            break
        try:
            if os.path.getsize(path) > 1_500_000:
                continue
            data = open(path, "rb").read()
        except OSError:
            continue
        if b"\x00" in data[:4096]:
            continue
        text = data.decode("utf-8", "replace")
        rel = os.path.relpath(path, base)
        lines = text.splitlines()
        is_doc = rel.lower().endswith((".md", ".txt", ".html"))
        for i, line in enumerate(lines, 1):
            if len(line) > 4000:
                line = line[:4000]
            seen_here = set()
            for kind, sev, rx, desc in SECRET_PATTERNS:
                for m in rx.finditer(line):
                    val = m.group(1) if m.groups() and m.group(1) else m.group(0)
                    if kind == "url_credentials" and PLACEHOLDER_RX.match(val):
                        continue
                    seen_here.add(m.span())
                    secrets.append({"kind": kind, "severity": sev, "description": desc, "file": rel, "line": i,
                                    "value": val, "masked": mask(val), "code": line.strip()[:160]})
            for m in ASSIGN_RX.finditer(line):
                val, name = m.group("value"), m.group("name")
                if PLACEHOLDER_RX.match(val) or any(a <= m.start("value") < b for a, b in seen_here):
                    continue
                if re.match(r"^[A-Za-z_][\w.]*\(", val) or val.startswith(("http://", "https://", "/", "./")):
                    continue
                ent = entropy(val)
                strong = ent >= 3.5 and len(val) >= 12
                if not strong and not re.search(r"(?i)pass|pwd", name):
                    continue
                secrets.append({"kind": "hardcoded_secret", "severity": "high" if strong else "medium",
                                "description": f"hard-coded value assigned to '{name}'" + (
                                    f" (entropy {ent:.1f} bits/char)" if strong else ""),
                                "file": rel, "line": i, "value": val, "masked": mask(val), "code": line.strip()[:160]})
            for kind, rx in (("url", URL_RX), ("ip", IPV4_RX), ("email", EMAIL_RX)):
                for m in rx.finditer(line):
                    v = m.group(0).rstrip(".,;")
                    if kind == "email" and (v.lower().endswith(IGNORE_EMAIL_DOMAINS) or re.search(r"\.(png|jpg|svg|js|ts)$", v)):
                        continue
                    if kind == "ip" and v in IGNORE_IPS:
                        continue
                    if kind == "url" and re.match(r"(?i)https?://(www\.)?(w3\.org|schemas\.|json-schema\.org|example\.(com|org))", v):
                        continue
                    key = (kind, v)
                    it = indicators.setdefault(key, {"kind": kind, "value": v, "count": 0, "locations": [],
                                                     "in_docs_only": True})
                    if kind == "ip":
                        it["scope"] = ip_scope(v)
                    if kind == "url":
                        host = re.sub(r"^[a-z0-9+.\-]+://", "", v, flags=re.I).split("/")[0].split("@")[-1]
                        it["host"] = host
                        it["internal"] = bool(re.match(r"(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|"
                                                       r"169\.254\.|[^.]+$|.*\.(internal|local|lan|corp)\b)", host, re.I))
                    it["count"] += 1
                    if not is_doc:
                        it["in_docs_only"] = False
                    if len(it["locations"]) < 20:
                        it["locations"].append({"file": rel, "line": i})
    # one entry per (file, line, value)
    uniq, seen = [], set()
    for s in secrets:
        k = (s["file"], s["line"], s["value"])
        if k not in seen:
            seen.add(k)
            uniq.append(s)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    uniq.sort(key=lambda s: (order.get(s["severity"], 9), s["file"], s["line"]))
    inds = sorted(indicators.values(), key=lambda x: (x["kind"], x["in_docs_only"], -x["count"], x["value"]))
    return {"files_scanned": n_files, "secrets": uniq, "indicators": inds}


_URL_CRED_RX = re.compile(r"(?P<pre>[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:)(?P<pw>[^@\s'\"]+)(?P<at>@)", re.I)


def _scrub(text, values):
    """Remove every secret value (and URL passwords) from a piece of text."""
    if not text:
        return text
    for v in values:
        if v and len(v) >= 4:
            text = text.replace(v, mask(v))
    return _URL_CRED_RX.sub(lambda m: m.group("pre") + "****" + m.group("at"), text)


def public(result, reveal=False):
    """Copy safe to share: secret values masked (also inside code lines and URLs) unless reveal=True."""
    if result is None:
        return None
    if reveal:
        return result
    vals = [s.get("value") for s in result["secrets"]]
    out = dict(result)
    out["secrets"] = [{k: (None if k == "value" else _scrub(v, vals) if k == "code" else v) for k, v in s.items()}
                      for s in result["secrets"]]
    inds = []
    for x in result.get("indicators", []):
        y = dict(x)
        y["value"] = _scrub(x["value"], vals)
        inds.append(y)
    out["indicators"] = inds
    return out
