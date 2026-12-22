"""
How the analysed software is made, read from its code only: entry points and their protection, components, calls between
them, and the systems outside the code that it talks to.

Nothing is guessed about what the code does not show: a load balancer, a proxy or a network rule never appears. An outside
system is a closed box with the name the code gives it (a library, a host, an environment variable) and the lines that use it.
"""
from __future__ import annotations

import os
import re

from . import ir

# ------------------------------------------------------------------ outside systems
# library named in an import -> (kind, name). The first match wins.
LIBRARIES = [(re.compile(rx, re.I), kind, name) for rx, kind, name in [
    (r"psycopg|asyncpg|node-postgres|\bpg\b|\bpq\b|pgx|npgsql|org\.postgresql", "database", "PostgreSQL"),
    (r"pymysql|mysqldb|mysql|mariadb|mysqli", "database", "MySQL"),
    (r"sqlite", "database", "SQLite"),
    (r"pymongo|\bmotor\b|mongoose|mongodb|mongoid", "database", "MongoDB"),
    (r"sqlclient|pyodbc|mssql|tedious|sqlserver", "database", "SQL Server"),
    (r"cx_oracle|oracledb|oracle\.jdbc", "database", "Oracle"),
    (r"elasticsearch|opensearch", "search", "Elasticsearch"),
    (r"cassandra", "database", "Cassandra"),
    (r"\bneo4j", "database", "Neo4j"),
    (r"firebase", "cloud", "Firebase"),
    (r"supabase", "cloud", "Supabase"),
    (r"\bredis\b|ioredis|jedis|lettuce", "cache", "Redis"),
    (r"memcache", "cache", "Memcached"),
    (r"kafka", "queue", "Kafka"),
    (r"\bpika\b|amqp|rabbitmq", "queue", "RabbitMQ"),
    (r"\bcelery\b|bullmq|\bbull\b|sidekiq|resque", "queue", "Job queue"),
    (r"\bnats\b", "queue", "NATS"),
    (r"stripe", "payment", "Stripe"),
    (r"paypal", "payment", "PayPal"),
    (r"braintree", "payment", "Braintree"),
    (r"sendgrid", "mail", "SendGrid"),
    (r"mailgun", "mail", "Mailgun"),
    (r"smtplib|nodemailer|javax\.mail|jakarta\.mail|net/smtp|phpmailer|flask_mail|System\.Net\.Mail|actionmailer", "mail", "Mail server (SMTP)"),
    (r"twilio", "message", "Twilio"),
    (r"slack", "message", "Slack"),
    (r"telegram|telebot|telegraf", "message", "Telegram"),
    (r"openai", "llm", "OpenAI"),
    (r"anthropic", "llm", "Anthropic"),
    (r"google\.generativeai|google\.genai|@google/gen", "llm", "Google Gemini"),
    (r"ollama", "llm", "Ollama"),
    (r"litellm|langchain|llama_index|llamaindex", "llm", "Language model"),
    (r"hvac|vault", "secrets", "Vault"),
    (r"\bldap3?\b|ldapjs|javax\.naming\.directory|spring-ldap|DirectoryServices", "directory", "LDAP directory"),
    (r"paramiko|\bssh2?\b|jsch", "remote", "SSH server"),
    (r"ftplib|basic-ftp|FTPClient", "remote", "FTP server"),
    (r"paho|\bmqtt\b", "queue", "MQTT broker"),
    (r"sentry", "monitoring", "Sentry"),
    (r"datadog|ddtrace", "monitoring", "Datadog"),
    (r"auth0", "identity", "Auth0"),
    (r"keycloak", "identity", "Keycloak"),
    (r"okta", "identity", "Okta"),
    (r"kubernetes", "cloud", "Kubernetes API"),
    (r"\bdocker\b|dockerode", "cloud", "Docker"),
    (r"java\.sql|javax\.sql|springframework\.jdbc|javax\.persistence|jakarta\.persistence|sqlalchemy|django\.db|sequelize|"
     r"typeorm|\bknex\b|prisma|\bgorm\b|database/sql|sqlx|\bdiesel\b|EntityFrameworkCore|Dapper|activerecord|Illuminate.*DB",
     "database", "SQL database"),
]]
AWS = re.compile(r"(?:@aws-sdk/client-|software\.amazon\.awssdk\.services\.|com\.amazonaws\.services\.|aws-sdk-go(?:-v2)?/service/|"
                 r"boto3\.(?:client|resource)\(\s*[\"'])([a-z0-9-]+)", re.I)
GCP = re.compile(r"(?:google\.cloud[. ](?:import )?|@google-cloud/|cloud\.google\.com/go/|com\.google\.cloud\.)([a-z_0-9-]+)", re.I)
AZURE = re.compile(r"(?:azure\.|@azure/|com\.azure\.|Azure\.)([A-Za-z_.0-9-]+)")
IMPORT = re.compile(r"^\s*(?:import\b|from\s+\S+\s+import|use\s|using\s|#include|require(?:_once|_relative)?\b|include\b|extern crate|"
                    r"(?:const|let|var)\s.*\brequire\(|\}?\s*from\s+[\"']|_?\s*\"[\w./-]+\"\s*$|\w+\s+\"[\w./-]+\"\s*$)")
CLOUD_LINE = re.compile(r"boto3\.(?:client|resource)\(")
URL = re.compile(r"\b(https?|wss?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?|ldaps?|ftp|smtps?|kafka|nats|mqtt)://"
                 r"([^\s\"'`<>{}$)\\]+)", re.I)
ENV = re.compile(r"(?:os\.environ(?:\.get)?[\[(]\s*[\"']|os\.getenv\(\s*[\"']|process\.env\.|process\.env\[\s*[\"']|getenv\(\s*[\"']|"
                 r"ENV\[\s*[\"']|ENV\.fetch\(\s*[\"']|System\.getenv\(\s*\"|env\(\s*[\"']|os\.Getenv\(\s*\"|env::var\(\s*\"|"
                 r"GetEnvironmentVariable\(\s*\"|@Value\(\s*\"\$\{)([A-Za-z_][\w.-]*)")
ENV_ADDRESS = re.compile(r"((?<!C)URL|URI|HOST|ENDPOINT|ADDR|ADDRESS|SERVER|DSN|BASE|DOMAIN|WEBHOOK|BUCKET|QUEUE|TOPIC|BROKER)", re.I)
COMMENT = re.compile(r"""(?<![:"'\w/])//|/\*|(?<=\s)#\s""")
LOCAL_HOST = re.compile(r"^(localhost|127\.|0\.0\.0\.0|\[?::1|example\.(com|org|net)|.*\.(?:example|invalid|test)$|www\.w3\.org|schemas?\.|.*\.dtd|"
                        r"json-schema\.org|xmlns)", re.I)
SCHEME_KIND = {"http": "http", "https": "http", "ws": "http", "wss": "http", "postgres": "database", "postgresql": "database",
               "mysql": "database", "mongodb": "database", "mongodb+srv": "database", "redis": "cache", "rediss": "cache",
               "amqp": "queue", "amqps": "queue", "kafka": "queue", "nats": "queue", "mqtt": "queue", "ldap": "directory",
               "ldaps": "directory", "ftp": "remote", "smtp": "mail", "smtps": "mail"}
# something in the project that may protect every request: "no check seen" on one entry point is then "to verify"
GLOBAL_AUTH = re.compile(r"SecurityFilterChain|HttpSecurity|WebSecurityConfigurerAdapter|@EnableWebSecurity|\.before_request\b|"
                         r"\b(?:app|server|router|r|e|engine)\.(?:use|Use|UseMiddleware)\([^)]*(?:auth|jwt|passport|session|guard|login)|"
                         r"UseAuthentication\(|UseAuthorization\(|LoginRequiredMiddleware|AuthenticationMiddleware|APP_GUARD|"
                         r"useGlobalGuards|DEFAULT_PERMISSION_CLASSES|web\.xml|\bauthMiddleware\(|clerkMiddleware|RequireAuthorization\(",
                         re.I)
MAX_FUNCTIONS = 400


def _mask(url):
    """host[:port][/name] of a connection string, never the user or the password."""
    return re.sub(r"^[^/@]*@", "", url).split("?")[0].split("#")[0].rstrip("/.,;")


# ------------------------------------------------------------------ entry points
def _kind(fn, lang):
    d = fn.decorators
    if fn.qualname.startswith("TOOL ") or any(re.search(r"(^|\.)(tool|call_tool|function_tool)$|route:TOOL|^(McpTool|Tool|McpServerTool|"
                                                        r"KernelFunction)\b", x) for x in d):
        return "tool"
    if any(x.startswith("route:") for x in d) or getattr(fn, "http_routes", None) or \
            any(re.search(r"\.(route|get|post|put|delete|patch|api_route|websocket)$|^api_view$", x) for x in d):
        return "http"
    if any(re.search(r"\.(task|on_event|command)$|^(MessagePattern|EventPattern|KafkaListener|RabbitListener|JmsListener)", x) for x in d):
        return "command" if any(x.endswith(".command") for x in d) else "message"
    if fn.name in ("main", "Main", "wmain", "WinMain"):
        return "command"
    return "function"


def _where(fn):
    """(method, path) from the routes the front end read, or from the label 'GET /x -> handler'."""
    r = getattr(fn, "http_routes", None)
    if r:
        return r[0][0], r[0][1]
    m = re.match(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|ANY|ALL|ACTION|DOGET|DOPOST|DOPUT|DODELETE|SERVICE|REQUEST)\s+(\S.*?)(?: -> .*)?$",
                 fn.qualname or "", re.I)
    if m:
        return m.group(1).upper().replace("DO", "", 1) if m.group(1).upper().startswith("DO") else m.group(1).upper(), m.group(2)
    return "", ""


def _protection(an, fn, reach, global_auth):
    """('protected' | 'none' | 'verify' | 'local', by what)"""
    deco = next((d for d in fn.decorators if any(rx.search(d) for rx in an._auth_deco_rx)), "")
    if deco:
        return "protected", deco
    az = an._checks("authz")
    names = an._lang_list(az[0].get("auth_checks")) if az else []
    for g in reach:
        for x in ir.walk(g.body):
            if isinstance(x, ir.Call) and not x.func.startswith("__"):
                last = x.func.split(".")[-1]
                if an._match(x.func, names) or any(rx.search(last) for rx in an._auth_call_rx):
                    return "protected", f"{x.func}() at {an.m.rel(g.file)}:{x.line}"
    for x in ir.walk(fn.body):                                        # if not session.get("user"): ...
        if isinstance(x, ir.If):
            for y in ir.walk(x.cond):
                nm = y.id if isinstance(y, ir.Name) else (y.func + " " + " ".join(ir.fmt(a) for a in y.args)) if isinstance(y, ir.Call) else ""
                if nm and an._is_auth_name(nm):
                    return "protected", f"condition on {nm[:60]} at {an.m.rel(fn.file)}:{x.line}"
    if global_auth:
        return "verify", f"no check on this path, but {global_auth} may cover it"
    return "none", ""


# ------------------------------------------------------------------ the call graph
class _Graph:
    def __init__(self, an):
        self.an = an
        self.fns = list(an._all_functions())
        self.by = {}
        for f in self.fns:
            self.by.setdefault(f.name, []).append(f)
        self.edges = {}

    def callees(self, f):
        if id(f) in self.edges:
            return self.edges[id(f)]
        out = []
        for x in ir.walk(f.body):
            if isinstance(x, ir.Call):
                g = self._resolve(x.func, f)
            elif isinstance(x, ir.Name) and x.id.startswith("__fnref__:"):
                g = self.an.m.functions.get(x.id[len("__fnref__:"):])
            else:
                continue
            if g is not None and g is not f:
                out.append((g, x.line))
        self.edges[id(f)] = out
        return out

    def _resolve(self, func, caller):
        parts = [p for p in func.split(".") if p and p != "__method__"]
        if not parts:
            return None
        if parts[-1] in self.an.m.classes:
            return self.an.m.classes[parts[-1]].get("__init__")
        c = self.by.get(parts[-1], [])
        if len(c) > 1:
            own = [g for g in c if g.cls and g.cls == caller.cls and parts[0] in ("self", "this", "cls")] or \
                [g for g in c if g.cls and len(parts) > 1 and g.cls.lower() == re.sub(r"\W", "", parts[-2]).lower()] or \
                [g for g in c if g.file == caller.file]
            c = own if len(own) == 1 else c
        return c[0] if len(c) == 1 and not (c[0].cls and len(parts) == 1 and c[0].cls != caller.cls) else None

    def reach(self, f):
        seen, todo, out = {id(f)}, [f], []
        while todo:
            g = todo.pop(0)
            out.append(g)
            for h, _ in self.callees(g):
                if id(h) not in seen:
                    seen.add(id(h))
                    todo.append(h)
        return out


# ------------------------------------------------------------------ components
def _component_names(files):
    """{relative file: component}: folders, split until the picture says something (at most 14 boxes)."""
    dirs = {f: f.split("/")[:-1] for f in files}

    def groups(depth):
        g = {}
        for f, d in dirs.items():
            k = depth.get(tuple(d[:1]), 1)
            g.setdefault("/".join(d[:k]) if d else "", []).append(f)
        return g
    if len({tuple(d) for d in dirs.values()}) <= 1:
        return {f: f.rsplit("/", 1)[-1] if len(files) <= 16 else (os.path.dirname(f) or ".") for f in files}
    depth = {}
    g = groups(depth)
    for _ in range(12):
        # split the biggest group that has folders inside it
        big = sorted((k for k, v in g.items() if k and len({tuple(dirs[f][:k.count('/') + 2]) for f in v}) > 1
                      or k and all(len(dirs[f]) > k.count("/") + 1 for f in v)), key=lambda k: -len(g[k]))
        if not big:
            break
        top = (big[0].split("/")[0],)
        old = depth.get(top, 1)
        depth[top] = old + 1
        ng = groups(depth)
        if len(ng) > 14 and len(g) > 2:
            depth[top] = old
            break
        g = ng
    out = {}
    for k, v in g.items():
        for f in v:
            out[f] = k or f.rsplit("/", 1)[-1]
    # shorter names: without the folders every component shares
    names = sorted(set(out.values()))
    return {f: _short(n, names) for f, n in out.items()}


def _short(name, names):
    for k in range(1, name.count("/") + 2):
        s = "/".join(name.split("/")[-k:])
        if sum(1 for n in names if n == s or n.endswith("/" + s)) == 1:
            return s
    return name


# ------------------------------------------------------------------ the whole picture
def entry_points(R) -> list:
    return build(R)["entry_points"]


def build(R) -> dict:
    if getattr(R, "_arch", None) is None:
        R._arch = _build(R)
    return R._arch


def _build(R):
    fid, functions, calls, entries, ext = {}, [], [], [], {}
    files = sorted({an.m.rel(f).replace(os.sep, "/") for _, an in R.analyzers for f in an.m.files})
    comp_of = _component_names(files)
    comps = {}

    def comp(rel, lang=""):
        name = comp_of.get(rel, rel)
        c = comps.setdefault(name, {"id": "c:" + name, "name": name, "files": set(), "functions": 0, "langs": set(), "entries": 0,
                                    "sites": 0, "findings": set()})
        c["files"].add(rel)
        if lang:
            c["langs"].add(lang)
        return c
    findings = [(i, an, f) for i, an, f in R.findings()]
    glob = _global_auth(R)
    finding_fn = {}
    for i, an, f in findings:
        for a, b, _, k, name in f.trace:
            finding_fn.setdefault((an.m.rel(a), name), set()).add(i)
    sites = {}
    for _, an in R.analyzers:
        for (rule, file, line), v in an.sites.items():
            sites.setdefault((an.m.rel(file), v.get("func", "")), set()).add((rule, line))

    for lang, an in R.analyzers:
        g = _Graph(an)
        rel = lambda f: an.m.rel(f).replace(os.sep, "/")                   # noqa: E731
        for f in g.fns:
            fid[id(f)] = f"f{len(fid)}"
            c = comp(rel(f.file), lang)
            c["functions"] += 1
            si = sites.get((rel(f.file), f.name), set())
            fi = finding_fn.get((rel(f.file), f.name), set())
            c["sites"] += len(si)
            c["findings"] |= fi
            label = f.name if not f.name.startswith("<") else f"{'callback' if '<anon>' in f.name or 'lambda' in f.name else f.name.split('@')[0]} L{f.line}"
            functions.append({"id": fid[id(f)], "name": (f.cls + "." if f.cls and "." not in label else "") + label, "file": rel(f.file),
                              "line": f.line, "component": c["id"], "sites": len(si), "findings": sorted(fi), "entry": None})
        by_id = {x["id"]: x for x in functions}
        for f in g.fns:
            for h, line in g.callees(f):
                calls.append({"from": fid[id(f)], "to": fid[id(h)], "line": line})
        chosen = [e for e, _ in an._entry_list or an.select_entries()]
        rules = getattr(an, "_rule_entries", set())
        listed = [e for e in chosen if id(e) in rules or not getattr(e, "nested", False)]
        for e in listed:
            kind = _kind(e, lang)
            meth, path = _where(e)
            reach = g.reach(e)
            state, by = ("local", "started by someone with access to the machine") if kind == "command" else _protection(an, e, reach, glob)
            fi = sorted({i for i, a2, f in findings if a2 is an and f.entry_file == e.file and f.entry in (e.qualname, e.name)})
            n = sum(len(sites.get((rel(x.file), x.name), ())) for x in reach)
            item = {"id": f"e{len(entries)}", "kind": kind, "method": meth, "path": path, "name": e.qualname or e.name, "file": rel(e.file),
                    "line": e.line, "lang": lang, "params": [p.name for p in e.params if not p.name.startswith("__")], "protection": state,
                    "protected_by": by, "sites": n, "findings": fi, "function": fid[id(e)], "component": comp(rel(e.file))["id"],
                    "declared": id(e) in rules}
            entries.append(item)
            by_id[fid[id(e)]]["entry"] = item["id"]
            comp(rel(e.file))["entries"] += 1
        _outside(an, g, rel, fid, ext)

    links = {}

    def link(a, b, kind, fn_from=None):
        k = (a, b)
        x = links.setdefault(k, {"from": a, "to": b, "kind": kind, "count": 0})
        x["count"] += 1
    comp_id = {x["id"]: x["component"] for x in functions}
    for c in calls:
        a, b = comp_id[c["from"]], comp_id[c["to"]]
        if a != b:
            link(a, b, "call")
    actors = {"http": ("a:user", "Users", "HTTP requests"), "tool": ("a:agent", "AI agent", "tool calls"),
              "command": ("a:shell", "Command line", "arguments and input"), "message": ("a:queue", "Messages", "events and jobs"),
              "function": ("a:caller", "Callers", "functions with no caller in the code")}
    used = {}
    declared = any(e["kind"] != "function" for e in entries)
    for e in entries:
        if e["kind"] == "function" and declared and not e["findings"]:
            continue
        aid, name, note = actors[e["kind"]]
        used[aid] = {"id": aid, "name": name, "note": note}
        link(aid, e["component"], "entry")
    outside = []
    for x in ext.values():
        for u in x["uses"]:
            link(comp(u["file"])["id"], x["id"], "outside")
        x["uses"] = x["uses"][:40]
        x["config"] = sorted(x["config"])
        outside.append(x)
    red = {}                                              # (from, to) -> the findings that go through the link
    hit = {}
    for i, an, f in findings:
        for ab in _finding_links(an, f, comp_of):
            red.setdefault(ab, set()).add(i)
        hit.setdefault((an.m.rel(f.file).replace(os.sep, "/"), f.line), set()).add(i)
    for e in entries:
        red.setdefault((actors[e["kind"]][0], e["component"]), set()).update(e["findings"])
    for x in outside:
        for u in x["uses"]:
            red.setdefault((comp(u["file"])["id"], x["id"]), set()).update(hit.get((u["file"], u["line"]), ()))
    for x in links.values():
        x["findings"] = sorted(red.get((x["from"], x["to"]), ()))
        x["finding"] = bool(x["findings"])
    functions = _limit(functions, calls)
    keep = {x["id"] for x in functions}
    return {"name": os.path.basename(os.path.abspath(R.proj.root)) or "software", "entry_points": entries,
            "components": [{**c, "files": sorted(c["files"]), "langs": sorted(c["langs"]), "findings": sorted(c["findings"])}
                           for c in comps.values()],
            "actors": list(used.values()), "outside": sorted(outside, key=lambda x: (-len(x["uses"]), x["name"])),
            "links": list(links.values()), "functions": functions,
            "scanned": any(an.entries_done for _, an in R.analyzers), "calls": _unique([c for c in calls if c["from"] in keep and c["to"] in keep]), "global_auth": glob}


def _unique(calls):
    seen = {}
    for c in calls:
        seen.setdefault((c["from"], c["to"]), c)
    return list(seen.values())


def _limit(functions, calls):
    """Keeps the page light on big projects: entry points, sensitive points and findings first."""
    if len(functions) <= MAX_FUNCTIONS:
        return functions
    deg = {}
    for c in calls:
        deg[c["from"]] = deg.get(c["from"], 0) + 1
        deg[c["to"]] = deg.get(c["to"], 0) + 1
    order = sorted(functions, key=lambda x: (not x["findings"], not x["entry"], not x["sites"], -deg.get(x["id"], 0)))
    return order[:MAX_FUNCTIONS]


def _finding_links(an, f, comp_of):
    prev = None
    for a, _, _, k, name in f.trace:
        if k not in ("entry", "call", "sink"):
            continue
        fn = an.m.functions.get(name)
        c = "c:" + comp_of.get(an.m.rel(fn.file if fn is not None and k != "sink" else a).replace(os.sep, "/"), "")
        if prev and prev != c:
            yield prev, c
        prev = c


def _global_auth(R):
    for _, an in R.analyzers:
        for file, lines in an.m.files.items():
            for n, text in enumerate(lines, 1):
                m = GLOBAL_AUTH.search(text)
                if m and not text.lstrip().startswith(("//", "#", "*", "import ", "using ", "from ")):
                    return f"{m.group(0).strip('(. ')[:50]} ({an.m.rel(file)}:{n})"
    return ""


def _outside(an, g, rel, fid, ext):
    def box(kind, name, sure=True):
        return ext.setdefault((kind, name), {"id": f"x:{kind}:{name}", "kind": kind, "name": name, "named": sure, "uses": [],
                                             "config": set()})

    def use(b, file, line, fn=None):
        item = {"file": rel(file), "line": line, "code": an.m.line_text(file, line)[:140], "function": fid.get(id(fn)) if fn else None}
        if not any(u["file"] == item["file"] and u["line"] == line for u in b["uses"]):
            b["uses"].append(item)

    libs = {}                                                          # file -> boxes imported there
    env_boxes = {}
    for file, lines in an.m.files.items():
        for n, text in enumerate(lines, 1):
            s = text.strip()
            if not s or s.startswith(("//", "*", "/*", "<!--")) or (s.startswith("#") and not s.startswith("#include")):
                continue
            if IMPORT.match(text) or CLOUD_LINE.search(text):
                hit = None
                m = AWS.search(text)
                if m:
                    hit = box("cloud", "AWS " + m.group(1).replace("-", " ").upper())
                m = None if hit else GCP.search(text)
                if m:
                    hit = box("cloud", "Google Cloud " + m.group(1).replace("_", " "))
                m = None if hit else AZURE.search(text)
                if m and re.search(r"storage|identity|keyvault|cosmos|servicebus|eventhub|openai|search|functions", m.group(1), re.I):
                    hit = box("cloud", "Azure " + m.group(1).split(".")[0].replace("_", " "))
                if not hit:
                    k = next(((kind, name) for rx, kind, name in LIBRARIES if rx.search(text)), None)
                    hit = box(*k) if k else None
                if hit and not re.search(r"from\s+['\"]\.{1,2}/|from\s+\.", text):
                    use(hit, file, n)
                    libs.setdefault(file, []).append(hit)
            rem = COMMENT.search(text)                                   # an address in a comment is not a system in use
            code = text[:rem.start()] if rem else text
            for m in URL.finditer(code):
                host = _mask(m.group(2))
                if not host or LOCAL_HOST.match(host):
                    continue
                kind = SCHEME_KIND.get(m.group(1).lower(), "http")
                use(box(kind, host.split("/")[0] if kind == "http" else host), file, n)
            for m in ENV.finditer(code):
                if ENV_ADDRESS.search(m.group(1)) and not re.match(r"^(HOST|PORT|BASE_?DIR|HOSTNAME|SERVER_NAME)$", m.group(1), re.I):
                    env_boxes.setdefault(m.group(1), []).append((file, n))
    known = [b for b in ext.values()]
    for name, places in env_boxes.items():
        low = re.sub(r"[^a-z]", "", name.lower())
        b = next((b for b in known if len(re.sub(r"[^a-z]", "", b["name"].lower().split("(")[0])) > 3
                  and re.sub(r"[^a-z]", "", b["name"].lower().split("(")[0])[:5] in low), None) or \
            (next((b for b in known if b["kind"] == "database"), None) if re.search(r"DATABASE|\bDB_|SQL|DSN", name, re.I) else None)
        if b is None:
            kind = "database" if re.search(r"DATABASE|DB_|DSN", name, re.I) else "queue" if re.search(r"QUEUE|TOPIC|BROKER", name, re.I) \
                else "cloud" if re.search(r"BUCKET", name, re.I) else "http"
            b = box(kind, name, sure=False)                       # only the name of its setting is known
        b["config"].add(name)
        for file, n in places:
            use(b, file, n)
    # the calls: every query goes to the database, every model call to the model, and so on
    sinks = {c.get("sink_kind"): an._lang_list(c.get("sinks")) for c in an._checks("taint")}
    nosql = [p for c in an._checks("nosql") for p in an._lang_list(c.get("sinks"))]
    llm = an._lang_list(an.spec.get("sources", {}).get("llm_calls"))
    progs = next((c.get("sinks") for c in an._checks("arg_injection")), {})
    run = an._lang_list(progs)

    def pick(kinds, file, default):
        b = next((b for b in libs.get(file, ()) if b["kind"] in kinds), None) or \
            next((b for b in ext.values() if b["kind"] in kinds and b["named"]), None)
        return b or (box(*default, sure=False) if default else None)
    for f in g.fns:
        for x in ir.walk(f.body):
            if not isinstance(x, ir.Call) or x.func.startswith(("__obj__", "__opaque__", "__unknown__")):
                continue
            nm = x.func
            if an._match(nm, llm):
                b = pick(("llm",), f.file, None)
                if b:
                    use(b, f.file, x.line, f)
            elif an._match(nm, sinks.get("sql", ())) and x.args and nm not in ("text",):
                use(pick(("database",), f.file, ("database", "Database")), f.file, x.line, f)
            elif an._match(nm, nosql) and any(b["name"] == "MongoDB" for b in ext.values()):
                use(pick(("database",), f.file, None), f.file, x.line, f)
            elif an._match(nm, sinks.get("ldap", ())):
                use(pick(("directory",), f.file, ("directory", "LDAP directory")), f.file, x.line, f)
            elif an._match(nm, sinks.get("url", ())) and x.args:
                text = " ".join(str(c.value) for c in ir.walk(x.args) if isinstance(c, ir.Const) and isinstance(c.value, str))
                code = an.m.line_text(f.file, x.line)
                m = URL.search(text) or URL.search(code)
                e = ENV.search(code)
                if m and not LOCAL_HOST.match(_mask(m.group(2))):
                    b = box(SCHEME_KIND.get(m.group(1).lower(), "http"), _mask(m.group(2)).split("/")[0])
                elif e:
                    b = next((b for b in ext.values() if e.group(1) in b["config"]), None) or box("http", e.group(1), sure=False)
                else:
                    b = box("http", "HTTP address decided at run time", sure=False)
                use(b, f.file, x.line, f)
            elif an._match(nm, run) and x.args:
                a = x.args[1] if nm.startswith("__method__.") and len(x.args) > 1 else x.args[0]
                a = a.elems[0] if isinstance(a, ir.ListLit) and a.elems else a.parts[0] if isinstance(a, ir.StrConcat) and a.parts else \
                    a.left if isinstance(a, ir.BinOp) else a
                p = a.value.strip().split()[0] if isinstance(a, ir.Const) and isinstance(a.value, str) and a.value.strip() else ""
                p = os.path.basename(p)
                use(box("program", p if re.match(r"^[\w.+-]+$", p) else "Program decided at run time", sure=bool(p)), f.file, x.line, f)
            elif an._match(nm, sinks.get("mail_header", ())):
                use(pick(("mail",), f.file, ("mail", "Mail server")), f.file, x.line, f)
            else:
                root = nm.split(".")[0].lower()
                b = next((b for b in libs.get(f.file, ()) if len(root) > 2 and b["kind"] not in ("database",) and
                          (root in b["name"].lower().replace(" ", "") or b["name"].lower().split()[0] in root)), None)
                if b and "." in nm:
                    use(b, f.file, x.line, f)
