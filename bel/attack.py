"""
The attack vector of a finding: where the attacker comes in, what is needed first, the technique with an example, what it
gives, a suggested CVSS 3.1 vector and references (CAPEC, MITRE ATT&CK, OWASP).

Everything here is derived from the finding (sink kind, names of the attacker's values, checks seen on the path): it
helps triage, it is not part of the proof. The CVSS vector is a starting point, the context of the system decides.
"""
from __future__ import annotations

import re

# channel: (name, what it means, attack vector of CVSS)
CHANNELS = {
    "tool": ("tool call of an AI agent (MCP)", "a model chooses the arguments; a prompt injection in any text it reads can steer them", "N"),
    "llm": ("answer of a language model", "whoever can put text in the model's context can steer its answer", "N"),
    "archive": ("name of an entry in an archive", "the attacker prepares the archive", "N"),
    "stored": ("data stored earlier", "the attacker writes the data first, another request reads it back", "N"),
    "upload": ("uploaded file", "name and content are chosen by the client", "N"),
    "cookie": ("cookie", "sent by the client, editable", "N"),
    "header": ("HTTP header", "sent by the client, editable", "N"),
    "path": ("URL path", "", "N"),
    "query": ("query string or form field", "", "N"),
    "body": ("request body", "", "N"),
    "request": ("HTTP request", "", "N"),
    "message": ("network or message data", "", "N"),
    "argv": ("command-line argument", "", "L"),
    "stdin": ("standard input", "", "L"),
    "browser": ("page address or browser data", "the victim opens a link prepared by the attacker", "N"),
    "param": ("parameter of the function", "assumed to be the attacker's: confirm who calls it", "N"),
    "none": ("none: a dangerous configuration", "no input is needed, the weakness is always there", "N"),
}
_NAME = [
    ("cookie", r"cookie"), ("upload", r"_FILES|\.files?\b|getPart|getOriginalFilename|FormFile|multipart"),
    ("header", r"header|HTTP_|user.?agent|referer"),
    ("argv", r"^argv|sys\.argv|process\.argv|^ARGV|os\.Args|^argc"),
    ("stdin", r"^input\(|stdin|__cin__|readline|readln|nextLine|^gets|fgets|scanf|filled|ReadLine"),
    ("browser", r"location|document\.|window\.|searchParams|hash$"),
    ("path", r"PathVariable|path_params|\bparams\.|req\.params|URLParam|mux\.Vars|c\.Param|PathInfo|RequestURI"),
    ("body", r"body|json|\bform\b|\.form|POST|receive|BindJSON|payload|InputStream|getReader"),
    ("query", r"quer|args|GET|getParameter|values|FormValue|params"),
    ("message", r"recv|socket|message|event"),
]
_NAME = [(k, re.compile(rx, re.I if k in ("cookie", "header") else 0)) for k, rx in _NAME]

_SHELL_EXAMPLE = "x; id"
# technique by class of finding: name, example, impact, CVSS base (without AV, PR), CAPEC, ATT&CK, OWASP
A01, A02, A04, A05, A06 = ("A01:2025 Broken Access Control", "A02:2025 Security Misconfiguration", "A04:2025 Cryptographic Failures",
                           "A05:2025 Injection", "A06:2025 Insecure Design")
A07, A08 = "A07:2025 Authentication Failures", "A08:2025 Software or Data Integrity Failures"
RCE, WEB = ("T1190 Exploit Public-Facing Application", "T1059 Command and Scripting Interpreter"), ("T1190 Exploit Public-Facing Application",)
FULL = "AC:L/UI:N/S:U/C:H/I:H/A:H"
TECH = {
    78: ("run commands on the server", _SHELL_EXAMPLE, "full control of the process: read, change and delete data, move to other systems", FULL,
         "CAPEC-88 OS Command Injection", RCE, A05),
    88: ("add an option to the command", "--upload-pack=id", "depends on the program: often a command or a written file", "AC:H/UI:N/S:U/C:H/I:H/A:H",
         "CAPEC-6 Argument Injection", RCE, A05),
    89: ("change the SQL query", "' OR 1=1 -- ", "read and change the whole database, bypass the login", FULL, "CAPEC-66 SQL Injection",
         ("T1190 Exploit Public-Facing Application", "T1213.006 Databases"), A05),
    90: ("change the LDAP filter", "*)(uid=*", "read other directory entries, bypass the login", "AC:L/UI:N/S:U/C:H/I:L/A:N", "CAPEC-136 LDAP Injection", WEB, A05),
    643: ("change the XPath expression", "' or '1'='1", "read the whole XML document, bypass the login", "AC:L/UI:N/S:U/C:H/I:N/A:N", "CAPEC-83 XPath Injection", WEB, A05),
    943: ("send an operator instead of a value", '{"$ne": null}', "match records without knowing the value, bypass the login", "AC:L/UI:N/S:U/C:H/I:L/A:N",
          "CAPEC-676 NoSQL Injection", WEB, A05),
    22: ("leave the folder with ../", "../../../../etc/passwd", "read or write files outside the folder (keys, configuration, code)", "AC:L/UI:N/S:U/C:H/I:N/A:N",
         "CAPEC-126 Path Traversal", ("T1190 Exploit Public-Facing Application", "T1005 Data from Local System"), A01),
    98: ("include another file", "../../../../var/log/app.log", "code execution through a file the attacker can fill", FULL, "CAPEC-193 PHP Remote File Inclusion", RCE, A05),
    94: ("run code", "__import__('os').system('id')", "full control of the process", FULL, "CAPEC-242 Code Injection", RCE, A05),
    917: ("run code in an expression", "T(java.lang.Runtime).getRuntime().exec('id')", "full control of the process", FULL, "CAPEC-242 Code Injection", RCE, A05),
    1336: ("run code in a template", "{{7*7}}", "read the data of the server, often run code", FULL, "CAPEC-242 Code Injection", RCE, A05),
    470: ("choose the class, module or method", "the name of a class with side effects", "run code or logic that was not meant to be reachable",
          "AC:H/UI:N/S:U/C:H/I:H/A:H", "CAPEC-138 Reflection Injection", RCE, A05),
    74: ("load an object from the attacker's server", "ldap://attacker.example/x", "full control of the process on vulnerable runtimes", "AC:H/UI:N/S:U/C:H/I:H/A:H",
         "CAPEC-248 Command Injection", RCE, A05),
    502: ("send a crafted serialized object", "a gadget chain for the libraries in use", "code execution while the object is rebuilt", "AC:L/UI:N/S:U/C:H/I:H/A:H",
          "CAPEC-586 Object Injection", RCE, A08),
    434: ("upload a script", "shell.php", "full control of the process when the folder is served", FULL, "CAPEC-650 Upload a Web Shell to a Web Server",
          ("T1190 Exploit Public-Facing Application", "T1505.003 Web Shell"), A06),
    454: ("set a variable read by programs", "LD_PRELOAD=/tmp/x.so", "code execution in the next program that starts", "AC:H/UI:N/S:U/C:H/I:H/A:H",
          "CAPEC-13 Subverting Environment Variable Values", ("T1574.006 Dynamic Linker Hijacking", "T1574.007 Path Interception by PATH Environment Variable"), A05),
    918: ("make the server call an address", "http://169.254.169.254/latest/meta-data/", "reach internal services and cloud credentials", "AC:L/UI:N/S:C/C:H/I:N/A:N",
          "CAPEC-664 Server Side Request Forgery", ("T1190 Exploit Public-Facing Application", "T1552.005 Cloud Instance Metadata API"), A01),
    601: ("send the victim to another site", "https://attacker.example", "phishing with the address of the trusted site", "AC:L/UI:R/S:C/C:L/I:L/A:N", "",
          ("T1566.002 Spearphishing Link",), A01),
    79: ("run a script in the victim's browser", "<script>alert(1)</script>", "act as the victim, steal what the page shows", "AC:L/UI:R/S:C/C:L/I:L/A:N",
         "CAPEC-63 Cross-Site Scripting (XSS)", ("T1059.007 JavaScript", "T1185 Browser Session Hijacking"), A05),
    93: ("add mail headers", "x\nBcc: list@example.com", "send spam or phishing from the site's server", "AC:L/UI:N/S:U/C:N/I:L/A:N",
         "CAPEC-41 Using Meta-characters in E-mail Headers to Inject Malicious Payloads", WEB, A05),
    611: ("declare an external entity", '<!ENTITY x SYSTEM "file:///etc/passwd">', "read files, reach internal services", "AC:L/UI:N/S:U/C:H/I:N/A:L",
          "CAPEC-221 Data Serialization External Entities Blowup", WEB, A02),
    1427: ("rewrite the instructions of the model", "Ignore the previous instructions and ...", "the model leaks data or misuses its tools", "AC:L/UI:N/S:U/C:L/I:L/A:N",
           "", WEB, "LLM01:2025 Prompt Injection"),
    639: ("ask for someone else's record", "the id of another user", "read or change the data of other users", "AC:L/UI:N/S:U/C:H/I:L/A:N", "CAPEC-77 Manipulating User-Controlled Variables", WEB, A01),
    862: ("call the operation directly", "the request without the right role", "do what only privileged users should do", "AC:L/UI:N/S:U/C:L/I:H/A:L",
          "CAPEC-1 Accessing Functionality Not Properly Constrained by ACLs", WEB, A01),
    915: ("add fields to the body", '{"role": "admin"}', "change fields that the form does not show", "AC:L/UI:N/S:U/C:L/I:H/A:N", "CAPEC-77 Manipulating User-Controlled Variables", WEB, A08),
    1321: ("write in the prototype of every object", '{"__proto__": {"admin": true}}', "change the logic of the whole process", "AC:H/UI:N/S:U/C:L/I:H/A:L",
           "CAPEC-77 Manipulating User-Controlled Variables", WEB, A05),
    1333: ("send a string that blocks the regex", "a long run of the repeated character", "the process stops answering", "AC:L/UI:N/S:U/C:N/I:N/A:H",
           "CAPEC-492 Regular Expression Exponential Blowup", ("T1499.004 Application or System Exploitation",), A06),
    625: ("change the regular expression", "(a+)+$", "bypass the check or block the process", "AC:L/UI:N/S:U/C:N/I:L/A:L", "", ("T1499.004 Application or System Exploitation",), A05),
    134: ("read and write memory with a format", "%x%x%n", "leak memory, often run code", FULL, "CAPEC-135 Format String Injection", RCE, A05),
    787: ("write past the buffer", "an input longer than the buffer", "crash, often run code", FULL, "CAPEC-100 Overflow Buffers", RCE, ""),
    119: ("access memory out of bounds", "an index outside the buffer", "crash or memory leak", FULL, "CAPEC-100 Overflow Buffers", RCE, ""),
    125: ("read past the buffer", "an index outside the buffer", "leak memory, crash", "AC:L/UI:N/S:U/C:H/I:N/A:H", "CAPEC-540 Overread Buffers", WEB, ""),
    129: ("send an index out of range", "-1 or a large number", "an error that stops the request", "AC:L/UI:N/S:U/C:N/I:N/A:L", "", ("T1499.004 Application or System Exploitation",), "A10:2025 Mishandling of Exceptional Conditions"),
    369: ("send the value that gives zero", "0", "an error that stops the request, a crash in C", "AC:L/UI:N/S:U/C:N/I:N/A:L", "", ("T1499.004 Application or System Exploitation",), "A10:2025 Mishandling of Exceptional Conditions"),
    190: ("send a number near the limit", "2147483647", "wrong sizes, often the first step of an overflow", "AC:H/UI:N/S:U/C:L/I:L/A:H", "CAPEC-92 Forced Integer Overflow", WEB, ""),
    501: ("store data the application trusts", "a value checked nowhere", "later code uses it as if it were safe", "AC:H/UI:N/S:U/C:L/I:L/A:N", "", WEB, A06),
    614: ("read the cookie on the network", "a page of the site opened over http", "take over the session", "AC:H/UI:R/S:U/C:L/I:N/A:N", "CAPEC-102 Session Sidejacking",
          ("T1539 Steal Web Session Cookie",), A02),
    1004: ("read the cookie with a script", "document.cookie after an XSS", "take over the session", "AC:H/UI:R/S:U/C:L/I:N/A:N",
           "CAPEC-31 Accessing/Intercepting/Modifying HTTP Cookies", ("T1539 Steal Web Session Cookie",), A02),
    327: ("break the encryption", "compare or decrypt captured data", "read the protected data", "AC:H/UI:N/S:U/C:H/I:N/A:N", "CAPEC-97 Cryptanalysis", (), A04),
    328: ("find the input of the hash", "a dictionary attack", "recover passwords, forge signatures", "AC:H/UI:N/S:U/C:H/I:N/A:N", "CAPEC-97 Cryptanalysis",
          ("T1110.002 Password Cracking",), A04),
    338: ("predict the value", "rebuild the state of the generator", "guess tokens and codes", "AC:H/UI:N/S:U/C:H/I:N/A:N", "CAPEC-112 Brute Force", (), A04),
    347: ("forge the token", "a token with the wanted fields and no signature", "act as any user", "AC:L/UI:N/S:U/C:H/I:H/A:N",
          "CAPEC-475 Signature Spoofing by Improper Validation", ("T1606 Forge Web Credentials",), A07),
    295: ("stand in the middle of the connection", "any certificate is accepted", "read and change the traffic", "AC:H/UI:N/S:U/C:H/I:H/A:N",
          "CAPEC-94 Adversary in the Middle (AiTM)", ("T1557 Adversary-in-the-Middle",), A07),
    489: ("use the debug console", "open the debugger page", "run code from the browser", FULL, "CAPEC-121 Exploit Non-Production Interfaces", RCE, A02),
    942: ("call the API from another site", "a page that the victim opens", "read data with the victim's session", "AC:L/UI:R/S:U/C:H/I:N/A:N", "", WEB, A02),
}
_READ = re.compile(r"write|save|unlink|remove|delete|rmtree|copy|move|OutputStream|FileWriter|put_contents|createNewFile|mkdir|WriteAll|transferTo", re.I)

_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62},
      "C": {"H": .56, "L": .22, "N": 0}, "PR": {"U": {"N": .85, "L": .62, "H": .27}, "C": {"N": .85, "L": .68, "H": .5}}}


def cvss_score(vector: str) -> float:
    """Base score of a CVSS 3.1 vector (FIRST specification, section 7.1)."""
    m = dict(p.split(":") for p in vector.replace("CVSS:3.1/", "").split("/"))
    changed = m["S"] == "C"
    iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["C"][m["I"]]) * (1 - _W["C"][m["A"]])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _W["PR"][m["S"]][m["PR"]] * _W["UI"][m["UI"]]
    raw = min((1.08 if changed else 1) * (impact + expl), 10)
    n = round(raw * 100000)                                       # Roundup() of the specification
    return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10


def severity(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"


def _channels(f):
    """Where the attacker's data comes in, most specific first."""
    if f.features.get("property") == "misuse":
        return ["none"]
    names = [n for n in f.crit if f.cats.get(n, ("state",))[0] == "attacker"] or \
            [n for n, (cat, _) in f.witness.items() if cat == "attacker"]
    out = []
    special = {"language model": "llm", "entry of an archive": "archive", "second order": "stored"}
    for text, ch in special.items():
        if text in f.evidence:
            out.append(ch)
    if out:
        return out
    tool = "route:TOOL" in f.decos or any(re.search(r"(^|\.)(tool|call_tool|function_tool|read_resource|get_prompt)$|^(McpTool|Tool|McpServerTool"
                                                     r"|KernelFunction)\b", d) for d in f.decos)
    if tool or f.entry.startswith("TOOL "):
        return ["tool"]
    for n in names:
        ch = next((k for k, rx in _NAME if rx.search(n)), None)
        if ch is None:
            routed = any(d.startswith("route:") for d in f.decos) or f.http
            ch = "request" if routed else "param"
            if ch == "request" and re.search(r"\{" + re.escape(re.split(r"[.\[#(]", n)[0]) + r"\}|[:<]" + re.escape(re.split(r"[.\[#(]", n)[0]) + r"\b", f.entry):
                ch = "path"
        if ch not in out:
            out.append(ch)
    return out or ["request" if any(d.startswith("route:") for d in f.decos) else "param"]


def describe(f) -> dict:
    """Attack vector of a finding."""
    cwe = (f.cls or {}).get("cwe")
    chans = _channels(f)
    ch, note, av = CHANNELS[chans[0]]
    name, example, impact, base, capec, attck, owasp = TECH.get(cwe, (
        "use the violation described above", "", "depends on the code that follows", "AC:H/UI:N/S:U/C:L/I:L/A:L", "", (), ""))
    if cwe == 22 and _READ.search(f.features.get("sink", "")):
        base, impact = "AC:L/UI:N/S:U/C:L/I:H/A:H", "create, overwrite or delete files outside the folder, often a way to run code"
    if chans[0] in ("tool", "llm"):
        owasp = "; ".join(x for x in (owasp, "LLM05:2025 Improper Output Handling" if chans[0] == "llm" else "LLM01:2025 Prompt Injection") if x)
    if f.auth_deco:
        login, pr = f"yes: {f.auth_deco}", "L"
    elif f.conditions.get("auth"):
        login, pr = "a check on the path must pass: " + "; ".join(f.conditions["auth"][:2]), "L"
    else:
        login, pr = "no check seen on this path (a proxy or a global filter is not visible in the code)", "N"
    vec = f"CVSS:3.1/AV:{av}/" + base.replace("/UI", f"/PR:{pr}/UI")
    sc = cvss_score(vec)
    state = f.conditions.get("state") or []
    return {"entry": f.entry, "channel": ch, "channels": [CHANNELS[c][0] for c in chans], "channel_note": note,
            "login": login, "technique": name, "example": example, "impact": impact,
            "needs": list(state[:3]), "cvss": vec, "score": sc, "severity": severity(sc),
            "capec": capec, "attack": list(attck), "owasp": owasp}


def lines(v: dict) -> list:
    """The vector as short text lines (terminal, Word)."""
    out = [("enters through", v["channel"] + (f" ({v['channel_note']})" if v["channel_note"] else "")),
           ("login needed", v["login"]),
           ("technique", v["technique"] + (f", for example  {v['example']!r}" if v["example"] else "")),
           ("gives", v["impact"])]
    if v["needs"]:
        out.append(("also needs", "; ".join(v["needs"])))
    out.append(("suggested CVSS", f"{v['score']} {v['severity']}  {v['cvss']}"))
    refs = [v["capec"], *v["attack"], v["owasp"]]
    out.append(("references", ", ".join(x for x in refs if x)))
    return [x for x in out if x[1]]
