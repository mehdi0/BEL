"""
Verification engine: symbolic execution over the IR with the Z3 SMT solver.

Idea (the "geometry" we discussed):
  - every program path is described by a logical formula over the inputs
    (path condition, PC): the set of inputs that take that path;
  - every security property defines a "forbidden zone" V;
  - for every sensitive point we ask Z3: is PC AND V satisfiable?
      * SAT   -> VULNERABLE, and the model is a concrete input (witness)
      * UNSAT -> the forbidden zone is unreachable on that path (proof)

The engine does NOT assign names (CWE): it emits the *features* of the violation
(property, operation, memory semantics, sink kind...). The name is assigned later
by the classifier (classify.py) using the CWE catalog.
"""
from __future__ import annotations

import copy
import fnmatch
import itertools
import re
import time
from dataclasses import dataclass, field

import z3

from . import ir

PRINTABLE = z3.Star(z3.Range(" ", "~"))
INT32_MIN, INT32_MAX = -(2 ** 31), 2 ** 31 - 1


class EntryTimeout(Exception):
    pass


# =============================================================== values
@dataclass
class V:
    kind: str                      # int bool str list buf argv none unk
    z: object = None
    taint: bool = False
    length: object = None
    content: "V" = None
    elems: list = None
    name: str = ""
    cat: str = "state"             # attacker | state
    bufkind: str = ""
    src: str = ""                  # "stored": value read from a database / repository record
    ctype: str = ""                # C / C++ machine integer type of an int value: i8 ... u64 ("" = int)


NONE = V("none")


@dataclass
class State:
    env: dict = field(default_factory=dict)
    pc: list = field(default_factory=list)
    trace: list = field(default_factory=list)      # (file, line, note, kind, function)
    auth: list = field(default_factory=list)       # results of access-control calls
    status: str = None                             # None | return | raise | break | continue
    ret: V = None
    cls: str = None
    depth: int = 0
    file: str = ""
    func: str = ""
    calls: list = field(default_factory=list)      # current call chain (names)
    lookups: list = field(default_factory=list)    # records fetched by an attacker-chosen key: (file, line, call)
    auth_deco: str = ""                            # authorization decorator on the entry point
    sensitive_ctx: bool = False                    # already inside a sensitive operation
    abstract: int = 0                              # >0: inside an abstracted loop iteration (beyond the unrolling)
    effects: int = 0                               # calls with external effects executed
    ctype: str = ""                                # response Content-Type set by the handler (lower case)
    notes: tuple = ()                              # modelling assumptions made on this path (assumption ledger)
    in_generic: int = 0                            # >0: executing the body of a generic loop iteration
    types: dict = field(default_factory=dict)      # C / C++: declared machine integer type of each variable

    def fork(self) -> "State":
        s = copy.copy(self)
        s.env = dict(self.env)
        s.pc = list(self.pc)
        s.trace = list(self.trace)
        s.auth = list(self.auth)
        s.calls = list(self.calls)
        s.lookups = list(self.lookups)
        s.types = dict(self.types)
        return s

    def note(self, text: str):
        if text not in self.notes:
            self.notes = self.notes + (text,)


@dataclass
class Finding:
    rule: str
    features: dict
    cls: dict
    file: str
    line: int
    entry: str
    entry_file: str
    sink: str
    trace: list
    conditions: dict
    witness: dict
    power: str
    guard: str
    reproducer: str
    attacker_controlled: bool = True
    confidence: str = "high"
    evidence: str = ""
    func: str = ""
    calls: list = field(default_factory=list)
    pc: list = field(default_factory=list)
    violation: object = None
    assume: list = field(default_factory=list)
    cats: dict = field(default_factory=dict)


# ======================================================== the analyzer
class Analyzer:
    def __init__(self, program: ir.Module, spec: dict, classifier=None, bound: int = 8,
                 max_paths: int = 2000, max_depth: int = 6, entry_timeout: float = 20.0):
        self.m = program
        self.lang = program.lang
        self.spec = spec
        self.classifier = classifier
        self.bound = bound
        self.max_paths = max_paths
        self.max_depth = max_depth
        self.entry_timeout = entry_timeout
        self.max_len = spec.get("max_input_len", 4096)
        self.findings: dict = {}           # (rule, file, line) -> Finding
        self.sites: dict = {}              # (rule, file, line) -> sat/unsat/unknown counts
        self.site_samples: dict = {}       # (rule, file, line) -> data for the space view
        self.proofs: list = []
        self.bounded = False
        self.incomplete = False
        self.entries_done: list = []
        self.timeouts: list = []
        self.assume: list = []
        self.derived: dict = {}
        self.authz_obs: dict = {}          # operation signature -> [(protected, evidence, entry, file, line)]
        self._fresh = itertools.count(1)
        self.deadline = None
        self.should_stop = None            # callable: True when the user cancels
        self.on_check = None               # callable(rule, file, line, result, violation): live solver feed
        self._state_param_entries = set()  # entries whose parameters are not attacker-controlled
        self._dry = 0                      # >0 while inferring loop invariants (checks are not reported)
        self.loops_generalised = 0         # loops proven for ANY number of iterations (inductive invariants)
        self.loops_bounded = 0             # loops only explored up to the unrolling bound
        self.stored_names = set()          # variables read from stored records (second-order data)
        self.cats, self.lazy = {}, {}
        self.entry_name, self.entry_file, self.entry_params = "", "", []
        az = next((c for c in spec["checks"] if c["kind"] == "authz"), {})
        self._auth_name_rx = [re.compile(x, re.I) for x in az.get("auth_names", [])]
        self._auth_call_rx = [re.compile(x, re.I) for x in az.get("auth_calls", [])]
        self._auth_deco_rx = [re.compile(x, re.I) for x in az.get("auth_decorators", [])]
        self._sens_verb_rx = [re.compile(x, re.I) for x in az.get("sensitive_verbs", [])]
        self._sens_sql = [s.upper() for s in az.get("sensitive_sql", [])]
        self._auth_vars = set()
        # assumption ledger: modelling choices a proof depends on (shown next to every UNSAT)
        self.var_notes: dict = {}          # symbolic variable name -> assumption that produced it
        self.contracts: dict = {}          # sanitizer output variable -> [(sink_kind, contract, function, input)]
        self.second_order: set = set()     # variables holding data read back from files, databases or commands
        self._dir_sink = False             # the path sink being checked acts on folders
        self.var_range: dict = {}          # C / C++: symbolic variable -> (min, max) of its machine type
        self.verified = self._load_verified()
        self.posix_paths = spec.get("path_platform", "posix") == "posix"

    # ------------------------------------------------------- spec helpers
    @staticmethod
    def _match(fname: str, patterns) -> bool:
        # a qualified pattern (HtmlUtils.htmlEscape) also matches the fully qualified name of the same call
        # (org.springframework.web.util.HtmlUtils.htmlEscape), as Java, C# and Kotlin code often writes it
        return any(fnmatch.fnmatchcase(fname, p) or ("." in p and p[0] != "*" and fname.endswith("." + p))
                   for p in patterns or [])

    def _checks(self, kind):
        return [c for c in self.spec["checks"] if c["kind"] == kind]

    def _lang_list(self, d, key=None):
        if d is None:
            return []
        v = d.get(self.lang, []) if isinstance(d, dict) else d
        return v

    def _tick(self):
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise EntryTimeout()
        if self.should_stop is not None and self.should_stop():
            self.deadline = time.monotonic() - 1
            raise EntryTimeout()

    # ------------------------------------------------------- symbolic variables
    def _new_var(self, name: str, kind: str, cat: str):
        if kind == "int":
            v = z3.Int(name)
        elif kind == "str":
            v = z3.String(name)
        else:
            v = z3.Bool(name)
        self.cats[name] = (cat, kind)
        if self._is_auth_name(name):
            self._auth_vars.add(name)
        return v

    def _is_auth_name(self, name: str) -> bool:
        last = name.split(".")[-1].split(":")[0]
        if name.startswith("auth:"):
            return True
        return any(rx.search(last) for rx in self._auth_name_rx)

    def _unk(self, name, cat, taint=None):
        return V("unk", name=name, cat=cat, taint=(cat == "attacker") if taint is None else taint)

    def _materialize(self, v: V, kind: str):
        slot = self.lazy.setdefault(v.name, {})
        if kind not in slot:
            nm = v.name if not slot else f"{v.name}:{kind}"
            slot[kind] = self._new_var(nm, kind, v.cat)
        return slot[kind]

    # ------------------------------------------------------- type conversions
    def as_int(self, v: V):
        if v.kind == "int":
            return v.z
        if v.kind == "bool":
            return z3.If(v.z, 1, 0)
        if v.kind == "unk":
            return self._materialize(v, "int")
        if v.kind == "str":
            return z3.StrToInt(v.z)
        if v.kind == "none":
            return z3.IntVal(0)
        if v.kind in ("list", "argv"):
            return v.length if not isinstance(v.length, int) else z3.IntVal(v.length)
        if v.taint:
            return self._new_var(f"opaque{next(self._fresh)}", "int", "attacker")
        return z3.Int(f"opaque{next(self._fresh)}")

    def as_str(self, v: V):
        if v.kind == "str":
            return v.z
        if v.kind == "unk":
            return self._materialize(v, "str")
        if v.kind == "int":
            return z3.IntToStr(v.z)
        if v.kind == "buf" and v.content is not None:
            return v.content.z
        if v.kind == "none":
            return z3.StringVal("None")
        if v.kind in ("list", "buf", "argv", "unk", "fn") and v.taint:
            return self._new_var(f"seq{next(self._fresh)}", "str", "attacker")
        return z3.String(f"opaque{next(self._fresh)}")

    def as_bool(self, v: V):
        if v.kind == "bool":
            return v.z
        if v.kind == "int":
            return v.z != 0
        if v.kind == "str":
            return z3.Length(v.z) > 0
        if v.kind == "unk":
            return self._materialize(v, "bool")
        if v.kind == "none":
            return z3.BoolVal(False)
        if v.kind in ("list", "argv"):
            ln = v.length if not isinstance(v.length, int) else z3.IntVal(v.length)
            return ln > 0
        return z3.BoolVal(True)

    def _len(self, v: V):
        if v.kind in ("list", "argv"):
            return v.length if not isinstance(v.length, int) else z3.IntVal(v.length)
        if v.kind == "buf":
            if v.bufkind == "charbuf" and v.content is not None:
                return z3.Length(v.content.z)
            return z3.IntVal(v.length)
        if v.kind == "str":
            return z3.Length(v.z)
        if v.kind == "unk":
            return z3.Length(self._materialize(v, "str"))
        return z3.IntVal(0)

    # ------------------------------------------------------- solver
    @staticmethod
    def _vars(exprs):
        seen, out, visited = set(), [], set()
        stack = list(exprs)
        while stack:
            e = stack.pop()
            k = e.get_id()
            if k in visited:                       # shared sub-terms: visit each node once (formulas are DAGs)
                continue
            visited.add(k)
            if z3.is_const(e) and e.decl().kind() == z3.Z3_OP_UNINTERPRETED:
                n = e.decl().name()
                if n not in seen:
                    seen.add(n)
                    out.append(e)
            elif z3.is_app(e):
                stack.extend(e.children())
        return out

    def _domain(self, exprs):
        """Domain of the PROOF: strings of any characters (control characters, new lines, Unicode) of at most
        max_len characters; 32-bit integers in C. Readability of witnesses is handled separately, only when a
        model already exists (_readable_model), so it never narrows what a proof covers."""
        dom = []
        for v in self._vars(exprs):
            if v.sort() == z3.StringSort():
                dom.append(z3.Length(v) <= self.max_len)
            elif v.sort() == z3.IntSort() and self.lang in ("c", "cpp"):
                lo, hi = self.var_range.get(v.decl().name(), (INT32_MIN, INT32_MAX))
                dom.append(z3.And(v >= lo, v <= hi))
        return dom

    def _solver(self, exprs, timeout=8000):
        s = z3.Solver()
        s.set("timeout", timeout)
        allx = list(exprs) + list(self.assume)
        s.add(*self._domain(allx))
        s.add(*allx)
        return s

    def feasible(self, pc, extra=None):
        self._tick()
        ex = list(pc) + ([extra] if extra is not None else [])
        return self._solver(ex, 4000).check() != z3.unsat

    # ------------------------------------------------------- the central check
    def check(self, st: State, rule: str, features: dict, violation, line: int,
              power_expr=None, power_label="", guard="", extra_power="", explicit_cwe=None,
              confidence="high", evidence="", signature=None, subject=None):
        """Ask Z3: is PC AND forbidden_zone reachable?  `subject`: the value(s) that reach the sink, used to
        collect the modelling assumptions (assumption ledger) an UNSAT answer depends on."""
        self._tick()
        if self._dry:
            return z3.unknown          # invariant inference: no reports while exploring a generic iteration
        exprs = list(st.pc) + [violation]
        s = self._solver(exprs)
        r = s.check()
        split_proofs = None
        if r == z3.unknown:
            # the string theory is incomplete on disjunctions: decide the forbidden zone case by case.
            # SAT if one case is SAT; UNSAT (with one proof per case) only if every case is UNSAT.
            cases = self._disjuncts(violation)
            if len(cases) > 1:
                split_proofs, r2 = [], z3.unsat
                for c in cases:
                    sc = self._solver(list(st.pc) + [c])
                    rc = sc.check()
                    if rc == z3.sat:
                        s, exprs, r2 = sc, list(st.pc) + [c], z3.sat
                        break
                    if rc == z3.unknown:
                        r2 = z3.unknown
                    else:
                        split_proofs.append(sc.to_smt2())
                r = r2
        key = (rule, st.file, line)
        site = self.sites.setdefault(key, {"sat": 0, "unsat": 0, "unknown": 0,
                                           "features": features, "func": st.func,
                                           "explicit_cwe": explicit_cwe})
        if key not in self.site_samples:
            self.site_samples[key] = {"pc": list(st.pc), "violation": violation,
                                      "assume": list(self.assume), "cats": dict(self.cats),
                                      "calls": list(st.calls), "func": st.func,
                                      "entry": self.entry_name, "entry_file": self.entry_file}
        if self.on_check is not None:
            try:
                self.on_check(rule, st.file, line, "unsat" if r == z3.unsat else "sat" if r == z3.sat else "unknown",
                              violation)
            except Exception:
                pass
        if r != z3.sat:
            site.setdefault("assumptions", set()).update(self._assumptions_for(st, exprs, subject))
        if r == z3.unsat:
            site["unsat"] += 1
            name = f"{rule}_{self.m.rel(st.file)}_L{line}_{site['unsat']}"
            if split_proofs:
                for i, smt in enumerate(split_proofs, 1):
                    self.proofs.append((f"{name}_case{i}", smt))
            else:
                self.proofs.append((name, s.to_smt2()))
        elif r == z3.unknown:
            site["unknown"] += 1
        else:
            site["sat"] += 1
            if key not in self.findings:
                self.findings[key] = self._make_finding(
                    st, rule, features, line, s.model(), exprs, violation, power_expr,
                    power_label, guard, extra_power, explicit_cwe, confidence, evidence)
                self.site_samples[key].update({"pc": list(st.pc), "violation": violation,
                                               "cats": dict(self.cats), "assume": list(self.assume)})
        if signature is not None:
            self.authz_obs.setdefault(signature, []).append(
                (r == z3.unsat, evidence, self.entry_name, st.file, line, key))
        if features.get("property") in ("arith", "bounds"):
            # a crash / undefined behaviour stops this path; injections and misuse do not
            st.pc.append(z3.Not(violation))
        return r

    @staticmethod
    def _disjuncts(e, limit=64):
        """Disjunctive normal form of the forbidden zone, up to `limit` cases (beyond it: no split)."""
        def dnf(x):
            if z3.is_or(x):
                out = []
                for c in x.children():
                    d = dnf(c)
                    if d is None:
                        return None
                    out += d
                    if len(out) > limit:
                        return None
                return out
            if z3.is_and(x):
                out = [[]]
                for c in x.children():
                    d = dnf(c)
                    if d is None:
                        return None
                    out = [a + b for a in out for b in d]
                    if len(out) > limit:
                        return None
                return out
            return [[x]]
        cases = dnf(e)
        if not cases:
            return [e]
        return [z3.And(*c) if len(c) > 1 else c[0] for c in cases]

    # ------------------------------------------------------- assumption ledger
    def _note_var(self, var, text):
        """Remember that symbolic variable `var` exists because of a modelling assumption."""
        name = var.decl().name() if hasattr(var, "decl") else str(var)
        self.var_notes.setdefault(name, text)

    _FIXED_WIDTH = {
        "java": "integer arithmetic is modelled with mathematical integers (Java int/long wrap around)",
        "kotlin": "integer arithmetic is modelled with mathematical integers (Kotlin Int/Long wrap around)",
        "csharp": "integer arithmetic is modelled with mathematical integers (C# wraps around in unchecked code)",
        "go": "integer arithmetic is modelled with mathematical integers (Go integers wrap around)",
        "rust": "integer arithmetic is modelled with mathematical integers (Rust panics in debug, wraps in release)",
        "typescript": "numbers are modelled as mathematical integers (JavaScript numbers are 64-bit floats)",
        "php": "integer arithmetic is modelled with mathematical integers (PHP turns overflowing ints into floats)",
    }

    @staticmethod
    def _load_verified():
        """Sanitizer contracts checked against the real functions (bel verify-contracts)."""
        import json as _json
        import os as _os
        p = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "specs",
                          "verified_contracts.json")
        try:
            with open(p, encoding="utf-8") as fh:
                return _json.load(fh).get("verified", {})
        except (OSError, ValueError):
            return {}

    def _assumptions_for(self, st, exprs, subject):
        notes = set(st.notes)
        zs = list(exprs)
        for v in (subject if isinstance(subject, (list, tuple)) else [subject] if subject is not None else []):
            if v is None:
                continue
            if isinstance(v, V):
                if v.kind in ("str", "int", "bool") and v.z is not None:
                    zs.append(v.z)
                elif v.kind == "unk" and v.name:
                    if v.name in self.var_notes:
                        notes.add(self.var_notes[v.name])
                    for z in (self.lazy.get(v.name) or {}).values():
                        zs.append(z)
                elif v.kind == "list" and v.elems:
                    zs += [x.z for x in v.elems if x.z is not None and x.kind in ("str", "int", "bool")]
            else:
                zs.append(v)
        if self.lang in self._FIXED_WIDTH and any(
                z3.is_app(t) and t.decl().kind() in (z3.Z3_OP_ADD, z3.Z3_OP_SUB, z3.Z3_OP_MUL)
                for t in self._subterms(zs)):
            notes.add(self._FIXED_WIDTH[self.lang])
        for var in self._vars(zs):
            n = var.decl().name()
            if n in self.var_notes:
                notes.add(self.var_notes[n])
            for kind, contract, fn, _ in self.contracts.get(n, []):
                v = self.verified.get(f"{self.lang}:{fn}:{kind}")
                tag = " (verified by differential tests)" if v and v.get("contract") == contract else ""
                notes.add(f"trusted contract of {fn}(){tag}: {self._CONTRACT_TEXT.get(contract, contract)} ({kind} sinks)")
                tag2 = " (verified by differential tests)" if v and v.get("adds_only_escapes") else ""
                notes.add(f"{fn}() adds no character except its own escape sequences{tag2}: any other character of "
                          f"its output comes from its input")
        return notes

    # ------------------------------------------------------- building a finding
    def _make_finding(self, st, rule, features, line, model, exprs, violation, power_expr,
                      power_label, guard, extra_power, explicit_cwe, confidence, evidence):
        model = self._readable_model(exprs, model)
        conds = {"attacker": [], "state": [], "auth": []}
        for e in self._minimal_conditions(list(st.pc), violation):
            c = self._classify_vars(e)
            if c is None:
                continue
            txt = self._pretty(e)
            if txt not in ("True", "False") and txt not in conds[c]:
                conds[c].append(txt)
        wit = {}
        for v in self._vars(exprs):
            n = v.decl().name()
            val = model.eval(v, model_completion=True)
            cat = self.cats.get(n, ("state",))[0]
            wit[n] = (cat, self._show_str(val.as_string()) if v.sort() == z3.StringSort() else str(val))
        power = extra_power
        if power_expr is not None:
            lo = self._extreme(exprs, power_expr, True)
            hi = self._extreme(exprs, power_expr, False)
            power = f"{power_label}: from {lo} to {hi}" + (f"; {extra_power}" if extra_power else "")
        crit = self._vars([violation] + ([power_expr] if power_expr is not None else []))
        attacker = features.get("property") in ("dataflow", "authz", "misuse") or any(
            self.cats.get(v.decl().name(), ("state",))[0] == "attacker" for v in crit)
        crit_att = [v.decl().name() for v in crit if self.cats.get(v.decl().name(), ("state",))[0] == "attacker"]
        second = bool(crit_att) and all(self._is_second_order(n) for n in crit_att)
        if second:
            # only data read back from storage reaches the forbidden zone: exploitable if the attacker can write
            # that file / record first. Reported apart from direct paths, never as proven safe.
            attacker = False
            confidence = "medium"
            evidence = ("second order: the dangerous value is read back from a file, a database or a command output "
                        "selected with the attacker's input; exploitable if the attacker can store data there first"
                        + (f"; {evidence}" if evidence else ""))
        if not attacker and conds["attacker"]:
            # the violation is decided by the attacker's choices on the path (e.g. a loop bound)
            attacker = True
            if conds["state"]:
                confidence, evidence = "medium", "also depends on internal state: " + "; ".join(conds["state"][:2])
        if second:
            attacker = False
        if getattr(self, "_root_entry", False) and attacker:
            pnames = {p.name for p in (self.entry_params or [])}
            avars = [n for n, (cat, _) in wit.items() if cat == "attacker"]
            if avars and all(re.split(r"[\[.(#]", n)[0] in pnames for n in avars):
                confidence = "medium" if confidence == "high" else confidence
                evidence = ("function with no caller in the analysed code: its parameters were assumed to be the "
                            "attacker's; confirm that some caller passes them untrusted data"
                            + (f"; {evidence}" if evidence else ""))
        if st.abstract:
            confidence = "medium" if confidence == "high" else confidence
            evidence = (f"found in a generic loop iteration (beyond the {self.bound} unrolled ones), with the loop "
                        f"variables generalised under the inductive invariants proven by Houdini"
                        + (f"; {evidence}" if evidence else ""))
        cls = self.classifier.classify(features, explicit_cwe) if self.classifier else {}
        trace = list(st.trace) + [(st.file, line, "<- vulnerable point", "sink", st.func)]
        return Finding(rule, features, cls, st.file, line, self.entry_name, self.entry_file,
                       self.m.line_text(st.file, line), trace, conds, wit, power, guard,
                       self._reproducer(model, {v.decl().name() for v in self._vars(exprs)}),
                       attacker, confidence, evidence, st.func, list(st.calls),
                       list(st.pc), violation, list(self.assume), dict(self.cats))

    def _classify_vars(self, e):
        cats = set()
        for v in self._vars([e]):
            n = v.decl().name()
            c = self.cats.get(n, ("state", ""))[0]
            if n in self._auth_vars:
                c = "auth"
            cats.add(c)
        if "attacker" in cats:
            return "attacker"
        if "auth" in cats:
            return "auth"
        return "state" if cats else None

    def _minimal_conditions(self, pc, violation):
        """Drop constraints implied by the others: only the conditions really
        needed to reach the forbidden zone remain."""
        items = [e for e in pc if not z3.is_true(z3.simplify(e))] + [violation]
        if len(items) > 40:
            items = items[-40:]
        keep = list(items)
        for e in list(items[:-1]):
            rest = [x for x in keep if x is not e]
            if self._solver(rest + [z3.Not(e)], 2000).check() == z3.unsat:
                keep = rest
        return keep

    def _readable_model(self, exprs, model):
        strs = [v for v in self._vars(exprs) if v.sort() == z3.StringSort()]
        if not strs:
            return model
        alnum = [z3.Range("A", "Z"), z3.Range("a", "z"), z3.Range("0", "9")]
        # a sanitizer leaves a harmless input unchanged: prefer witnesses where its output IS the input
        links = [v == xs for v in strs for k, ct, fn, xs in self.contracts.get(v.decl().name(), [])[:1]
                 if ct in ("escape", "digits", "filename", "component", "normalize")]
        for use_links in ((True, False) if links else (False,)):
            for maxlen in (12, None):
                for extra in ("", ";'./-_ <{%:$()|&=\""):
                    nice = z3.Star(z3.Union(*alnum, *[z3.Re(c) for c in extra]))
                    cons = [z3.InRe(v, nice) for v in strs] + (links if use_links else [])
                    if maxlen:
                        cons += [z3.Length(v) <= maxlen for v in strs]
                    s = self._solver(list(exprs) + cons, 2500)
                    if s.check() == z3.sat:
                        return s.model()
        return model

    @staticmethod
    def _show_str(v: str, shell=False) -> str:
        if len(v) > 40 and len(set(v)) == 1:
            if shell:
                return "\"$(python3 -c 'print(\"" + v[0] + "\" * " + str(len(v)) + ")')\""
            return f"{v[0]!r} * {len(v)}"
        if len(v) > 40:
            return repr(v[:24]) + f"... (lunghezza {len(v)})"
        return repr(v)

    def _extreme(self, exprs, target, minimize):
        o = z3.Optimize()
        o.set("timeout", 3000)
        allx = list(exprs) + list(self.assume)
        o.add(*self._domain(allx + [target == target]))
        o.add(*allx)
        h = o.minimize(target) if minimize else o.maximize(target)
        if o.check() == z3.sat:
            v = str(o.lower(h) if minimize else o.upper(h))
            if "oo" in v or "epsilon" in v:
                return "-infinity" if minimize else "+infinity"
            return v
        lo, hi = -(2 ** 32), 2 ** 32
        base = list(exprs)
        if self._solver(base, 2000).check() != z3.sat:
            return "?"
        for _ in range(36):
            if lo >= hi:
                break
            mid = (lo + hi + (0 if minimize else 1)) // 2
            cond = target <= mid if minimize else target >= mid
            if self._solver(base + [cond], 2000).check() == z3.sat:
                hi, lo = (mid, lo) if minimize else (hi, mid)
            else:
                lo, hi = (mid + 1, hi) if minimize else (lo, mid - 1)
        return str(hi if minimize else lo)

    def _value_of(self, model, nm, relevant=(), shell=False):
        if nm not in self.cats:
            for ivar, src in self.derived.items():
                if src == nm and ivar in relevant:
                    return repr(str(model.eval(z3.Int(ivar), model_completion=True)))
            return None
        kind = self.cats[nm][1]
        if kind == "str":
            for ivar, src in self.derived.items():
                if src == nm and ivar in relevant:
                    return repr(str(model.eval(z3.Int(ivar), model_completion=True)))
            return self._show_str(model.eval(z3.String(nm), model_completion=True).as_string(), shell)
        if kind == "int":
            return str(model.eval(z3.Int(nm), model_completion=True))
        return str(model.eval(z3.Bool(nm), model_completion=True))

    def _reproducer(self, model, relevant=()) -> str:
        if self.lang in ("c", "cpp") and self.entry_name.endswith("main"):
            argv = [self._value_of(model, f"argv[{i}]", relevant, shell=True)
                    for i in range(1, 8) if f"argv[{i}]" in self.cats]
            return "./program " + " ".join(argv)
        args = []
        for p in self.entry_params:
            if p.kind == "state":
                continue
            val = None
            for nm in (p.name, f"{p.name}:str", f"{p.name}:int"):
                val = self._value_of(model, nm, relevant)
                if val is not None:
                    break
            args.append(f"{p.name}={val if val is not None else '<any>'}")
        extra = []
        for nm, (cat, kind) in self.cats.items():
            if cat == "attacker" and "." in nm and not nm.startswith(("input#", "seq")) and nm not in self.contracts and (
                    nm.split(".")[0] not in {p.name for p in self.entry_params if p.kind != "state"}) and (
                    nm in relevant or any(src == nm and iv in relevant for iv, src in self.derived.items())):
                extra.append(f"{nm}={self._value_of(model, nm, relevant)}")
        out = f"{self.entry_name}({', '.join(args)})" if args or " /" not in self.entry_name else self.entry_name
        return out + (f"  with  {', '.join(extra)}" if extra else "")

    # ------------------------------------------------------- readable printing of formulas
    def _pretty(self, e) -> str:
        return self._p(z3.simplify(e))

    _FLIP = {"<=": ">", ">=": "<", "<": ">=", ">": "<=", "==": "!=", "!=": "=="}

    def _cmp_txt(self, a, op, b):
        if z3.is_int_value(a) and not z3.is_int_value(b):
            rev = {"<=": ">=", ">=": "<=", "<": ">", ">": "<", "==": "==", "!=": "!="}
            a, b, op = b, a, rev[op]
        return f"{self._p(a, False)} {op} {self._p(b, False)}"

    def _p(self, e, top=True) -> str:
        if not z3.is_app(e):
            return str(e)
        k = e.decl().kind()
        ch = e.children()
        cmp = {z3.Z3_OP_LE: "<=", z3.Z3_OP_GE: ">=", z3.Z3_OP_LT: "<",
               z3.Z3_OP_GT: ">", z3.Z3_OP_EQ: "=="}
        if z3.is_string_value(e):
            return repr(e.as_string())
        if z3.is_int_value(e):
            return str(e.as_long())
        if z3.is_true(e):
            return "True"
        if z3.is_false(e):
            return "False"
        if k == z3.Z3_OP_NOT:
            inner = ch[0]
            ik = inner.decl().kind() if z3.is_app(inner) else None
            if ik in cmp:
                a, b = inner.children()
                return self._cmp_txt(a, self._FLIP[cmp[ik]], b)
            if ik == z3.Z3_OP_SEQ_CONTAINS:
                a, b = inner.children()
                return f"{self._p(b, False)} NOT in {self._p(a, False)}"
            if z3.is_const(inner) and inner.decl().name() in self._auth_vars:
                return f"{inner.decl().name()} is FALSE"
            return f"NOT({self._p(inner)})"
        if k in cmp:
            a, b = ch
            return self._cmp_txt(a, cmp[k], b)
        if k in (z3.Z3_OP_AND, z3.Z3_OP_OR):
            j = " AND " if k == z3.Z3_OP_AND else " OR "
            txt = j.join(self._p(c, False) for c in ch)
            return txt if top else f"({txt})"
        if k == z3.Z3_OP_SEQ_LENGTH:
            return f"len({self._p(ch[0], False)})"
        if k == z3.Z3_OP_SEQ_CONTAINS:
            return f"{self._p(ch[1], False)} in {self._p(ch[0], False)}"
        if k == z3.Z3_OP_SEQ_PREFIX:
            return f"{self._p(ch[1], False)}.startswith({self._p(ch[0], False)})"
        if k == z3.Z3_OP_SEQ_SUFFIX:
            return f"{self._p(ch[1], False)}.endswith({self._p(ch[0], False)})"
        if k == z3.Z3_OP_SEQ_CONCAT:
            return " + ".join(self._p(c, False) for c in ch)
        if k == z3.Z3_OP_SEQ_EXTRACT:
            s, i, n = ch
            if z3.is_int_value(i) and i.as_long() == 0:
                return f"{self._p(s, False)}[:{self._p(n, False)}]"
            return f"{self._p(s, False)}[{self._p(i, False)}:+{self._p(n, False)}]"
        if k == z3.Z3_OP_SEQ_IN_RE:
            return f"{self._p(ch[0], False)} matches a regular expression"
        if k == z3.Z3_OP_STR_TO_INT:
            return f"int({self._p(ch[0], False)})"
        if k == z3.Z3_OP_INT_TO_STR:
            return f"str({self._p(ch[0], False)})"
        if k in (z3.Z3_OP_ADD, z3.Z3_OP_SUB, z3.Z3_OP_MUL):
            op = {z3.Z3_OP_ADD: " + ", z3.Z3_OP_SUB: " - ", z3.Z3_OP_MUL: "*"}[k]
            txt = op.join(self._p(c, False) for c in ch)
            return txt if top else f"({txt})"
        if k == z3.Z3_OP_UMINUS:
            return f"-{self._p(ch[0], False)}"
        if z3.is_const(e):
            n = e.decl().name()
            return f"{n} is TRUE" if top and n in self._auth_vars and e.sort() == z3.BoolSort() else n
        return " ".join(str(e).split())

    # ===================================================== expression evaluation
    def ev(self, e, st: State):
        if isinstance(e, ir.Const):
            v = e.value
            if isinstance(v, bool):
                return [(st, V("bool", z3.BoolVal(v)))]
            if isinstance(v, int):
                return [(st, V("int", z3.IntVal(v)))]
            if isinstance(v, str):
                return [(st, V("str", z3.StringVal(v)))]
            return [(st, NONE)]
        if isinstance(e, ir.Name):
            return [(st, self._lookup(e.id, st))]
        if isinstance(e, ir.BinOp):
            out = []
            for s1, l in self.ev(e.left, st):
                for s2, r in self.ev(e.right, s1):
                    out.append((s2, self._binop(e, l, r, s2)))
            return out
        if isinstance(e, ir.UnOp):
            return [(s, V("bool", z3.Not(self.as_bool(v))) if e.op == "not"
                     else V("int", -self.as_int(v), v.taint)) for s, v in self.ev(e.operand, st)]
        if isinstance(e, ir.Compare):
            out = []
            for s1, l in self.ev(e.left, st):
                for s2, r in self.ev(e.right, s1):
                    out.append((s2, V("bool", self._compare(e.op, l, r, e))))
            return out
        if isinstance(e, ir.BoolOp):
            # short-circuit: in `a && b` the checks inside b only happen where a is true (`a || b`: where a is false)
            res = [(st, [])]
            for sub in e.values:
                nxt = []
                for s, acc in res:
                    guard = None
                    if acc:
                        guard = z3.And(*acc) if e.op == "and" else z3.Not(z3.Or(*acc))
                        s = s.fork()
                        s.pc.append(guard)
                    for s2, v in self.ev(sub, s):
                        if guard is not None:
                            s2.pc = [p for p in s2.pc if p is not guard]
                        nxt.append((s2, acc + [self.as_bool(v)]))
                res = nxt
            f = z3.And if e.op == "and" else z3.Or
            return [(s, V("bool", f(*acc))) for s, acc in res]
        if isinstance(e, ir.Index):
            out = []
            for s1, b in self.ev(e.base, st):
                for s2, i in self.ev(e.index, s1):
                    v = self._index_read(e, b, i, s2)
                    if b.src == "second" and v.kind == "unk" and v.taint and not i.taint:
                        v.src = "second"          # an element of second-order data is second order
                        self.second_order.add(v.name)
                    out.append((s2, v))
            return out
        if isinstance(e, ir.StrConcat):
            res = [(st, [])]
            for p in e.parts:
                nxt = []
                for s, acc in res:
                    for s2, v in self.ev(p, s):
                        nxt.append((s2, acc + [v]))
                res = nxt
            out = []
            for s, vals in res:
                zs = [self.as_str(v) for v in vals]
                out.append((s, V("str", z3.Concat(*zs) if len(zs) > 1 else zs[0],
                                 any(v.taint for v in vals))))
            return out
        if isinstance(e, ir.ListLit):
            res = [(st, [])]
            for p in e.elems:
                nxt = []
                for s, acc in res:
                    for s2, v in self.ev(p, s):
                        nxt.append((s2, acc + [v]))
                res = nxt
            return [(s, V("list", length=len(vals), elems=vals,
                          taint=any(v.taint for v in vals))) for s, vals in res]
        if isinstance(e, ir.ListRepeat):
            out = []
            for s, c in self.ev(e.count, st):
                n = c.z.as_long() if c.kind == "int" and z3.is_int_value(c.z) else self.as_int(c)
                out.append((s, V("list", length=n, taint=c.taint)))
            return out
        if isinstance(e, ir.CondExpr):
            out = []
            for s1, cv in self.ev(e.test, st):
                for side, s2 in self._branch(cv, s1, e.line, "conditional expression"):
                    out += self.ev(e.a if side == "T" else e.b, s2)
            return out
        if isinstance(e, ir.Call):
            return self._call(e, st)
        r = self._unk(f"opaque{next(self._fresh)}", "state")
        self.var_notes[r.name] = (f"an expression the engine does not model ({type(e).__name__}, "
                                  f"{self.m.rel(st.file)}:{getattr(e, 'line', '?')}) is an unknown value with no "
                                  f"attacker data")
        return [(st, r)]

    def _source_name(self, name):
        return self._match(name, self._lang_list(self.spec.get("sources", {}).get("names")))

    def _lookup(self, name, st):
        if name in st.env:
            return st.env[name]
        if name.endswith(".length") and name[:-7] in st.env and st.env[name[:-7]].kind in ("str", "list", "buf", "unk", "argv"):
            base_v = st.env[name[:-7]]
            return V("int", self._len(base_v), base_v.taint)
        if name.startswith("__fnref__:"):
            key = name[len("__fnref__:"):]
            return V("fn", name=key) if key in self.m.functions else self._unk(name, "state")
        if self.lang in ("typescript", "python") and "." not in name and name in self.m.functions:
            return V("fn", name=name)            # a function used as a value (passed as a callback)
        base = name.split(".")[0]
        consts = self.m.constants.get(st.file, {})
        if name in consts:
            c = consts[name]
            v = V("str", z3.StringVal(c)) if isinstance(c, str) else V("int", z3.IntVal(c))
        elif self._source_name(name):
            v = self._unk(name, "attacker", True)
        elif base in st.env and st.env[base].kind == "unk":
            parent = st.env[base]
            v = self._unk(name, parent.cat, parent.taint)
            if parent.src == "stored":
                v.src = "stored"
                self.stored_names.add(name)
            elif parent.src == "second":
                v.src = "second"
                self.second_order.add(name)
        else:
            v = self._unk(name, "state")
        st.env[name] = v
        return v

    def _binop(self, e, l, r, st):
        taint = l.taint or r.taint
        strish = ("str" in (l.kind, r.kind)) or l.kind == "buf" or r.kind == "buf"
        if e.op == "+" and (strish or (l.kind == "unk" and r.kind == "str")):
            return V("str", z3.Concat(self.as_str(l), self.as_str(r)), taint)
        if e.op == "%" and (l.kind == "str" or (self.lang in ("python", "ruby") and r.kind == "list")):
            # string formatting "..." % x: the result contains the arguments
            parts = [self.as_str(l)]
            for x in (r.elems if r.kind == "list" and r.elems else [r]):
                parts.append(self.as_str(x))
            return V("str", z3.Concat(*parts), taint)
        a, b = self.as_int(l), self.as_int(r)
        if e.op in ("/", "%"):
            if self._checks("div_zero") and self.lang != "typescript":   # x/0 is Infinity in JS
                chk = self._checks("div_zero")[0]
                self.check(st, chk["id"], {"property": "arith", "op": "div", "lang": self.lang},
                           b == 0, e.line,
                           guard=f"check that the divisor is non-zero before line {e.line}",
                           extra_power="division by zero can be forced (crash / DoS)",
                           explicit_cwe=chk.get("cwe"))
            if self.lang in ("c", "cpp") and l.kind in ("int", "unk") and r.kind in ("int", "unk"):
                # C: operands converted to the common type; signed division truncates toward zero
                ct = self._arith_conv(self._ctype(l), self._ctype(r))
                a = self._typed(V("int", a, ctype=self._ctype(l)), ct).z
                b = self._typed(V("int", b, ctype=self._ctype(r)), ct).z
                q = a / b if ct[0] == "u" else z3.If(a >= 0, a / b, -((-a) / b))
                return V("int", q if e.op == "/" else a - b * q, taint, ctype=ct)
            return V("int", a / b if e.op == "/" else a % b, taint)
        if e.op in ("+", "-", "*"):
            if self.lang in ("c", "cpp") and l.kind in ("int", "unk") and r.kind in ("int", "unk"):
                ct = self._arith_conv(self._ctype(l), self._ctype(r))
                a = self._typed(V("int", a, ctype=self._ctype(l)), ct).z
                b = self._typed(V("int", b, ctype=self._ctype(r)), ct).z
                res = a + b if e.op == "+" else a - b if e.op == "-" else a * b
                if ct[0] == "u":
                    return V("int", self._conv(res, ct), taint, ctype=ct)     # unsigned: modulo 2^n, defined
                self._overflow_check(st, e, res, ct)
                return V("int", res, taint, ctype=ct)
            res = a + b if e.op == "+" else a - b if e.op == "-" else a * b
            self._overflow_check(st, e, res)
            return V("int", res, taint)
        return V("int", a + b, taint)

    # ------------------------------------------------------- C / C++ machine integers
    @staticmethod
    def _crange(ct):
        w = int(ct[1:])
        return (-(2 ** (w - 1)), 2 ** (w - 1) - 1) if ct[0] == "i" else (0, 2 ** w - 1)

    def _ctype(self, v):
        if v.ctype:
            return v.ctype
        if v.kind == "int" and z3.is_int_value(z3.simplify(v.z)):
            n = z3.simplify(v.z).as_long()
            return "i32" if INT32_MIN <= n <= INT32_MAX else "i64"
        return "i32"

    @staticmethod
    def _arith_conv(a, b):
        """C usual arithmetic conversions, after integer promotion (LP64)."""
        def promote(t):
            return "i32" if int(t[1:]) < 32 else t
        a, b = promote(a), promote(b)
        wa, wb = int(a[1:]), int(b[1:])
        if a[0] == b[0]:
            return a if wa >= wb else b
        u, sg = (a, b) if a[0] == "u" else (b, a)
        wu, ws = int(u[1:]), int(sg[1:])
        if wu >= ws:
            return u
        return sg if ws > wu else "u" + str(ws)

    def _conv(self, z, to):
        """Value of the integer z converted to the machine type `to` (modular, two's complement)."""
        lo, hi = self._crange(to)
        m = hi - lo + 1
        zz = z3.simplify(z)
        if z3.is_int_value(zz):
            n = zz.as_long()
            return z3.IntVal(n % m if to[0] == "u" else ((n - lo) % m) + lo)
        return z % m if to[0] == "u" else ((z - lo) % m) + lo

    def _typed(self, v, ct):
        """An int value seen as machine type ct (converted only when the value may not fit)."""
        if self.lang not in ("c", "cpp") or not ct or v.kind != "int":
            return v
        src = self._ctype(v)
        if src == ct:
            return V("int", v.z, v.taint, ctype=ct, src=v.src)
        slo, shi = self._crange(src)
        lo, hi = self._crange(ct)
        z = v.z if (slo >= lo and shi <= hi) else self._conv(v.z, ct)
        return V("int", z, v.taint, ctype=ct, src=v.src)

    def _new_typed(self, name, cat, ct):
        z = self._new_var(name, "int", cat)
        if ct:
            self.var_range[name] = self._crange(ct)
        return z

    def _overflow_check(self, st, e, res, ct="i32"):
        """C / C++: signed arithmetic outside the range of its type is undefined behaviour (in practice a
        wrap-around, e.g. a small allocation size). Checked when the operands depend on the attacker; the path
        continues only without the overflow, like after a crash. Unsigned arithmetic wraps: no finding."""
        if self.lang not in ("c", "cpp") or not self._checks("int_overflow") or z3.is_int_value(z3.simplify(res)):
            return
        if not any(self.cats.get(v.decl().name(), ("state",))[0] == "attacker" for v in self._vars([res])):
            return
        lo, hi = self._crange(ct)
        chk = self._checks("int_overflow")[0]
        self.check(st, chk["id"], {"property": "arith", "op": "overflow", "lang": self.lang},
                   z3.Or(res > hi, res < lo), e.line,
                   power_expr=res, power_label=f"value of the expression at line {e.line}",
                   guard=f"bound the operands before line {e.line} so the result fits the integer type "
                         f"(or use checked arithmetic: __builtin_mul_overflow / __builtin_add_overflow)",
                   extra_power="", explicit_cwe=chk.get("cwe"))

    def _compare(self, op, l, r, e):
        if op in ("in", "notin"):
            if r.kind == "list" and r.elems is not None:
                res = z3.Or(*[self._eq(l, x) for x in r.elems]) if r.elems else z3.BoolVal(False)
            elif r.kind == "list":
                res = self._new_var(f"in{next(self._fresh)}", "bool", "state")
            else:
                res = z3.Contains(self.as_str(r), self.as_str(l))
            return z3.Not(res) if op == "notin" else res
        if self.lang in ("c", "cpp") and {l.kind, r.kind} & {"str", "buf", "argv"}:
            other = r if l.kind in ("str", "buf", "argv") else l
            if other.kind == "int" and z3.is_int_value(other.z) and other.z.as_long() == 0:
                return z3.BoolVal(op == "!=")
        if l.kind == "none" or r.kind == "none":
            other = r if l.kind == "none" else l
            nm = f"isnone({other.name or 'x'})#{next(self._fresh)}"
            b = z3.Bool(nm)
            return b if op == "==" else z3.Not(b)
        if self.lang in ("c", "cpp") and l.kind == "int" and r.kind == "int" and (l.ctype or r.ctype):
            # usual arithmetic conversions also apply to comparisons: (int)-1 < sizeof(buf) is FALSE
            ct = self._arith_conv(self._ctype(l), self._ctype(r))
            l, r = self._typed(l, ct), self._typed(r, ct)
        if op == "==":
            return self._eq(l, r)
        if op == "!=":
            return z3.Not(self._eq(l, r))
        a, b = self.as_int(l), self.as_int(r)
        return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]

    def _eq(self, l, r):
        if "str" in (l.kind, r.kind):
            return self.as_str(l) == self.as_str(r)
        if "bool" in (l.kind, r.kind) and l.kind != "int" and r.kind != "int":
            return self.as_bool(l) == self.as_bool(r)
        if l.kind in ("list", "buf", "argv") or r.kind in ("list", "buf", "argv"):
            return self._new_var(f"eq{next(self._fresh)}", "bool", "state")
        return self.as_int(l) == self.as_int(r)

    # ------------------------------------------------------- indexes and buffers
    def _bounds_check(self, st, base_desc, i, length, line, write, semantics):
        chk = self._checks("bounds")
        if not chk:
            return
        managed = semantics in ("python", "managed")
        if semantics == "managed":                     # Java / C#: 0 <= i < length, else an exception
            viol = z3.Or(i < 0, i >= length)
            g = f"check 0 <= index < {base_desc}.length before line {line}"
            pl = "index out of bounds (exception, crash/DoS)"
        elif managed:
            viol = z3.Or(i < -length, i >= length)
            g = f"check -len({base_desc}) <= index < len({base_desc}) before line {line}"
            pl = "index out of bounds (exception, crash/DoS)"
        else:
            viol = z3.Or(i < 0, i >= length)
            g = f"check 0 <= index < {length} before line {line}"
            pl = "write" if write else "read"
        feats = {"property": "bounds", "op": "write" if write else "read",
                 "memory": "managed" if managed else "unsafe", "lang": self.lang}
        self.check(st, chk[0]["id"], feats, viol, line, power_expr=i,
                   power_label=f"reachable index ({pl}), size {length}", guard=g,
                   explicit_cwe=chk[0].get("cwe"))

    def _index_read(self, e, b, i, st):
        if i.kind == "str" or (i.kind == "unk" and b.kind == "unk" and e.semantics == "python"
                               and not isinstance(e.index, ir.Const)):
            # key access (dict / map): no bounds check
            nm = f"{b.name or ir.fmt(e.base)}[{ir.fmt(e.index)}]"
            return self._unk(nm, "attacker" if b.taint else "state", b.taint)
        idx = self.as_int(i)
        checked = e.semantics in ("c", "python", "managed")
        if b.kind == "unk":
            # object of unknown size (pointer, external structure, parameter):
            # no claim about bounds, so we do not invent violations
            b2 = V("list", length=self._new_var(f"len({b.name})", "int", b.cat), taint=b.taint,
                   bufkind="unknown", name=b.name)
            st.pc.append(b2.length >= 0)
            st.env[b.name] = b2
            b = b2
        if b.bufkind == "unknown":
            checked = False
        if b.kind == "buf":
            if checked:
                self._bounds_check(st, ir.fmt(e.base), idx, b.length, e.line, False, "c")
            return V("int", z3.Int(f"elem{next(self._fresh)}"), b.taint)
        if b.kind == "argv":
            self._bounds_check(st, "argv", idx, b.length, e.line, False, "c")
            si = z3.simplify(idx)
            nm = f"argv[{si.as_long()}]" if z3.is_int_value(si) else f"argv[?{next(self._fresh)}]"
            return V("str", self._new_var(nm, "str", "attacker"), True)
        if b.kind == "list":
            ln = b.length if not isinstance(b.length, int) else z3.IntVal(b.length)
            if checked:
                self._bounds_check(st, ir.fmt(e.base), idx, ln, e.line, False, e.semantics)
            si = z3.simplify(idx)
            if b.elems is not None and z3.is_int_value(si) and -len(b.elems) <= si.as_long() < len(b.elems):
                return b.elems[si.as_long()]
            if z3.is_int_value(si) and b.elems is None and b.name:
                # the same element read twice is the same value: a check on octet[0] holds where octet[0] is used
                return self._unk(f"{b.name}[{si.as_long()}]", "attacker" if b.taint else "state", b.taint)
            return self._unk(f"{ir.fmt(e.base)}[{next(self._fresh)}]",
                             "attacker" if b.taint else "state", b.taint)
        if b.kind == "str":
            if e.semantics in ("python", "managed"):
                self._bounds_check(st, ir.fmt(e.base), idx, z3.Length(b.z), e.line, False, e.semantics)
            return V("str", z3.SubString(b.z, idx, 1), b.taint)
        return self._unk(f"opaque{next(self._fresh)}", "attacker" if b.taint else "state", b.taint)

    # ===================================================== calls
    def _eval_args(self, args, st):
        res = [(st, [])]
        for a in args:
            nxt = []
            for s, acc in res:
                for s2, v in self.ev(a, s):
                    nxt.append((s2, acc + [v]))
            res = nxt
        return res

    def _store(self, target_expr, value, st):
        if isinstance(target_expr, ir.Name):
            ct = st.types.get(target_expr.id)
            if ct and value.kind == "int":
                value = self._typed(value, ct)              # int x = expr: converted to the type of x
            elif ct and value.kind == "unk":
                value = V("int", self._typed(V("int", self.as_int(value), value.taint), ct).z, value.taint, ctype=ct)
            st.env[target_expr.id] = value

    def _call(self, e: ir.Call, st: State):
        if e.func == "sizeof":
            # sizeof does not evaluate its argument: no checks, only the size
            a = e.args[0] if e.args else None
            v = st.env.get(a.id) if isinstance(a, ir.Name) else None
            n = v.length if v is not None and v.kind == "buf" else 8
            return [(st, V("int", z3.IntVal(n), ctype="u64" if self.lang in ("c", "cpp") else ""))]
        out = []
        argexprs = list(e.args) + list(e.kwargs.values())
        for s, args in self._eval_args(argexprs, st):
            out += self._call_with(e, e.func, args, s)
        return out

    _MUTATORS = {"append", "extend", "push", "unshift", "insert", "add", "addAll", "put", "putAll", "update",
                 "setdefault", "appendleft", "write", "writelines", "Add", "AddRange", "Append", "AppendLine",
                 "Insert", "push_str", "push_back", "emplace_back", "concat!", "prepend", "store", "set"}

    def _list_op(self, e, f, last, args, st):
        """list.get(i) / list.remove(i) with a constant index on a list whose elements are known."""
        if last not in ("get", "remove", "removeAt", "pop") or "." not in f or f.startswith("__attr__."):
            return None
        if f.startswith("__method__."):
            if not (e.args and isinstance(e.args[0], ir.Name)):
                return None
            name, rest = e.args[0].id, args[1:]
        elif f.startswith("__"):
            return None
        else:
            name, rest = f.rsplit(".", 1)[0], args
        lst = st.env.get(name)
        if lst is None or lst.kind != "list" or lst.elems is None:
            return None
        if last == "pop" and not rest:
            i = len(lst.elems) - 1
        elif len(rest) == 1 and rest[0].kind == "int" and z3.is_int_value(z3.simplify(rest[0].z)):
            i = z3.simplify(rest[0].z).as_long()
        else:
            return None
        if not -len(lst.elems) <= i < len(lst.elems):
            return None
        val = lst.elems[i]
        if last != "get":
            new = copy.copy(lst)
            new.elems = lst.elems[:i] + lst.elems[i + 1:] if i >= 0 else lst.elems[:i] + (lst.elems[i + 1:] if i != -1 else [])
            new.length = len(new.elems)
            new.taint = any(x.taint for x in new.elems)
            st.env[name] = new
        return val

    def _mutate(self, e, f, last, args, st):
        """A method that stores its argument inside the receiver: the receiver now carries that data."""
        if f.startswith("__method__."):
            if not (e.args and isinstance(e.args[0], ir.Name)) or len(args) < 2:
                return
            name, vals = e.args[0].id, args[1:]
        elif f.startswith("__"):
            return
        else:
            name, vals = f.rsplit(".", 1)[0], args
        old = self._lookup(name, st)
        if old is not None and old.kind == "list" and old.elems is not None and last in (
                "append", "push", "add", "Add", "push_back", "emplace_back") and len(vals) == 1:
            new = copy.copy(old)                    # known elements: keep the order exactly (get(i) / remove(i))
            new.elems = list(old.elems) + [vals[0]]
            new.length = len(new.elems)
            new.taint = old.taint or vals[0].taint
            st.env[name] = new
            return
        if not any(v.taint for v in vals):
            return
        if old is None or old.kind in ("fn", "bool", "int"):
            return
        if old.kind == "str" and last in ("append", "Append", "AppendLine", "push_str", "write", "concat!", "add"):
            st.env[name] = V("str", z3.Concat(old.z, self.as_str(vals[-1])), True)
        elif old.kind == "list":
            new = copy.copy(old)
            new.taint = True
            if old.elems is not None and last in ("append", "push", "add", "Add", "push_back", "emplace_back"):
                new.elems = list(old.elems) + [vals[-1]]
                new.length = len(new.elems)
            else:
                new.elems = None
                ln = self._new_var(f"len({name})#{next(self._fresh)}", "int", "state")
                st.pc.append(ln >= 0)
                new.length = ln
            st.env[name] = new
        elif old.kind == "buf":
            return                      # C buffers are written by the library models (strcpy, memcpy...)
        else:
            st.env[name] = self._unk(f"{name}#with{next(self._fresh)}", "attacker", True)

    def _const_prefix(self, sz):
        """Constant prefix of a built string (to recognise SQL commands)."""
        e = z3.simplify(sz)
        while z3.is_app(e) and e.decl().kind() == z3.Z3_OP_SEQ_CONCAT:
            e = e.children()[0]
        return e.as_string() if z3.is_string_value(e) else ""

    def _call_with(self, e, f, args, st):
        L = e.line
        last = f.split(".")[-1]
        if "." not in f and f in st.env and st.env[f].kind == "fn" and st.env[f].name in self.m.functions:
            # calling a function received as a value: cb(x)
            return self._inline(self.m.functions[st.env[f].name], args, st, L)
        # -------------------------------------------- container mutation: list.append(x), sb.append(x), map.put(k, x)
        if last in self._MUTATORS and "." in f:
            self._mutate(e, f, last, args, st)
        r = self._list_op(e, f, last, args, st)
        if r is not None:
            return [(st, r)]
        # -------------------------------------------- attacker sources (request.args.get, input...)
        if self._match(f, self._lang_list(self.spec.get("sources", {}).get("calls"))):
            key = args[0].z.as_string() if args and args[0].kind == "str" and z3.is_string_value(args[0].z) else ""
            nm = f"{f}({key!r})" if key else f"{f}()#{next(self._fresh)}"
            if nm in self.cats:
                return [(st, V("str", z3.String(nm), True))]
            return [(st, V("str", self._new_var(nm, "str", "attacker"), True))]
        # -------------------------------------------- authorization checks (inferred from names)
        az = self._checks("authz")
        if az and (self._match(f, self._lang_list(az[0].get("auth_checks"))) or
                   any(rx.search(last) for rx in self._auth_call_rx)):
            a = self._new_var(f"auth:{last}()@L{L}#{next(self._fresh)}", "bool", "state")
            self._auth_vars.add(a.decl().name())
            st.auth.append(a)
            return [(st, V("bool", a))]
        # -------------------------------------------- sanitizers: a CONTRACT on the output, not a taint eraser
        san = [chk for chk in self._checks("taint") if self._match(f, self._lang_list(chk.get("sanitizers")))]
        if san and self._resolve_user_fn(f, st) is not None:
            # a function of the analysed project with a sanitizer's name: analyse what it really does
            st.note(f"{f}() has the name of a sanitizer but is defined in the project: its code was analysed instead")
            san = []
        if san:
            return [(st, self._sanitize(f, san, args))]
        # -------------------------------------------- sensitive operations (authorization)
        sens = self._authz_detect(e, f, last, args, st)
        # -------------------------------------------- data-flow sinks (injections)
        self._taint_checks(e, f, args, st)
        self._misuse_checks(e, f, args, st)
        self._object_checks(e, f, last, args, st)
        self._regex_checks(e, f, last, args, st)
        # -------------------------------------------- functions defined in the code
        target = self._resolve_user_fn(f, st)
        if target is not None:
            before = st.effects
            res = self._inline(target, args[1:] if f.startswith("__method__.") else args, st, L, bool(sens))
            if sens:
                # the check happens when the function returns: authorization checks made
                # inside it count too, and only paths that actually did something are used
                for back, _ in res:
                    if back.status != "raise" and back.effects > before:
                        self._authz_check(back, sens, L)
            return res
        if sens:
            self._authz_check(st, sens, L)
        r = self._library(e, f, args, st)
        if r is not None:
            return r
        self._run_callbacks(f, last, args, st, L)
        if f in ("__method__.test", "__method__.match") and len(args) >= 2:
            r = self._regex_test(args[0], args[1])
            if r is not None:
                return [(st, r)]
        r = self._regex_call(f, last, args, st)
        if r is not None:
            return [(st, r)]
        st.effects += 1
        if f.startswith("__method__.") and args and args[0].kind == "str" and f[11:] in self._JS_METHODS \
                and self.lang in ("java", "kotlin", "csharp"):
            r = self._str_method(f[11:], args[0], args[1:], st)       # "ABC".charAt(1) on a literal receiver
            if r is not None:
                return [(st, r)]
        if "." in f:
            recv, meth = f.rsplit(".", 1)
            if recv in st.env or recv.split(".")[0] in st.env or (
                    self.lang in ("typescript", "java", "csharp", "go", "kotlin", "rust", "ruby") and meth in self._JS_METHODS
                    and not recv.startswith("__")):
                rv = self._lookup(recv, st)
                r = self._str_method(meth, rv, args, st)
                if r is not None:
                    return [(st, r)]
        taint = any(a.taint for a in args)
        _koff = 1 if f.startswith("__method__.") and len(args) > 1 else 0
        _key_taint = bool(args[_koff].taint) if len(args) > _koff else False   # the KEY picks the record, not the payload
        if _key_taint and self._LOOKUP_RX.match(last):
            # repository / cache lookup by an attacker-chosen key: the record itself belongs to the system,
            # but WHICH record is chosen by the attacker (IDOR is checked when the entry point returns)
            def _names(vs, d=0):
                out = []
                for x in vs:
                    out.append(x.name or (str(x.z) if x.z is not None else ""))
                    if x.elems and d < 3:
                        out += _names(x.elems, d + 1)
                return out
            owned = any(self._OWNER_ARG_RX.search(n) for n in _names(args[_koff:_koff + 1])) or \
                any(self._OWN_RX.search(k) for k in e.kwargs)
            if not owned:
                st.lookups.append((st.file, e.line, f))
            r = V("unk", name=f"{f}()#{next(self._fresh)}", cat="state", taint=False, src="stored")
            self.var_notes.setdefault(r.name, f"the record returned by {f}() is stored data, not the attacker's input "
                                              f"(second-order flows are checked separately)")
            return [(st, r)]
        tin = [a for a in args if a.taint]            # the tainted inputs of the call (arguments and receiver)
        if f.startswith(("__method__.", "__attr__.")) and args:
            taint = taint or args[0].taint
        elif "." in f and not taint:
            # obj.method(): the result carries the receiver's taint (name.trim(), request.getHeader("x").split(...))
            recv = f.rsplit(".", 1)[0]
            if recv in st.env or recv.split(".")[0] in st.env:
                rv = self._lookup(recv, st)
                taint = bool(rv is not None and rv.taint)
                if taint:
                    tin.append(rv)
        if last == "get" and args and args[-1].kind == "str" and z3.is_string_value(args[-1].z) and "." in f \
                and not f.startswith("__"):
            # session.get("role") / config.get("x"): keep the key in the name, so access checks are recognised
            key = args[-1].z.as_string()
            return [(st, self._unk(f"{f.rsplit('.', 1)[0]}.{key}#{next(self._fresh)}",
                                   "attacker" if taint else "state", taint))]
        note = None
        second = False
        if taint and self._result_is_server_data(f):
            # file / database / command output read with an attacker-chosen path, query or command: the content is
            # not chosen directly by the attacker, but it may hold data the attacker stored earlier (second order)
            second = True
        elif taint and tin and all(a.src == "second" for a in tin):
            second = True        # a function of second-order data stays second order
        if second:
            r = self._unk(f"{f}()#{next(self._fresh)}", "attacker", True)
            r.src = "second"
            self.second_order.add(r.name)
            return [(st, r)]
        if f == "__opaque__":
            note = (f"an unsupported construct ({self.m.rel(st.file)}:{L}) is modelled as an unknown value"
                    + (" carrying its operands' taint" if taint else " that carries no attacker data"))
        elif not taint:
            note = f"unmodelled call {f}() returns a value that carries no attacker data (none of its inputs did)"
        r = self._unk(f"{f}()#{next(self._fresh)}", "attacker" if taint else "state", taint)
        if note:
            self.var_notes.setdefault(r.name, note)
        return [(st, r)]

    def _is_second_order(self, name):
        return name.split(":")[0] in self.second_order

    _SERVER_DATA_KINDS = ("path", "sql", "shell", "include")

    def _result_is_server_data(self, f):
        for chk in self._checks("taint"):
            if chk.get("sink_kind") in self._SERVER_DATA_KINDS and self._match(f, self._lang_list(chk.get("sinks"))):
                return True
        return False

    # ------------------------------------------------------- inferred authorization
    # DOM / event-emitter / collection housekeeping: removeEventListener, removeChild, deleteProperty...
    _NOT_SENSITIVE_RX = re.compile(r"(Listener|Listeners|Child|Children|Attribute|Item|Class|Property|Event|Events|"
                                   r"Observer|Handler|Handlers|Timeout|Interval|Callback|Subscription|Hook|Style|"
                                   r"Cookie|Toast|Notification|Highlight|Selection|Range|Mark|Marker|Filter|Tab)s?$")

    def _authz_detect(self, e, f, last, args, st):
        az = self._checks("authz")
        if not az or st.sensitive_ctx:
            return None
        if self._is_browser_file(st.file):
            return None          # code that runs in the browser: authorization belongs to the server
        if self.lang == "csharp" and last.endswith("Async") and len(last) > 5:
            last = last[:-5]     # DeleteOrderAsync -> DeleteOrder
        if self._NOT_SENSITIVE_RX.search(last):
            return None
        _o = 1 if f.startswith("__method__.") else 0
        if len(args) > _o and (self._const_str(args[_o]) or "").startswith("/"):
            return None          # route registration: r.DELETE("/x", h), router.delete("/x", h)
        if re.search(r"(localStorage|sessionStorage|cache|Cache|storage|Storage)\w*\.", f):
            return None          # browser / cache storage housekeeping
        self._sql_lookup(f, args, st, e)
        recv_last = f.rsplit(".", 2)[-2].lower() if f.count(".") >= 1 else ""
        if recv_last in ("session", "cookie", "cookies", "socket", "stream", "connection", "conn", "ws", "req",
                         "res", "request", "response", "timer", "cache", "logger", "span", "tracer", "emitter",
                         "subscription", "observer", "controller", "signal", "worker", "child", "process"):
            return None          # destroying a session / stream / socket is housekeeping, not a resource deletion
        az = az[0]
        kind = sig = None
        explicit = self._match(f, self._lang_list(az.get("sensitive")))
        if explicit:
            kind, sig = "explicit", f"call:{last}"
        elif az.get("auto", True):
            bare = self.lang == "typescript" and last in ("delete", "remove", "clear", "drop")
            if f.split(".")[0] not in ("os", "shutil", "pathlib", "self.items", "list", "dict", "set", "fs",
                                       "Object", "Reflect", "localStorage", "sessionStorage") \
                    and not bare and any(rx.search(last) for rx in self._sens_verb_rx):
                recv = f.rsplit(".", 1)[0] if "." in f else None
                rv = st.env.get(recv) if recv else None
                if not (rv is not None and rv.kind in ("list", "str", "buf")):
                    kind, sig = "verb", f"call:{last}"
            if kind is None and args and self._match(f, ["*.execute", "*.executemany", "execute", "*.query",
                                                          "sqlite3_exec", "mysql_query", "*.raw", "*.$queryRawUnsafe",
                                                          "*.$executeRawUnsafe", "*.unsafe"]):
                q = args[1] if f.startswith("__method__.") and len(args) > 1 else args[0]
                pre = self._const_prefix(self.as_str(q)) if q.kind in ("str", "unk") else ""
                m = re.match(r"\s*(\w+)(?:\s+(?:FROM|TABLE|INTO))?\s+[`\"\[]?(\w+)", pre, re.I)
                if m and m.group(1).upper() == "UPDATE" and not re.search(
                        r"\bSET\b.*\b(role|roles|is_admin|admin|is_superuser|password|passwd|permissions?|privileges?|owner)\b",
                        pre, re.I):
                    m = None          # an ordinary UPDATE is not a privileged operation
                if m and m.group(1).upper() in self._sens_sql:
                    kind, sig = "sql", f"sql:{m.group(1).upper()} {m.group(2).lower()}"
        if kind is None:
            return None
        return {"kind": kind, "sig": sig, "f": f, "cfg": az}

    def _authz_check(self, st, sens, line):
        kind, sig, f, az = sens["kind"], sens["sig"], sens["f"], sens["cfg"]
        if getattr(self, "_root_entry", False) and self.lang not in ("php", "c", "cpp", "python"):
            return               # a function nobody calls (in the analysed code) is not a request the attacker can make
        guards = []
        if st.auth_deco:
            guards.append(f"middleware/decorator {st.auth_deco}")
        mentioned = {v.decl().name() for v in self._vars(st.pc)} & self._auth_vars
        for g in sorted(mentioned):
            m = re.match(r"auth:(.+?)@L(\d+)", g)
            guards.append(f"{m.group(1)} (line {m.group(2)})" if m else f"condition on {re.sub(r'#[0-9]+$', '', g)}")
        protected = bool(guards)
        evidence = ("protected by: " + ", ".join(guards)) if protected else ""
        viol = z3.BoolVal(not protected)
        what = f"{f}()" if kind != "sql" else f"SQL command {sig[4:]}"
        self.check(st, az["id"], {"property": "authz", "op": "sensitive", "sensitive_kind": kind,
                                  "lang": self.lang},
                   viol, line,
                   guard=f"check the user's authorization (role / owner of the resource) "
                         f"and stop if it fails, before line {line}",
                   extra_power=f"sensitive operation {what} can run without any authorization check",
                   explicit_cwe=az.get("cwe"),
                   confidence="high" if kind == "explicit" else "medium",
                   evidence=evidence or "no authorization check on the path",
                   signature=sig)

    def _authz_consistency(self):
        """Consistency inference: if the same operation is protected elsewhere,
        the unprotected paths are high-confidence anomalies."""
        for sig, obs in self.authz_obs.items():
            prot = [o for o in obs if o[0]]
            for ok, ev, entry, file, line, key in obs:
                if ok or key not in self.findings:
                    continue
                f = self.findings[key]
                if prot:
                    p = prot[0]
                    f.confidence = "high"
                    where = p[2] if " /" in p[2] else f"{p[2]}()"
                    f.evidence = (f"INCONSISTENT: the same operation ({sig.split(':', 1)[1]}) is protected in "
                                  f"{where} [{self.m.rel(p[3])}:{p[4]}] ({p[1]}), but not here")
                elif f.confidence != "high":
                    f.evidence = ("no authorization check towards this operation was seen anywhere "
                                  "in the analysed code (may be intended: review the design)")

    # ------------------------------------------------------- dangerous API usage
    @staticmethod
    def _const(x):
        return x.value if isinstance(x, ir.Const) else None

    def _misuse_checks(self, e, f, args, st):
        for chk in self._checks("api_misuse"):
            for r in chk.get("rules", []):
                if not self._match(f, self._lang_list(r.get("calls"))):
                    continue
                hit = True
                if "kwarg" in r:
                    kv = e.kwargs.get(r["kwarg"])
                    if kv is None:
                        hit = False
                    elif "equals" in r:
                        hit = self._const(kv) is r["equals"] or self._const(kv) == r["equals"] and \
                            type(self._const(kv)) is type(r["equals"])
                    elif "equals_name" in r:
                        hit = ir.fmt(kv) in r["equals_name"]
                if "kwarg_dict" in r:
                    kv = e.kwargs.get(r["kwarg_dict"])
                    txt = ir.fmt(kv) if kv is not None else ""
                    hit = kv is not None and r["key"] in txt and "False" in txt
                if "arg0_in" in r:
                    k0 = 1 if f.startswith("__method__.") and len(e.args) > 1 else 0
                    a0 = self._const(e.args[k0]) if e.args else None
                    hit = isinstance(a0, str) and a0.lower() in r["arg0_in"]
                if "arg0_regex" in r:
                    k0 = 1 if f.startswith("__method__.") and len(args) > 1 else 0
                    a0 = self._const_str(args[k0]) if len(args) > k0 else None   # also a variable holding a constant
                    hit = (isinstance(a0, str) and re.search(r["arg0_regex"], a0.strip().lower()) is not None) or (
                        not args and self._match(f, r.get("arg0_optional_for")))
                if "contains" in r and "kwarg" in r:
                    kv = e.kwargs.get(r["kwarg"])
                    hit = kv is not None and r["contains"] in ir.fmt(kv)
                if "missing_kwarg" in r:
                    hit = r["missing_kwarg"] not in e.kwargs and len(e.args) <= r.get("positional_max", 99)
                if "context_names" in r:
                    code = self.m.line_text(st.file, e.line).lower()
                    hit = any(w in code.split("=")[0] for w in r["context_names"]) if "=" in code else False
                if not hit:
                    continue
                self.check(st, chk["id"], {"property": "misuse", "misuse": r["misuse"], "sink": f,
                                           "lang": self.lang},
                           z3.BoolVal(True), e.line, guard=r.get("guard", ""),
                           extra_power=r.get("what", ""), explicit_cwe=r.get("cwe"),
                           confidence=r.get("confidence", "high"),
                           evidence="API misuse: a pattern on the call, not a proof" if r.get("confidence") else "")

    # ------------------------------------------------------- objects: NoSQL injection, mass assignment
    _BODY_RX = re.compile(r"^(req|request|ctx\.request|c\.req)\.(body|query|json|form|values|get_json\(\)|data)(#|$|\.?$)"
                          r"|^params(#|$|\[|\.fetch|\.to_unsafe_h|\.permit!)")
    _OWNER_ARG_RX = re.compile(r"(session\.user|req\.user|request\.user|current_?user|g\.user|user_?id|userid|owner)", re.I)
    _OWN_RX = re.compile(r"(owner|user_?id\b|userid|creator|created_?by|author|tenant|account_?id|belongs|organi[sz]ation_?id|"
                         r"\.user\.id|\buser\b)", re.I)
    _URLISH_RX = re.compile(r"(url|uri|endpoint|host|webhook|callback|baseurl|base_url|target|server|link)", re.I)

    def _raw_attacker_obj(self, v, depth=0):
        """A value that can carry an OBJECT chosen by the attacker (not converted to a string/number)."""
        if v is None or depth > 3:
            return False
        if v.kind == "unk" and v.taint and not v.name.startswith("__obj__"):
            return True
        if v.kind == "unk" and v.name.startswith("__obj__") and v.elems:
            return any(self._raw_attacker_obj(x, depth + 1) for x in v.elems)
        return False

    def _whole_body(self, v, depth=0):
        """The whole request body / query object (or an object spreading it)."""
        if v is None or depth > 3 or v.kind != "unk":
            return False
        if v.taint and self._BODY_RX.match(v.name or ""):
            return True
        # an object literal spreading the body ({...req.body}); a Ruby hash literal lists its fields explicitly
        return bool(v.name.startswith("__obj__") and v.elems and self.lang != "ruby"
                    and any(self._whole_body(x, depth + 1) for x in v.elems))

    def _object_checks(self, e, f, last, args, st):
        off = 1 if f.startswith("__method__.") and len(args) > 1 else 0
        for chk in self._checks("nosql"):
            if self._is_browser_file(st.file) or not self._match(f, self._lang_list(chk.get("sinks"))):
                continue
            q = args[off] if len(args) > off else None
            hit = self._raw_attacker_obj(q)
            self.check(st, chk["id"], {"property": "dataflow", "sink_kind": "nosql", "sink": f, "lang": self.lang},
                       z3.BoolVal(hit), e.line,
                       guard="convert every query value to the expected type (String(x), Number(x), str(x)) or "
                             "validate it with a schema, so operators like {$ne: null} cannot be injected",
                       extra_power=f"the attacker can put an OBJECT (e.g. {{\"$ne\": null}}, {{\"$gt\": \"\"}}) "
                                   f"into the {f}() query and change its logic")
        for chk in self._checks("mass_assign"):
            if self._is_browser_file(st.file) or not self._match(f, self._lang_list(chk.get("sinks"))):
                continue
            vals = list(args[off:]) + ([e_kw for e_kw in []])
            kw_star = None
            if "**" in e.kwargs:
                kw_star = next((a for a in args[::-1] if a.taint), None)
            hit = any(self._whole_body(a) for a in vals) or (kw_star is not None and self._whole_body(kw_star))
            if getattr(self, "_strict_body", False):
                hit = False
            self.check(st, chk["id"], {"property": "dataflow", "sink_kind": "mass_assign", "sink": f, "lang": self.lang},
                       z3.BoolVal(hit), e.line,
                       guard="copy only the allowed fields (an explicit allowlist / DTO), never the whole request body",
                       extra_power=f"every field of the request body reaches {f}(): the attacker can set fields such as "
                                   f"role, isAdmin, ownerId or price")
        # prototype pollution through merge-like helpers: _.merge(target, req.body)
        for chk in self._checks("proto_merge"):
            if not self._match(f, self._lang_list(chk.get("sinks"))):
                continue
            k = off + chk.get("arg", 1)
            src = args[k] if len(args) > k else None
            hit = self._raw_attacker_obj(src)
            self.check(st, chk["id"], {"property": "dataflow", "sink_kind": "prototype", "sink": f, "lang": self.lang},
                       z3.BoolVal(hit), e.line,
                       guard="do not deep-merge untrusted objects; drop __proto__ / constructor / prototype keys "
                             "or merge into Object.create(null)",
                       extra_power=f"an attacker object with a \"__proto__\" key reaches {f}(): it can add properties to "
                                   f"every object of the application")

    def _proto_assign_check(self, s, st):
        """obj[k1][k2] = v with k1 chosen by the attacker: k1 == "__proto__" (or "constructor" followed by
        "prototype") writes into Object.prototype. The forbidden zone is exactly that key value, so a
        guard like `if (k1 === "__proto__") return` makes it UNSAT."""
        chk = self._checks("proto_merge")[0]
        for s1, k1 in self.ev(s.target.base.index, st.fork()):
            if not k1.taint:
                continue
            key = self.as_str(k1)
            viol = z3.Or(key == z3.StringVal("__proto__"), key == z3.StringVal("constructor"))
            self.check(st, chk["id"] + "-assign", {"property": "dataflow", "sink_kind": "prototype",
                                                   "sink": "computed assignment", "lang": self.lang},
                       z3.And(*s1.pc[len(st.pc):], viol) if len(s1.pc) > len(st.pc) else viol, s.line,
                       guard="reject the keys __proto__, constructor and prototype (or use a Map / Object.create(null))",
                       extra_power="the attacker chooses the first key of a nested assignment: with \"__proto__\" "
                                   "the value is written into Object.prototype")
            break

    def _sql_lookup(self, f, args, st, e):
        """SELECT/UPDATE/DELETE ... WHERE id = $1 with an attacker-chosen parameter: an object access."""
        if not self._match(f, ["*.query", "*.execute", "execute", "*.raw", "*.get", "*.all", "*.run"]) or len(args) < 2:
            return
        off = 1 if f.startswith("__method__.") and len(args) > 2 else 0
        q = args[off]
        pre = self._const_prefix(self.as_str(q)) if q.kind == "str" else ""
        if not re.match(r"\s*(SELECT|UPDATE|DELETE)\b", pre, re.I) or self._OWN_RX.search(pre):
            return
        params = args[off + 1:]
        flat = []
        for p in params:
            flat += (p.elems or []) if p.kind == "list" else [p]
        if any(p.taint for p in flat) and not any(self._OWNER_ARG_RX.search(p.name or "") for p in flat if p.kind == "unk"):
            st.lookups.append((st.file, e.line, f))

    # ------------------------------------------------------- IDOR
    def _idor_check(self, end, owned_entry=False):
        """At the end of an entry point: a record fetched by an attacker-chosen key was used, the path is
        AUTHENTICATED (some access check or login decorator), but no condition on the path compares the
        record's owner with the current user. Public data (no authentication at all) is not reported."""
        chk = next(iter(self._checks("idor")), None)
        if chk is None or not end.lookups or end.status == "raise" or self._is_browser_file(end.file):
            return
        names = {v.decl().name() for v in self._vars(end.pc)}
        role_rx = re.compile(r"(admin|role|perm|superuser|staff|scope|privilege|manage|write|read|guard\()", re.I)
        if role_rx.search(end.auth_deco or "") or any(role_rx.search(n) for n in names & self._auth_vars) \
                or any(role_rx.search(n) for n in names if "auth:" in n):
            return          # role-based authorization: privileged users may access any record
        login_rx = re.compile(r"(session\.user|req\.user|request\.user|current_?user|g\.user|logged|authenticated|"
                              r"verify_?(jwt|token)|is_?auth|token)", re.I)
        authenticated = bool(end.auth_deco) or any(login_rx.search(n) for n in names)
        if not authenticated:
            return
        # ownership is a property of the handler: a check on any of its paths (e.g. "not found OR not yours
        # -> 404") protects the record on every path
        owned = owned_entry or any(self._OWN_RX.search(n) for n in names)
        for file, line, call in end.lookups[:3]:
            st = end.fork()
            st.file = file
            self.check(st, chk["id"], {"property": "authz", "op": "object", "sensitive_kind": "idor",
                                       "sink": call, "lang": self.lang},
                       z3.BoolVal(not owned), line,
                       guard="after loading the record, check that it belongs to the current user (owner / tenant) "
                             "or filter the query by the current user's id",
                       extra_power=f"any logged-in user can read or change the record loaded by {call}() "
                                   f"just by changing its id",
                       confidence="medium",
                       evidence=("the record's owner is compared with the current user" if owned else
                                 "the record is chosen by an id from the request and the handler never compares its "
                                 "owner with the current user"),
                       signature=f"idor:{call.split('.')[-1]}")

    # ------------------------------------------------------- regular expressions: ReDoS
    _NESTED_Q = re.compile(r"\((?:\?:)?(?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]|\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)[+*]"
                           r"|(?:\.\*|\\w[+*]|\\S[+*]){2,}")

    def _regex_source(self, v):
        if v is None or v.kind != "str" or not z3.is_string_value(v.z):
            return None
        src = v.z.as_string()
        if self.lang == "typescript":
            return src[1:src.rfind("/")] if src.startswith("/") and src.rfind("/") > 0 else None
        return src

    def _regex_checks(self, e, f, last, args, st):
        chk = next(iter(self._checks("redos")), None)
        if chk is None:
            return
        pat = subj = None
        if self.lang == "typescript":
            if f in ("__method__.test", "__method__.exec") and len(args) >= 2:
                pat, subj = self._regex_source(args[0]), args[1]
            elif last in ("match", "matchAll", "replace", "replaceAll", "split", "search") and args:
                recv = args[0] if f.startswith("__method__.") else (self._lookup(f.rsplit(".", 1)[0], st) if "." in f else None)
                rx = args[1] if f.startswith("__method__.") and len(args) > 1 else args[0]
                pat, subj = self._regex_source(rx), recv
        elif self.lang == "python" and f in ("re.match", "re.search", "re.fullmatch", "re.findall", "re.finditer",
                                             "re.sub", "re.split") and len(args) >= 2:
            pat = self._regex_source(args[0])
            subj = args[2] if f == "re.sub" and len(args) > 2 else args[1]
        if pat is None or subj is None or not subj.taint or not self._NESTED_Q.search(pat):
            return
        s_ = self.as_str(subj)
        # exponential backtracking needs a long input: a length limit on the path is a real mitigation
        self.check(st, chk["id"], {"property": "dataflow", "sink_kind": "redos", "sink": f, "lang": self.lang},
                   z3.Length(s_) >= chk.get("min_length", 40), e.line,
                   power_expr=z3.Length(s_), power_label="input length the attacker can send to the regex",
                   guard="rewrite the regex without nested quantifiers (e.g. (a+)+ -> a+) or limit the input length "
                         "before matching; consider a linear-time engine (RE2)",
                   extra_power=f"the regex /{pat}/ has nested quantifiers: a crafted input makes matching take "
                               f"exponential time (CPU denial of service)")

    # ------------------------------------------------------- data-flow sinks
    _SERVER_ONLY = {"url", "sql", "shell", "path", "deserialization", "template", "redirect"}

    _pkg_cache = {}

    @classmethod
    def _package_kind(cls, file):
        """'browser' / 'server' / None from the nearest package.json (its dependencies)."""
        import json as _json, os as _os
        d = _os.path.dirname(_os.path.abspath(file))
        seen = []
        while d and d not in cls._pkg_cache:
            seen.append(d)
            pj = _os.path.join(d, "package.json")
            if _os.path.exists(pj):
                kind = None
                try:
                    data = _json.load(open(pj, encoding="utf-8"))
                    deps = {**data.get("dependencies", {}), **data.get("devDependencies", {}),
                            **data.get("peerDependencies", {})}
                    server = any(k in deps for k in ("express", "fastify", "koa", "@nestjs/core", "hono", "@hapi/hapi",
                                                     "restify", "pg", "mysql2", "mongodb", "mongoose", "sequelize",
                                                     "prisma", "@prisma/client", "knex"))
                    browser = any(k in deps for k in ("react", "react-dom", "vue", "svelte", "@angular/core", "next",
                                                      "vite", "solid-js", "preact"))
                    kind = "browser" if browser and not server else "server" if server else None
                except Exception:
                    kind = None
                cls._pkg_cache[d] = kind
                break
            parent = _os.path.dirname(d)
            if parent == d:
                cls._pkg_cache[d] = None
                break
            d = parent
        kind = cls._pkg_cache.get(d)
        for x in seen:
            cls._pkg_cache[x] = kind
        return kind

    def _is_browser_file(self, file):
        """JS/TS that runs in the user's browser: server-side sinks (SSRF, SQL, shell, files) do not apply."""
        if self.lang != "typescript":
            return False
        if file.endswith((".tsx", ".jsx")):
            return True
        return self._package_kind(file) == "browser"

    _CTYPE_CALLS = {"setHeader", "writeHead", "set", "header", "type", "contentType", "setContentType",
                    "addHeader", "set_header"}
    _NON_HTML_CT = re.compile(r"event-stream|json|text/plain|octet-stream|csv|image/|application/(?!xhtml)", re.I)

    def _note_content_type(self, f, args, st):
        """Remember the response Content-Type: an XSS sink only matters when the browser renders HTML."""
        last = f.split(".")[-1]
        if last not in self._CTYPE_CALLS:
            return
        consts = [a.z.as_string() for a in args if a is not None and a.kind == "str" and z3.is_string_value(a.z)]
        if last in ("type", "contentType", "setContentType"):
            vals = consts[-1:]
        else:
            vals = [consts[i + 1] for i, c in enumerate(consts[:-1]) if c.lower() == "content-type"]
        if vals:
            st.ctype = vals[-1].lower()

    _SHELL_RX = re.compile(r"^(\S*/)?(sh|bash|zsh|dash|ksh|ash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$", re.I)
    _SHELL_PREFIX_RX = re.compile(r"^\s*(\S*/)?(sh|bash|zsh|dash|ksh|ash|cmd|cmd\.exe|powershell|pwsh)\s+(-c|/c|-Command)\s+$",
                                  re.I)

    def _const_str(self, v):
        if v is not None and v.kind == "str" and v.z is not None:
            z = z3.simplify(v.z)
            if z3.is_string_value(z):
                return z.as_string()
        return None

    def _managed_shell_script(self, f, args, off, a):
        """Java Runtime.exec / ProcessBuilder and C# Process.Start do not use a shell: ';' or '$(...)' only matter
        when the program started IS a shell and the attacker's data is its script. Returns the value holding the
        shell script, or None when no shell is involved."""
        if self.lang in ("go", "rust"):
            prog = self._const_str(args[off]) if len(args) > off else None
            if prog is None or not self._SHELL_RX.match(prog.strip()) or len(args) < off + 3 \
                    or (self._const_str(args[off + 1]) or "") not in ("-c", "/c", "-Command"):
                return None
            return args[off + 2]
        if self.lang == "csharp":
            prog = self._const_str(args[off]) if len(args) > off else None
            if prog is None or not self._SHELL_RX.match(prog.strip()):
                return None
            return a
        if a.kind == "list":
            el = a.elems or []
            if len(el) >= 3 and self._SHELL_RX.match(self._const_str(el[0]) or "") \
                    and (self._const_str(el[1]) or "") in ("-c", "/c", "-Command"):
                return el[2]
            return None
        if a.kind in ("str", "unk") and a.z is not None:
            z = z3.simplify(self.as_str(a))
            parts = [z]
            while parts and z3.is_app(parts[0]) and parts[0].decl().kind() == z3.Z3_OP_SEQ_CONCAT:
                parts = list(parts[0].children()) + parts[1:]
            head = parts[0] if parts else None
            if head is not None and z3.is_string_value(head) and self._SHELL_PREFIX_RX.match(head.as_string()):
                return a              # "sh -c " + input: the input is the script (as far as it has no spaces)
            return None
        return None

    # ------------------------------------------------------- sanitizer contracts and context-aware forbidden zones
    _SAFE_TOKEN = z3.Star(z3.Union(z3.Range("a", "z"), z3.Range("A", "Z"), z3.Range("0", "9"), z3.Re("_")))
    _SQL_BARE = z3.Star(z3.Union(z3.Range("a", "z"), z3.Range("A", "Z"), z3.Range("0", "9"), z3.Re("_"), z3.Re(".")))
    _DIGITS = z3.Star(z3.Range("0", "9"))
    # characters an "escape" sanitizer neutralises, by sink kind
    _ESCAPED = {
        "sql": ["'", '"', "\\"],
        "html": ["<", ">", '"', "'", "&"],          # exactly what the escape contract test checks (no backtick)
        "shell": [";", "|", "&", "$", "`", "\n", "(", ")", "<", ">", "'", '"', "\\"],
        "regex": ["(", ")", "[", "]", "{", "}", "*", "+", "?", ".", "^", "$", "|", "\\"],
    }
    _DEFAULT_CONTRACT = {"sql": "escape", "html": "escape", "shell": "literal", "path": "filename",
                         "include": "filename", "regex": "literal", "xml": "literal"}
    _CONTRACT_TEXT = {
        "escape": "its output contains no character that is special for this sink (quotes, brackets, metacharacters)",
        "literal": "its output is a complete quoted or encoded token, harmless in any position",
        "digits": "its output contains only digits",
        "filename": "its output is a single path component (no '/' or '\\', not '..')",
        "component": "its output has no '/' unless it is exactly '/' (it can still be '.' or '..')",
        "normalize": "its output has no '..' segments (the code is assumed to check it against the base directory)",
    }
    _CONTEXT_KINDS = ("sql", "html", "shell", "path", "include")
    # characters a sanitizer of each kind can ADD to its output (escape sequences, quotes, entities, %XX)
    _ALNUM = [chr(c) for c in range(48, 58)] + [chr(c) for c in range(65, 91)] + [chr(c) for c in range(97, 123)]
    _ADDS = {("escape", "html"): set("&#;") | set(_ALNUM), ("escape", "sql"): {"\\", "'"},
             ("escape", "shell"): {"\\"}, ("escape", "regex"): {"\\"},
             ("literal", None): {"'", '"', "\\", "%", "&", "#", ";"} | set(_ALNUM),
             ("filename", None): set(), ("component", None): set(), ("normalize", None): set()}
    # characters that matter at a sink kind, for the character-preservation property
    _DANGER = {"sql": ["'", '"', "\\", ";", "-", "#", "/", "*", " ", "(", ")", "="],
               "html": ["<", ">", '"', "'", "`", "=", " ", "\t", "\n", "&", ":"],
               "shell": [";", "|", "&", "$", "`", "\n", "\r", "(", ")", "<", ">", "'", '"', "\\"],
               "path": ["/", "\\", "."], "include": ["/", "\\", "."]}
    _SHELL_BARE = [";", "|", "&", "$", "`", "\n", "(", ")", "<", ">"]
    _URL_ATTR_RX = re.compile(r"(?:href|src|action|formaction|xlink:href|data|poster)\s*=\s*[\"']?$", re.I)

    def _contract_for(self, chk, f):
        for pat, kind in (chk.get("sanitizer_contracts") or {}).items():
            if fnmatch.fnmatchcase(f, pat):
                return kind
        return chk.get("sanitizer_contract") or self._DEFAULT_CONTRACT.get(chk.get("sink_kind"), "escape")

    def _contract(self, sink_kind, contract, y, payload=""):
        if contract == "literal":
            return z3.InRe(y, self._SAFE_TOKEN)
        if contract == "digits":
            return z3.InRe(y, self._DIGITS)
        if contract == "filename":
            return z3.And(z3.Not(z3.Contains(y, z3.StringVal("/"))), z3.Not(z3.Contains(y, z3.StringVal("\\"))),
                          y != z3.StringVal(".."), y != z3.StringVal("."))
        if contract == "component":
            return z3.Or(z3.Not(z3.Contains(y, z3.StringVal("/"))), y == z3.StringVal("/"))
        if contract == "normalize":
            return z3.And(z3.Not(z3.Contains(y, z3.StringVal("../"))), z3.Not(z3.Contains(y, z3.StringVal("..\\"))),
                          y != z3.StringVal(".."), z3.Not(z3.SuffixOf(z3.StringVal("/.."), y)))
        chars = self._ESCAPED.get(sink_kind) or ([payload] if payload else [])
        return z3.And(*[z3.Not(z3.Contains(y, z3.StringVal(c))) for c in chars]) if chars else z3.BoolVal(True)

    def _sanitize(self, f, checks, args):
        """y = sanitizer(x). The output stays attacker-influenced; what the sanitizer guarantees is a CONTRACT
        on y for the sink kinds it is listed for, conjoined to the query at those sinks (and identity on inputs
        that already satisfy it). At sinks of another kind y is an unconstrained attacker string."""
        x = next((a for a in args if a.taint), None)
        n = next(self._fresh)
        if x is None:
            return V("str", self._new_var(f"sanitized{n}", "str", "state"), False)
        y = self._new_var(f"{f}()#san{n}", "str", "attacker")
        xs = self.as_str(x)
        self.contracts[y.decl().name()] = [(chk.get("sink_kind"), self._contract_for(chk, f), f, xs) for chk in checks]
        return V("str", y, True)

    def _contract_constraints(self, sink_kind, sz, payload="", pc=()):
        """Contracts of the sanitizer outputs inside sz that apply to this sink kind.
        Returns (constraints, [(function, kinds)] of outputs whose sanitizer is for OTHER sink kinds)."""
        cons, other = [], []
        direct = {v.decl().name() for v in self._vars([sz])}
        work, seen = list(self._vars([sz] + list(pc))), set()   # also outputs reaching the sink through the path
        while work:                                               # condition or through another sanitizer's input
            v = work.pop(0)
            if v.decl().name() in seen:
                continue
            seen.add(v.decl().name())
            c = self.contracts.get(v.decl().name())
            if not c:
                continue
            work += [x for _, _, _, xs in c for x in self._vars([xs])]
            mine = [(k, ct, fn, xs) for k, ct, fn, xs in c if k == sink_kind or
                    (sink_kind == "include" and k == "path")]
            if not mine:
                if v.decl().name() in direct:
                    other.append((c[0][2], sorted({k for k, *_ in c})))
                # sanitizer of another kind: its output still comes from its input. A character that matters
                # here and that the sanitizer never adds can be in the output only if it was in the input.
                for k, ct, fn, xs in c[:1]:
                    if ct == "digits":
                        cons.append(z3.InRe(v, self._DIGITS))
                        continue
                    adds = self._ADDS.get((ct, k), self._ADDS.get((ct, None), None))
                    if adds is None:
                        continue
                    for ch in self._DANGER.get(sink_kind, [payload] if payload else []):
                        if ch not in adds:
                            cons.append(z3.Implies(z3.Contains(v, z3.StringVal(ch)), z3.Contains(xs, z3.StringVal(ch))))
                continue
            for k, ct, fn, xs in mine:
                cons.append(self._contract(sink_kind, ct, v, payload))
                if ct in ("escape", "digits", "filename", "component", "normalize"):
                    # an escaping function leaves an already harmless string unchanged
                    cons.append(z3.Implies(self._contract(sink_kind, ct, xs, payload), v == xs))
        return cons, other

    @staticmethod
    def _concat_parts(sz):
        e = z3.simplify(sz)
        out = []

        def walk(x):
            if z3.is_app(x) and x.decl().kind() == z3.Z3_OP_SEQ_CONCAT:
                for ch in x.children():
                    walk(ch)
            else:
                out.append(x)
        walk(e)
        return out

    @staticmethod
    def _quote_state(text, quotes):
        q = None
        for ch in text:
            if q is None and ch in quotes:
                q = ch
            elif q is not None and ch == q:
                q = None
        return q

    def _any_contains(self, p, chars):
        return z3.Or(*[z3.Contains(p, z3.StringVal(c)) for c in chars])

    def _ctx_forbidden(self, kind, prefix, p, first, pc):
        """Forbidden zone for the piece p of the sink string, given the constant text before it.
        Returns (formula, context description)."""
        if kind == "sql":
            q = self._quote_state(prefix, "'\"`")
            if q:
                return z3.Or(z3.Contains(p, z3.StringVal(q)), z3.Contains(p, z3.StringVal("\\"))), \
                    f"inside a {q}-quoted SQL literal: the input must not contain {q} or \\"
            return z3.Not(z3.InRe(p, self._SQL_BARE)), \
                "outside quotes (number or identifier position): any character beyond letters, digits, '_' and '.' changes the query"
        if kind == "shell":
            q = self._quote_state(prefix, "'\"")
            if q == "'":
                return z3.Contains(p, z3.StringVal("'")), "inside single quotes in a shell command"
            if q == '"':
                return self._any_contains(p, ['"', "$", "`", "\\"]), "inside double quotes in a shell command"
            return self._any_contains(p, self._SHELL_BARE), \
                "unquoted in a shell command: ; | & $ ` ( ) < > and new lines start another command"
        if kind == "html":
            low = prefix.lower()
            lt, gt = low.rfind("<"), low.rfind(">")
            if lt > gt:
                seg = prefix[lt:]
                url = self._URL_ATTR_RX.search(seg)
                js = z3.Or(z3.PrefixOf(z3.StringVal("javascript:"), p), z3.PrefixOf(z3.StringVal("data:"), p)) \
                    if url else z3.BoolVal(False)
                q = self._quote_state(seg, "'\"")
                if q:
                    return z3.Or(z3.Contains(p, z3.StringVal(q)), js), \
                        f"inside a {q}-quoted HTML attribute" + (" holding a URL" if url else "")
                return z3.Or(self._any_contains(p, [" ", "\t", "\n", "\r", "\f", ">", '"', "'", "`", "<", "="]), js), \
                    "inside an unquoted HTML attribute or tag: a space or > is enough"
            if low.rfind("<script") > low.rfind("</script"):
                seg = prefix[low.rfind("<script"):]
                seg = seg[seg.find(">") + 1:] if ">" in seg else ""
                q = self._quote_state(seg, "'\"`")
                if q:
                    return self._any_contains(p, [q, "\\", "</", "\n"]), f"inside a {q}-quoted JavaScript string"
                return z3.Not(z3.InRe(p, self._SAFE_TOKEN)), "inside a <script> block"
            return z3.Contains(p, z3.StringVal("<")), "in HTML text"
        # path / include. A path ENDING in '..' names the parent folder: a traversal for operations on folders
        # (rmtree, listdir, chmod...), only a folder name (and an error) for file reads and writes.
        win = not self.posix_paths                       # on Windows '\\' separates folders too
        trav = z3.Or(z3.Contains(p, z3.StringVal("../")), *( [z3.Contains(p, z3.StringVal("..\\"))] if win else []))
        if self._dir_sink:
            trav = z3.Or(trav, p == z3.StringVal(".."), z3.SuffixOf(z3.StringVal("/.."), p),
                         *([z3.SuffixOf(z3.StringVal("\\.."), p)] if win else []))
        if first and not any(self.contracts.get(v.decl().name()) for v in self._vars([p])) \
                and not self._prefix_checked(p, pc):
            absolute = z3.Or(z3.PrefixOf(z3.StringVal("/"), p),
                             *([z3.PrefixOf(z3.StringVal("\\"), p), z3.InRe(p, z3.Concat(z3.Range("A", "z"),
                                z3.Re(":"), z3.Star(self._ANY_RE)))] if win else []))
            return z3.Or(trav, absolute), "the input is the whole path or its start: '..' or an absolute path"
        return trav, "inside a path: '..' segments leave the intended directory"

    def _prefix_checked(self, p, pc):
        """True when the path condition restricts p with startsWith(<constant>) (an allowlisted base)."""
        names = {v.decl().name() for v in self._vars([p])}
        for t in self._subterms(pc):
            if z3.is_app(t) and t.decl().kind() == z3.Z3_OP_SEQ_PREFIX:
                a, b = t.children()
                if z3.is_string_value(z3.simplify(a)) and names & {v.decl().name() for v in self._vars([b])}:
                    return True
        return False

    def _context_violation(self, chk, sz, st):
        """Context-aware forbidden zone: for each piece of the sink string that carries attacker data, the
        context it lands in (decided by the constant text before it) defines what breaks out of it."""
        kind = chk.get("sink_kind")
        kind = "path" if kind == "include" else kind
        top = z3.simplify(sz)
        if z3.is_app(top) and top.decl().kind() == z3.Z3_OP_ITE:
            # the value depends on a condition (e.g. os.path.join with an absolute part): one zone per branch
            c, a_, b_ = top.children()
            va, ca = self._context_violation(chk, a_, st)
            vb, cb = self._context_violation(chk, b_, st)
            return z3.Or(z3.And(c, va), z3.And(z3.Not(c), vb)), "; ".join(x for x in dict.fromkeys([ca, cb]) if x)
        parts = self._concat_parts(sz)
        prefix, ors, ctxs = "", [], []
        for i, p in enumerate(parts):
            if z3.is_string_value(p):
                prefix += p.as_string()
                continue
            hot = [v for v in self._vars([p]) if self.cats.get(v.decl().name(), ("state",))[0] == "attacker"
                   or v.decl().name() in self.contracts]
            if not hot:
                continue
            if p.sort() != z3.StringSort():
                continue
            f, ctx = self._ctx_forbidden(kind, prefix, p, i == 0, st.pc)
            ors.append(f)
            ctxs.append(ctx)
        if not ors:
            return z3.BoolVal(False), ""
        return z3.Or(*ors), "; ".join(dict.fromkeys(ctxs))

    def _taint_checks(self, e, f, args, st):
        browser = self._is_browser_file(st.file)
        self._note_content_type(f, args, st)
        for chk in self._checks("taint"):
            if not self._match(f, self._lang_list(chk.get("sinks"))):
                continue
            if browser and chk.get("sink_kind") in self._SERVER_ONLY:
                continue
            st.effects += 1
            if not args:
                continue
            if chk.get("sink_kind") in ("html", "xss") and st.ctype and self._NON_HTML_CT.search(st.ctype):
                continue                 # response is not HTML (SSE / JSON / plain text): no script execution
            off = 1 if f.startswith("__method__.") and len(args) > 1 else 0   # args[0] is the receiver
            k = off + chk.get("arg", 0)
            for pat, ai in (chk.get("arg_by_sink") or {}).items():
                if fnmatch.fnmatchcase(f, pat):
                    k = off + ai
                    break
            a = args[k] if len(args) > k else args[-1]
            feats = {"property": "dataflow", "sink_kind": chk.get("sink_kind", "generic"),
                     "sink": f, "lang": self.lang}
            if chk.get("sink_kind") == "shell" and self.lang in ("java", "csharp", "go", "kotlin", "rust"):
                a = self._managed_shell_script(f, args, off, a)
                if a is None:            # no shell in between: at most argument injection, not command injection
                    self.check(st, chk["id"], feats, z3.BoolVal(False), e.line, explicit_cwe=chk.get("cwe"), subject=a)
                    continue
            if a.kind == "list" and chk.get("sink_kind") not in ("shell", "deserialization", "nosql"):
                # a list / slice is not a query, path or URL string (gorm db.Where([]uint{id}), ORM conditions)
                self.check(st, chk["id"], feats, z3.BoolVal(False), e.line, explicit_cwe=chk.get("cwe"), subject=a)
                continue
            if a.kind == "list" and chk.get("sink_kind") == "shell":
                if self.lang in ("python", "typescript", "ruby") and a.elems and len(a.elems) >= 3 \
                        and self._const_str(a.elems[0]) is not None \
                        and self._SHELL_RX.match(self._const_str(a.elems[0]) or "") \
                        and (self._const_str(a.elems[1]) or "") in ("-c", "/c", "-Command"):
                    a = a.elems[2]       # ["sh", "-c", script]: the script goes to a shell
                else:
                    self.check(st, chk["id"], feats, z3.BoolVal(False), e.line, explicit_cwe=chk.get("cwe"), subject=a)
                    continue
            if chk.get("sink_kind") == "url" and not a.taint and a.kind in ("unk", "str"):
                head = z3.simplify(self.as_str(a))
                while z3.is_app(head) and head.decl().kind() == z3.Z3_OP_SEQ_CONCAT:
                    head = head.children()[0]
                if z3.is_const(head) and head.decl().name() in self.stored_names \
                        and self._URLISH_RX.search(head.decl().name().split(".")[-1]):
                    self.check(st, chk["id"] + "-stored", dict(feats, sink_kind="url_stored"), z3.Length(head) > 0,
                               e.line,
                               guard="validate stored URLs when they are saved AND before each request: allowlist "
                                     "schemes and hosts, block private / link-local / metadata addresses",
                               extra_power=f"the server requests a URL read from stored data ({head.decl().name()}); "
                                           f"whoever can write that record chooses the destination",
                               confidence="medium",
                               evidence="the URL is not from this request but from a database record: check who can "
                                        "create or edit it and whether internal addresses are blocked")
                    continue
            if not a.taint or (a.kind == "unk" and a.name.startswith(("__obj__", "__fn__"))):
                # untainted, or an object literal (JSON body / query builder options): no injection
                self.check(st, chk["id"], feats, z3.BoolVal(False), e.line, explicit_cwe=chk.get("cwe"), subject=a)
                continue
            payload = chk.get("payload_contains", "")
            ctx = ""
            sz = self.as_str(a)
            avars = [v for v in self._vars([sz]) if v.sort() == z3.StringSort()
                     and self.cats.get(v.decl().name(), ("state",))[0] == "attacker"]
            if chk.get("attacker_controls_prefix"):
                # the attacker must choose the START of the URL (scheme and host). If the string
                # begins with a constant or with a system value, the destination is not theirs.
                head = z3.simplify(sz)
                while z3.is_app(head) and head.decl().kind() == z3.Z3_OP_SEQ_CONCAT:
                    head = head.children()[0]
                lead = [v for v in avars if v.eq(head)]
                viol = z3.And(z3.PrefixOf(lead[0], sz), z3.Length(lead[0]) > 0) if lead else z3.BoolVal(False)
                if not lead and chk.get("sink_kind") == "url" and z3.is_const(head) \
                        and head.decl().name() in self.stored_names and self._URLISH_RX.search(head.decl().name()):
                    # second-order SSRF: the destination comes from a stored record that users can write
                    self.check(st, chk["id"] + "-stored", dict(feats, sink_kind="url_stored"),
                               z3.Length(head) > 0, e.line,
                               guard="validate stored URLs when they are saved AND before each request: allowlist "
                                     "schemes and hosts, block private / link-local / metadata addresses",
                               extra_power=f"the server requests a URL read from stored data ({head.decl().name()}); "
                                           f"whoever can write that record chooses the destination",
                               confidence="medium",
                               evidence="the URL is not from this request but from a database record: check who can create "
                                        "or edit it and whether internal addresses are blocked")
            elif chk.get("sink_kind") in self._CONTEXT_KINDS and avars:
                self._dir_sink = self._match(f, self._lang_list(chk.get("dir_sinks")))
                viol, ctx = self._context_violation(chk, sz, st)
            elif not payload:
                viol = z3.BoolVal(bool(avars)) if avars else z3.BoolVal(a.taint)
            elif avars:
                pv = z3.StringVal(payload)
                viol = z3.And(z3.Contains(sz, pv), z3.Or(*[z3.Contains(v, pv) for v in avars]))
            else:
                viol = z3.BoolVal(False)
            conf, evid = "high", ""
            cons, other = self._contract_constraints(chk.get("sink_kind"), sz, payload, st.pc)
            if cons:
                viol = z3.And(viol, *cons)
            raw = [v for v in avars if v.decl().name() not in self.contracts]
            if other and not raw:
                conf = "medium"
                evid = "; ".join(f"the data passes through {fn}(), which neutralises {'/'.join(ks)} contexts, "
                                 f"not {chk.get('sink_kind')}" for fn, ks in other[:2])
            self.check(st, chk["id"], feats, viol, e.line,
                       guard=chk.get("guard", "sanitize or validate the input before the sink"),
                       extra_power=f"attacker-controlled string reaches {f}()"
                                   + (f" ({ctx})" if ctx else f", may contain {payload!r}" if payload else ""),
                       explicit_cwe=chk.get("cwe"), subject=a, confidence=conf, evidence=evid)

    # ------------------------------------------------------- program functions
    def _resolve_user_fn(self, f, st):
        m = self.m
        if self.lang == "c":
            return m.functions.get(f)
        if self.lang == "cpp":
            if f.startswith("self.") and st.cls:
                return m.classes.get(st.cls, {}).get(f[5:])
            if "." not in f:
                return m.functions.get(f)
            last = f.rsplit(".", 1)[1]
            cls = f.rsplit(".", 1)[0].split(".")[-1]
            if cls in m.classes and last in m.classes[cls]:
                return m.classes[cls][last]                       # Cls::static_method / ns::Cls::m
            meths = [ms[last] for ms in m.classes.values() if last in ms and last not in self._MANAGED_BUILTINS
                     and last not in ("push_back", "begin", "end", "find", "insert", "erase", "clear", "empty")]
            return meths[0] if len(meths) == 1 else None
        if f.startswith(("self.", "cls.")) and st.cls:
            meth = f.split(".", 1)[1]
            if "." not in meth:
                return m.classes.get(st.cls, {}).get(meth)
            return None
        if f in m.functions:
            return m.functions[f]
        last = f.split(".")[-1]
        if f.startswith("__method__.") and self.lang in ("java", "csharp", "kotlin") and "." not in f[11:]:
            # new Helper().doSomething(x): a method of a project class with a unique name (the receiver is an
            # expression, so the class is not known; a unique name is required)
            return self._resolve_ts("x." + f[11:], f[11:], st)
        if f.startswith("__"):
            return None
        if self.lang in ("typescript", "java", "csharp", "php", "go", "kotlin", "rust", "ruby"):
            return self._resolve_ts(f, last, st)
        cands = [fn for k, fn in m.functions.items() if fn.name == last]
        if len(cands) == 1 and ("." not in f or f.split(".")[0] not in ("os", "sys", "subprocess",
                                                                      "json", "re", "time")):
            return cands[0]
        if len(cands) > 1:
            same = [c for c in cands if c.file == st.file]
            return same[0] if same else None
        if "." in f and not f.startswith(("self.", "cls.")):
            # object.method(): method of a project class with that name (if unique)
            meths = [ms[last] for ms in m.classes.values() if last in ms and not last.startswith("__")]
            if len(meths) == 1:
                return meths[0]
        return None

    _LOOKUP_RX = re.compile(r"^(find|load|lookup|retrieve|select|fetchBy|getBy|get\w+By|read\w+By|count)\w*$"
                            r"|^\w*(ById|ByName|ByKey|ByEmail|ByUsername|ByToken)$"
                            r"|^(get|fetch|read|load|find)_\w*by_\w+$|^\w+_by_id$|^get_or_404$|^get_object_or_404$"
                            r"|^first_or_404$|^find_one$")

    # names of built-in JS methods: obj.includes(...) is never a project function
    _JS_BUILTINS = {"includes", "push", "pop", "shift", "unshift", "map", "filter", "reduce", "find", "findIndex",
                    "some", "every", "forEach", "slice", "splice", "concat", "join", "split", "indexOf", "keys",
                    "values", "entries", "get", "set", "has", "add", "delete", "clear", "then", "catch", "finally",
                    "toString", "trim", "replace", "replaceAll", "match", "test", "startsWith", "endsWith",
                    "toLowerCase", "toUpperCase", "sort", "reverse", "flat", "flatMap", "assign", "parse",
                    "stringify", "resolve", "reject", "all", "emit", "on", "once", "bind", "call", "apply",
                    "json", "status", "send", "end", "next", "child", "debug", "info", "warn", "error", "log"}

    # Java / C# / PHP library method names that are never project code
    _MANAGED_BUILTINS = {"equals", "hashCode", "getClass", "size", "length", "isEmpty", "contains", "containsKey",
                         "put", "putAll", "remove", "append", "toString", "valueOf", "format", "substring", "charAt",
                         "getBytes", "close", "flush", "write", "print", "println", "read", "Equals", "GetHashCode",
                         "ToString", "Add", "Remove", "Contains", "ContainsKey", "TryGetValue", "Count", "Any", "Where",
                         "Select", "First", "FirstOrDefault", "ToList", "ToArray", "Dispose", "Close", "Write",
                         "WriteLine", "Append", "Format", "Substring", "Split", "Trim", "Replace", "ToLower", "ToUpper",
                         "StartsWith", "EndsWith", "Ok", "BadRequest", "Error", "Close", "Err", "String", "Bytes",
                         "Scan", "Next", "Get", "Set", "Del", "Load", "Store", "Lock", "Unlock", "NotFound", "View", "Json", "Unauthorized",
                         "Forbid", "NoContent", "Created", "CreatedAtAction", "StatusCode", "Content"}

    def _resolve_ts(self, f, last, st):
        """TypeScript/JavaScript: a bare call resolves to a function of the project (same file
        first); obj.method() resolves only to a method of a project class with a unique name,
        never to a free function and never for built-in method names."""
        m = self.m
        if "." not in f:
            cands = [fn for fn in m.functions.values() if fn.name == f]
            same = [c for c in cands if c.file == st.file]
            if same:
                return same[0]
            return cands[0] if len(cands) == 1 else None
        if last in self._JS_BUILTINS or last in self._MANAGED_BUILTINS or last.startswith("__"):
            return None
        meths = [ms[last] for ms in m.classes.values() if last in ms]
        return meths[0] if len(meths) == 1 else None

    def _inline(self, fn: ir.Function, args, st, line, sensitive=False, closure=False):
        if st.depth >= self.max_depth or fn.name in st.calls[-3:]:
            return [(st, self._unk(f"{fn.name}()#{next(self._fresh)}", "attacker" if any(a.taint for a in args) else "state",
                                   any(a.taint for a in args)))]
        caller_env = st.env
        s = st.fork()
        if closure:
            # a callback defined where it is used sees the variables of the enclosing function
            s.env = dict(caller_env)
        else:
            s.env = {k: v for k, v in caller_env.items() if k.startswith(("self.", "request."))}
        for p, a in zip(fn.params, args):
            s.env[p.name] = a
        s.depth += 1
        s.trace.append((st.file, line, f"call {fn.name}()", "call", fn.name))
        s.file, s.func = fn.file or st.file, fn.name
        s.calls = st.calls + [fn.name]
        s.sensitive_ctx = st.sensitive_ctx or sensitive
        if fn.cls:
            s.cls = fn.cls
            if fn.cls != st.cls:
                # method of another object: its self.* state is unknown (not the attacker's)
                s.env = {k: v for k, v in s.env.items() if not k.startswith("self.")}
                if self.lang == "cpp":
                    # C++ member arrays have a fixed size whatever the instance: char owner[16]
                    init = self.m.classes.get(fn.cls, {}).get("__init__")
                    for d in (init.body if init is not None else []):
                        if isinstance(d, ir.Decl) and d.name.startswith("self.") and d.kind in ("charbuf", "intarray"):
                            s.env[d.name] = V("buf", length=d.size, bufkind=d.kind,
                                              content=V("str", z3.StringVal("")) if d.kind == "charbuf" else None)
        results = []
        for end in self.exec_block(fn.body, [s]):
            if end.status == "raise":
                results.append((end, NONE))
                continue
            ret = end.ret if end.ret is not None else NONE
            back = end.fork()
            env = dict(caller_env)
            env.update({k: v for k, v in end.env.items() if k.startswith("self.")})
            back.env, back.status, back.ret, back.depth = env, None, None, st.depth
            back.file, back.func, back.calls, back.cls = st.file, st.func, list(st.calls), st.cls
            back.sensitive_ctx = st.sensitive_ctx
            results.append((back, ret))
        return results

    _ARRAY_HOF = {"forEach", "map", "filter", "find", "findIndex", "findLast", "some", "every", "flatMap",
                  "reduce", "reduceRight", "sort", "toSorted"}
    _PROMISE_HOF = {"then", "catch", "finally"}
    _NO_CALLBACKS = {"get", "post", "put", "delete", "patch", "all", "options", "head", "use", "route", "listen",
                     "describe", "it", "test", "beforeEach", "afterEach", "beforeAll", "afterAll"}

    def _run_callbacks(self, f, last, args, st, line):
        """Higher-order calls: run the body of every function passed as an argument, as a closure
        (it sees the caller's variables). Array methods pass one element of the receiver (tainted if
        the array is), promises pass the resolved value, everything else passes unknown values."""
        fns = [a for a in args if a.kind == "fn" and a.name in self.m.functions]
        if not fns or last in self._NO_CALLBACKS or st.depth >= self.max_depth or self._dry > 1:
            return
        recv = None
        if f.startswith("__method__.") and args:
            recv = args[0]
        elif "." in f:
            recv = self._lookup(f.rsplit(".", 1)[0], st)
        rt = bool(recv is not None and recv.taint)
        for cb in fns:
            fn = self.m.functions[cb.name]
            if last in self._ARRAY_HOF:
                elem = self._unk(f"{(recv.name if recv is not None else 'array') or 'array'}[elem]#{next(self._fresh)}",
                                 "attacker" if rt else "state", rt)
                cargs = ([self._unk(f"acc#{next(self._fresh)}", "state")] if last.startswith("reduce") else []) + [elem]
            elif last in self._PROMISE_HOF:
                cargs = [self._unk(f"resolved#{next(self._fresh)}", "attacker" if rt else "state", rt)]
            else:
                cargs = [self._unk(f"cb_arg{i}#{next(self._fresh)}", "state") for i in range(len(fn.params))]
            try:
                self._inline(fn, cargs, st, line, closure=True)
            except RecursionError:
                pass

    # ------------------------------------------------------- library models
    # wrappers that mark a string as trusted markup and return the SAME characters: the value flows through
    # unchanged (with its sanitizer contracts), after the sink check on the wrapper itself
    # path sinks that only BUILD a path (no read): the result is the same string, not stored data
    _PATH_BUILDERS = {"Paths.get", "Path.of", "File", "new File", "java.io.File", "Path", "Paths.Get", "Path.Combine",
                      "System.IO.Path.Combine", "os.path.join", "path.join", "path.resolve", "filepath.Join",
                      "path.Join", "Pathname.new", "File.join", "PathBuf.from", "Path.new", "std.path.Path.new",
                      "pathlib.Path", "Path.join", "os.path.abspath", "os.path.normpath"}
    _ABS_DISCARDS = {"os.path.join", "pathlib.Path", "Path", "Path.Combine", "System.IO.Path.Combine", "path.resolve",
                     "Path.join", "PathBuf.join"}
    _IDENTITY_MARKERS = {"Markup", "markupsafe.Markup", "html_safe", "raw", "Html.Raw", "HtmlString", "MarkupString",
                         "template.HTML", "RawHtml", "Html", "mark_safe", "SafeString", "sqlalchemy.text", "text"}

    _LIST_TYPES = {"ArrayList", "LinkedList", "Vector", "List", "ArrayDeque", "Stack", "mutableListOf", "arrayListOf",
                   "listOf", "java.util.ArrayList", "java.util.LinkedList"}

    def _library(self, e, f, args, st):
        A = args
        if f in self._LIST_TYPES and not A:
            return [(st, V("list", length=0, elems=[]))]          # new ArrayList<>(): an empty list
        if (f in self._PATH_BUILDERS or f.replace("::", ".") in self._PATH_BUILDERS) and A \
                and all(a.kind in ("str", "unk", "none") for a in A):
            parts = [self.as_str(a) for a in A if a.kind != "none"]
            sep = z3.StringVal("\\" if "Combine" in f else "/")
            z = parts[0]
            discards = f in self._ABS_DISCARDS or f.replace("::", ".") in self._ABS_DISCARDS
            for p in parts[1:]:
                joined = z3.Concat(z, sep, p)
                # os.path.join("/srv", "/etc/passwd") == "/etc/passwd": an absolute part replaces what came before
                z = z3.If(z3.Or(z3.PrefixOf(z3.StringVal("/"), p), z3.PrefixOf(z3.StringVal("\\"), p)), p, joined) \
                    if discards else joined
            return [(st, V("str", z, any(a.taint for a in A)))]
        if (f in self._IDENTITY_MARKERS or f.split("::")[-1] in self._IDENTITY_MARKERS) and len(A) == 1 \
                and A[0].kind in ("str", "unk"):
            return [(st, A[0])]
        if f in ("__new_array__", "__new__"):
            return [(st, self._unk(f"heap#{next(self._fresh)}", "state"))]
        if f == "__out__":
            return [(st, NONE)]
        if f == "__obj__":
            t = any(a.taint for a in A)
            return [(st, V("unk", name=f"__obj__#{next(self._fresh)}", cat="attacker" if t else "state",
                           taint=t, elems=list(A)))]
        if f in ("len", "strlen", "strnlen"):
            v = A[0] if A else NONE
            return [(st, V("int", self._len(v), v.taint, ctype="u64" if self.lang in ("c", "cpp") else ""))]
        if f == "sizeof":
            v = A[0] if A else NONE  # (argument not evaluated for checks: see _call)
            return [(st, V("int", z3.IntVal(v.length if v.kind == "buf" else 8)))]
        if f in ("String", "JSON.stringify", "encodeURIComponent", "encodeURI", "decodeURIComponent",
                 "decodeURI") and A:
            v = A[0]
            return [(st, V("str", self.as_str(v), v.taint))]
        if f in ("parseInt", "Number", "parseFloat", "Number.parseInt", "Math.floor", "Math.trunc") and A:
            f = "int"
        if f in ("path.join", "path.resolve", "path.posix.join") and A:
            zs = [self.as_str(a) for a in A]
            parts = []
            for i, z in enumerate(zs):
                parts += ([z3.StringVal("/")] if i else []) + [z]
            return [(st, V("str", z3.Concat(*parts) if len(parts) > 1 else zs[0], any(a.taint for a in A)))]
        if f == "str":
            v = A[0] if A else NONE
            return [(st, V("str", self.as_str(v), v.taint))]
        if f in ("int", "atoi", "atol", "strtol", "strtoul", "float"):
            v = A[0] if A else NONE
            if v.kind == "int":
                return [(st, v)]
            if v.kind == "unk":
                src = v.name
            elif v.kind == "str" and z3.is_const(v.z):
                src = v.z.decl().name()
            else:
                src = f"expr{next(self._fresh)}"
            nm = f"{'int' if f == 'float' else f}({src})"
            ct = {"atoi": "i32", "atol": "i64", "strtol": "i64", "strtoul": "u64"}.get(f, "") \
                if self.lang in ("c", "cpp") else ""
            zi = self._new_typed(nm, "attacker" if v.taint else "state", ct)
            self.derived[nm] = src
            return [(st, V("int", zi, v.taint, ctype=ct))]
        if f == "input":
            return [(st, V("str", self._new_var(f"input#{next(self._fresh)}", "str", "attacker"), True))]
        if f in ("getenv", "os.getenv", "os.environ.get", "secure_getenv"):
            key = A[0].z.as_string() if A and A[0].kind == "str" and z3.is_string_value(A[0].z) else "?"
            return [(st, V("str", self._new_var(f"env:{key}", "str", "state"), False))]
        if self.lang == "php" and f in ("is_numeric", "ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit") and A:
            sv = self.as_str(A[0])
            digit = z3.Range("0", "9")
            if f == "is_numeric":         # optional sign, digits, optional decimals: no quotes, spaces or ';'
                rx = z3.Concat(z3.Option(z3.Union(z3.Re("-"), z3.Re("+"))), z3.Plus(digit),
                               z3.Option(z3.Concat(z3.Re("."), z3.Star(digit))))
            elif f == "ctype_digit":
                rx = z3.Plus(digit)
            elif f == "ctype_alpha":
                rx = z3.Plus(z3.Union(z3.Range("a", "z"), z3.Range("A", "Z")))
            elif f == "ctype_xdigit":
                rx = z3.Plus(z3.Union(digit, z3.Range("a", "f"), z3.Range("A", "F")))
            else:
                rx = z3.Plus(z3.Union(digit, z3.Range("a", "z"), z3.Range("A", "Z")))
            return [(st, V("bool", z3.InRe(sv, rx)))]
        if self.lang == "php" and f == "filter_var" and len(A) >= 2:
            flag = str(z3.simplify(A[1].z)) if A[1].z is not None else ""
            if "VALIDATE_INT" in (A[1].name or "") or "VALIDATE_IP" in (A[1].name or ""):
                return [(st, V("str", self._new_var(f"validated#{next(self._fresh)}", "str", "state"), False))]
        if f in ("strcmp", "strncmp", "strcasecmp", "strncasecmp") and len(A) >= 2:
            return [(st, V("int", z3.If(self.as_str(A[0]) == self.as_str(A[1]), 0, 1)))]
        if f == "strchr" and len(A) >= 2:
            s, c = A[0], A[1]
            ch = z3.is_int_value(c.z) and 0 < c.z.as_long() < 128 and chr(c.z.as_long()) if c.kind == "int" else None
            cz = z3.StringVal(ch) if ch else z3.SubString(self.as_str(s), 0, 1)
            return [(st, V("int", z3.If(z3.Contains(self.as_str(s), cz), 1, 0)))]
        if f == "strstr" and len(A) >= 2:
            return [(st, V("int", z3.If(z3.Contains(self.as_str(A[0]), self.as_str(A[1])), 1, 0)))]
        if f in ("strcpy", "strncpy", "strcat", "strncat", "memcpy", "memmove", "sprintf",
                 "snprintf", "fgets", "gets", "read", "recv", "scanf", "strlcpy"):
            return self._c_buffer_op(e, f, A, st)
        if f in ("console.log", "console.error", "console.warn", "console.info", "console.debug",
                 "logger.warn", "logger.trace", "log.info", "log.error", "log.warn", "log.debug", "res.status",
                 "res.json", "res.set", "res.setHeader", "res.cookie", "next"):
            return [(st, NONE)]
        if f in ("printf", "puts", "fprintf", "print", "free", "log", "exit", "_exit", "abort",
                 "perror", "fflush", "fclose", "close", "putchar", "fputs",
                 "logging.info", "logging.warning", "logging.error", "logging.debug",
                 "logger.info", "logger.warning", "logger.error", "logger.debug", "self.log"):
            if f in ("exit", "_exit", "abort", "sys.exit"):
                st.status = "raise"
            return [(st, NONE)]
        if f in ("abort", "flask.abort", "sys.exit"):
            st.status = "raise"
            return [(st, NONE)]
        if f in ("os.path.join",) and A:
            zs = [self.as_str(a) for a in A]
            sep = [z3.StringVal("/")] * (len(zs) - 1)
            parts = [x for pair in itertools.zip_longest(zs, sep) for x in pair if x is not None]
            return [(st, V("str", z3.Concat(*parts) if len(parts) > 1 else zs[0], any(a.taint for a in A)))]
        return None

    def _c_buffer_op(self, e, f, A, st):
        L = e.line
        dst = A[0] if A else NONE
        cap = dst.length if dst.kind == "buf" else None
        dname = ir.fmt(e.args[0]) if e.args else "?"
        feats = {"property": "bounds", "op": "write", "memory": "unsafe", "via": f, "lang": self.lang}
        chk = self._checks("bounds")
        rid = chk[0]["id"] if chk else "bounds"
        cw = chk[0].get("cwe") if chk else None

        def put(new):
            if dst.kind == "buf":
                nb = copy.copy(dst)
                nb.content = new
                nb.taint = new.taint
                self._store(e.args[0], nb, st)

        def need_check(need, label, guard):
            if cap is not None and chk:
                self.check(st, rid, feats, need > cap, L, power_expr=need - cap,
                           power_label=label, guard=guard, explicit_cwe=cw)

        if f in ("strcpy", "strcat", "sprintf") and len(A) >= 2:
            if f == "sprintf":
                new = self._format(A[1], A[2:])
            elif f == "strcpy":
                new = V("str", self.as_str(A[1]), A[1].taint)
            else:
                old = dst.content if dst.kind == "buf" and dst.content is not None else V("str", z3.StringVal(""))
                new = V("str", z3.Concat(old.z, self.as_str(A[1])), old.taint or A[1].taint)
            need_check(z3.Length(new.z) + 1, f"bytes written past the end of {dname}[{cap}]",
                       f"check strlen(source) < sizeof({dname}) before line {L}, "
                       f"or use snprintf(..., sizeof({dname}), ...)")
            put(new)
            return [(st, NONE)]
        if f in ("memcpy", "memmove", "strncpy", "strncat", "strlcpy") and len(A) >= 3:
            n = self._typed(A[2], "u64").z if A[2].kind == "int" else self.as_int(A[2])   # size_t: -1 is 2^64-1
            if cap is not None and chk:
                self.check(st, rid, feats, z3.Or(n > cap, n < 0), L, power_expr=n - cap,
                           power_label=f"bytes copied past the end of {dname}[{cap}]",
                           guard=f"check 0 <= n <= sizeof({dname}) before line {L}", explicit_cwe=cw)
            put(V("str", self.as_str(A[1]), A[1].taint))
            return [(st, NONE)]
        if f == "snprintf" and len(A) >= 3:
            n = self._typed(A[1], "u64").z if A[1].kind == "int" else self.as_int(A[1])
            if cap is not None and chk:
                self.check(st, rid, feats, n > cap, L, power_expr=n - cap,
                           power_label=f"declared size beyond the capacity of {dname}[{cap}]",
                           guard=f"pass sizeof({dname}) as the size to snprintf", explicit_cwe=cw)
            new = self._format(A[2], A[3:])
            put(V("str", z3.SubString(new.z, 0, n - 1), new.taint))
            return [(st, NONE)]
        if f in ("fgets", "read", "recv"):
            # fgets(buf, n, stream) / read(fd, buf, n) / recv(s, buf, n, flags): external data
            if f == "fgets":
                bufv, nv, bexpr = A[0] if A else NONE, A[1] if len(A) > 1 else None, e.args[0] if e.args else None
            else:
                bufv, nv, bexpr = A[1] if len(A) > 1 else NONE, A[2] if len(A) > 2 else None, \
                    e.args[1] if len(e.args) > 1 else None
            bcap = bufv.length if bufv.kind == "buf" else None
            if nv is not None and bcap is not None and chk:
                n = self.as_int(nv)
                self.check(st, rid, dict(feats, via=f), n > bcap, L, power_expr=n - bcap,
                           power_label=f"bytes received past the end of {ir.fmt(bexpr)}[{bcap}]",
                           guard=f"use sizeof({ir.fmt(bexpr)}) as the maximum size", explicit_cwe=cw)
            data = self._new_var(f"{f}@L{L}#{next(self._fresh)}", "str", "attacker")
            if nv is not None:
                st.pc.append(z3.Length(data) < z3.If(self.as_int(nv) > 0, self.as_int(nv), 1))
            if bufv.kind == "buf" and bexpr is not None:
                nb = copy.copy(bufv)
                nb.content = V("str", data, True)
                nb.taint = True
                self._store(bexpr, nb, st)
            return [(st, V("int", self._new_var(f"ret_{f}#{next(self._fresh)}", "int", "state")))]
        if f in ("gets", "scanf"):
            target = A[0] if f == "gets" else (A[1] if len(A) > 1 else NONE)
            texpr = e.args[0] if f == "gets" else (e.args[1] if len(e.args) > 1 else None)
            data = self._new_var(f"{f}@L{L}#{next(self._fresh)}", "str", "attacker")
            unbounded = f == "gets" or (f == "scanf" and A and A[0].kind == "str"
                                        and z3.is_string_value(A[0].z) and "%s" in A[0].z.as_string())
            if target.kind == "buf" and chk and unbounded:
                need = z3.Length(data) + 1
                self.check(st, rid, dict(feats, via=f), need > target.length, L, power_expr=need - target.length,
                           power_label=f"bytes written past the end of {ir.fmt(texpr)}[{target.length}]",
                           guard=f"do not use {f}() without a limit: use fgets(buf, sizeof(buf), stdin)",
                           explicit_cwe=cw)
            if target.kind == "buf" and texpr is not None:
                nb = copy.copy(target)
                nb.content = V("str", data, True)
                nb.taint = True
                self._store(texpr, nb, st)
            return [(st, NONE)]
        return [(st, NONE)]

    def _format(self, fmt_v, args):
        if fmt_v.kind != "str" or not z3.is_string_value(fmt_v.z):
            return V("str", self.as_str(fmt_v), fmt_v.taint)
        fmt = fmt_v.z.as_string()
        parts, taint, ai, i = [], False, 0, 0
        while i < len(fmt):
            if fmt[i] == "%" and i + 1 < len(fmt):
                j = i + 1
                while j < len(fmt) and fmt[j] in "0123456789.-+ #lhzjt*":
                    j += 1
                spec = fmt[j] if j < len(fmt) else "s"
                if spec == "%":
                    parts.append(z3.StringVal("%"))
                elif ai < len(args):
                    a = args[ai]
                    ai += 1
                    parts.append(self.as_str(a) if spec == "s" else z3.IntToStr(self.as_int(a)))
                    taint = taint or a.taint
                i = j + 1
            else:
                j = fmt.find("%", i)
                j = len(fmt) if j < 0 else j
                parts.append(z3.StringVal(fmt[i:j]))
                i = j
        z = z3.Concat(*parts) if len(parts) > 1 else (parts[0] if parts else z3.StringVal(""))
        return V("str", z, taint)

    _ANY_RE = z3.Full(z3.ReSort(z3.StringSort()))

    def _regex_test(self, rx_v, subj):
        """/^...$/.test(x) in JavaScript."""
        if rx_v.kind != "str" or not z3.is_string_value(rx_v.z):
            return None
        src = rx_v.z.as_string()
        if not src.startswith("/"):
            return None
        body, _, flags = src[1:].rpartition("/")
        return self._regex_bool(body, flags, subj, "js")

    def _regex_bool(self, body, flags, subj, flavor, mode="search"):
        """Translate a simple regular expression (character classes, literals, quantifiers + * ? {n,m}) into
        a Z3 regular-expression membership, with the anchor semantics of each language:
        JavaScript ^ $ (whole string unless the m flag), Ruby \\A \\z \\Z and ^ $ (LINE anchors: a new line in the
        input bypasses them), Python fullmatch / match / search with $ also matching before a final new line.
        Returns None when the expression uses a construct that is not modelled."""
        icase = "i" in flags
        line_mode = flavor == "ruby" or "m" in flags
        sa = ea = None
        if body.startswith("\\A"):
            sa, body = "abs", body[2:]
        elif body.startswith("^"):
            sa, body = ("line" if line_mode else "abs"), body[1:]
        if body.endswith("\\z") and not body.endswith("\\\\z"):
            ea, body = "abs", body[:-2]
        elif body.endswith("\\Z") and not body.endswith("\\\\Z"):
            ea, body = ("absnl" if flavor == "ruby" else "abs"), body[:-2]
        elif body.endswith("$") and not body.endswith("\\$"):
            ea, body = ("line" if line_mode else "absnl" if flavor == "python" else "abs"), body[:-1]
        if mode == "fullmatch":
            sa, ea = "abs", "abs"
        elif mode == "match":
            sa = "abs"
        CLS = {"d": [("0", "9")], "w": [("a", "z"), ("A", "Z"), ("0", "9"), ("_", "_")]}

        def ranges_re(rs):
            parts = [z3.Range(a, b) if a != b else z3.Re(a) for a, b in rs]
            if icase:
                parts += [z3.Range(a.upper(), b.upper()) for a, b in rs if a.isalpha() and b.isalpha()]
                parts += [z3.Range(a.lower(), b.lower()) for a, b in rs if a.isalpha() and b.isalpha()]
            return parts[0] if len(parts) == 1 else z3.Union(*parts)

        items, i = [], 0
        try:
            while i < len(body):
                c = body[i]
                if c == "[":
                    j = body.index("]", i + 1)
                    inner = body[i + 1:j]
                    if inner.startswith("^"):
                        return None
                    rs, k = [], 0
                    while k < len(inner):
                        if inner[k] == "\\" and k + 1 < len(inner):
                            e = inner[k + 1]
                            rs += CLS.get(e, [(e, e)])
                            k += 2
                        elif k + 2 < len(inner) and inner[k + 1] == "-":
                            rs.append((inner[k], inner[k + 2]))
                            k += 3
                        else:
                            rs.append((inner[k], inner[k]))
                            k += 1
                    atom, i = ranges_re(rs), j + 1
                elif c == "\\":
                    e = body[i + 1]
                    if e in "dw":
                        atom = ranges_re(CLS[e])
                    elif e.isalnum():
                        return None
                    else:
                        atom = z3.Re(e)
                    i += 2
                elif c in "()|.":
                    return None
                else:
                    atom, i = (ranges_re([(c, c)]) if icase and c.isalpha() else z3.Re(c)), i + 1
                if i < len(body) and body[i] in "+*?{":
                    q = body[i]
                    if q == "+":
                        atom = z3.Plus(atom); i += 1
                    elif q == "*":
                        atom = z3.Star(atom); i += 1
                    elif q == "?":
                        atom = z3.Option(atom); i += 1
                    else:
                        j = body.index("}", i)
                        lo, _, hi = body[i + 1:j].partition(",")
                        lo = int(lo)
                        hi = int(hi) if hi else (lo if "," not in body[i + 1:j] else None)
                        atom = z3.Loop(atom, lo, hi) if hi is not None else z3.Concat(z3.Loop(atom, lo, lo), z3.Star(atom))
                        i = j + 1
                items.append(atom)
        except (ValueError, IndexError):
            return None
        if not items:
            return None
        rx = items[0] if len(items) == 1 else z3.Concat(*items)
        anyre = z3.Star(self._ANY_RE)
        pre = {None: anyre, "abs": None, "line": z3.Option(z3.Concat(anyre, z3.Re("\n")))}[sa]
        post = {None: anyre, "abs": None, "absnl": z3.Option(z3.Re("\n")),
                "line": z3.Option(z3.Concat(z3.Re("\n"), anyre))}[ea]
        if pre is not None:
            rx = z3.Concat(pre, rx)
        if post is not None:
            rx = z3.Concat(rx, post)
        return V("bool", z3.InRe(self.as_str(subj), rx))

    def _regex_call(self, f, last, args, st):
        """Boolean regex matches used as guards: Python re.fullmatch / re.match / re.search, Ruby match? / =~."""
        if self.lang == "python" and f in ("re.fullmatch", "re.match", "re.search") and len(args) >= 2:
            pat = self._const_str(args[0])
            if pat is None:
                return None
            flags = "i" if any(self._const_str(a) in ("re.I", "re.IGNORECASE") for a in args[2:]) else ""
            return self._regex_bool(pat, flags, args[1], "python", f.split(".")[1])
        if self.lang == "ruby" and (last in ("match?", "match") or f in ("__op__=~", "__op__!~")) and args:
            if f.startswith("__op__"):
                if len(args) < 2:
                    return None
                rx, subj = (args[0], args[1]) if (self._const_str(args[0]) or "").startswith("/") else (args[1], args[0])
            elif f.startswith("__method__."):
                if len(args) < 2:
                    return None
                subj, rx = args[0], args[1]
            else:
                subj, rx = self._lookup(f.rsplit(".", 1)[0], st), args[0]
            src = self._const_str(rx) or ""
            if not src.startswith("/"):
                return None
            body, _, flags = src[1:].rpartition("/")
            r = self._regex_bool(body, flags, subj, "ruby")
            if r is not None and f == "__op__!~":
                r = V("bool", z3.Not(r.z))
            return r
        return None

    _JS_METHODS = {"charAt": "charAt", "toLowerCase": "lower", "toUpperCase": "upper", "trim": "strip", "trimStart": "lstrip",
                   "trimEnd": "rstrip", "toLocaleLowerCase": "lower", "toLocaleUpperCase": "upper",
                   "startsWith": "startswith", "endsWith": "endswith", "includes": "__contains__",
                   "toString": "lower", "valueOf": "lower", "normalize": "lower",
                   "contains": "__contains__", "ToLower": "lower", "ToUpper": "upper", "Trim": "strip",
                   "TrimStart": "lstrip", "TrimEnd": "rstrip", "StartsWith": "startswith", "EndsWith": "endswith",
                   "Contains": "__contains__", "ToLowerInvariant": "lower", "ToUpperInvariant": "upper",
                   "strip": "strip",
                   # Kotlin
                   "lowercase": "lower", "uppercase": "upper",
                   # Ruby
                   "downcase": "lower", "upcase": "upper", "squish": "strip", "chomp": "strip",
                   "include?": "__contains__", "start_with?": "startswith", "end_with?": "endswith",
                   # Rust
                   "to_lowercase": "lower", "to_uppercase": "upper", "to_ascii_lowercase": "lower",
                   "to_ascii_uppercase": "upper", "trim_start": "lstrip", "trim_end": "rstrip",
                   "starts_with": "startswith", "ends_with": "endswith"}

    def _str_method(self, meth, rv, args, st):
        if rv.kind not in ("str", "unk"):
            return None
        meth = self._JS_METHODS.get(meth, meth)
        s = self.as_str(rv)
        if meth == "charAt" and args:
            # "ABC".charAt(1) is "B": constant indexes into constant strings fold, so dead branches are pruned
            i = args[-1]
            if i.kind == "int":
                return V("str", z3.SubString(s, i.z, 1), rv.taint)
        if meth == "__contains__" and args:
            a = args[0]
            if rv.kind == "unk" and not rv.taint and a.taint:
                # ALLOWED.includes(x) on a system-owned collection: x must equal one of its
                # elements, which are plain identifiers chosen by the system, not by the attacker
                el = self._new_var(f"element_of({rv.name})#{next(self._fresh)}", "str", "state")
                ident = z3.Star(z3.Union(z3.Range("a", "z"), z3.Range("A", "Z"), z3.Range("0", "9"),
                                         z3.Re("_"), z3.Re("-"), z3.Re("."), z3.Re("@")))
                st.pc.append(z3.InRe(el, ident))
                st.pc.append(z3.Not(z3.Contains(el, z3.StringVal(".."))))
                return V("bool", self.as_str(a) == el)
            return V("bool", z3.Contains(s, self.as_str(a)))
        if meth in ("lower", "upper", "strip", "lstrip", "rstrip", "title", "casefold"):
            return V("str", s, rv.taint)
        if meth == "isdigit" or meth == "isnumeric" or meth == "isdecimal":
            return V("bool", z3.And(z3.Length(s) > 0, z3.InRe(s, z3.Plus(z3.Range("0", "9")))))
        if meth == "isalnum":
            alnum = z3.Union(z3.Range("a", "z"), z3.Range("A", "Z"), z3.Range("0", "9"))
            return V("bool", z3.And(z3.Length(s) > 0, z3.InRe(s, z3.Plus(alnum))))
        if meth == "isalpha":
            alpha = z3.Union(z3.Range("a", "z"), z3.Range("A", "Z"))
            return V("bool", z3.And(z3.Length(s) > 0, z3.InRe(s, z3.Plus(alpha))))
        if meth == "startswith" and args:
            return V("bool", z3.PrefixOf(self.as_str(args[0]), s))
        if meth == "endswith" and args:
            return V("bool", z3.SuffixOf(self.as_str(args[0]), s))
        if meth in ("replace", "format", "join", "split", "encode", "decode", "get", "replaceAll", "slice",
                    "substring", "substr", "padStart", "padEnd", "concat", "repeat"):
            return V("str", self._new_var(f"{meth}()#{next(self._fresh)}", "str",
                                          "attacker" if rv.taint else "state"), rv.taint)
        return None

    # ===================================================== statements
    def exec_block(self, stmts, states):
        for s in stmts:
            self._tick()
            nxt = []
            for st in states:
                if st.status is not None:
                    nxt.append(st)
                else:
                    nxt += self.exec_stmt(s, st)
            if len(nxt) > self.max_paths:
                self.incomplete = True
                nxt = nxt[: self.max_paths]
            states = nxt
        return states

    def _branch(self, cond_v, st, line, label):
        c = self.as_bool(cond_v)
        cs = z3.simplify(c)
        if z3.is_true(cs):
            return [("T", st)]
        if z3.is_false(cs):
            return [("F", st)]
        t_ok = self.feasible(st.pc, c)
        f_ok = self.feasible(st.pc, z3.Not(c))
        res = []
        if t_ok:
            a = st.fork() if f_ok else st
            a.pc.append(c)
            a.trace.append((st.file, line, f"{label}: condition TRUE", "branch", st.func))
            res.append(("T", a))
        if f_ok:
            b = st
            b.pc.append(z3.Not(c))
            b.trace.append((st.file, line, f"{label}: condition FALSE", "branch", st.func))
            res.append(("F", b))
        return res

    def exec_stmt(self, s, st):
        if isinstance(s, ir.Decl):
            if s.kind == "charbuf":
                st.env[s.name] = V("buf", length=s.size, content=V("str", z3.StringVal("")), bufkind="charbuf")
            elif s.kind == "intarray":
                st.env[s.name] = V("buf", length=s.size, bufkind="intarray")
            elif s.kind == "str":
                st.env[s.name] = self._unk(f"{s.name}@uninit{next(self._fresh)}", "state")
            else:
                if s.ctype:
                    st.types[s.name] = s.ctype
                st.env[s.name] = V("int", self._new_typed(f"{s.name}@uninit{next(self._fresh)}", "state", s.ctype),
                                   ctype=s.ctype)
            return [st]
        if isinstance(s, ir.Assign):
            out = []
            if isinstance(s.target, ir.Index) and isinstance(s.target.base, ir.Index) \
                    and s.target.base.semantics == "js" and self._checks("proto_merge"):
                self._proto_assign_check(s, st)
            if isinstance(s.target, ir.Index):
                for s1, val in self.ev(s.value, st):
                    for s2, base in self.ev(s.target.base, s1):
                        for s3, idx in self.ev(s.target.index, s2):
                            if idx.kind != "str" and s.target.semantics in ("c", "python", "managed"):
                                i = self.as_int(idx)
                                if base.kind == "buf":
                                    self._bounds_check(s3, ir.fmt(s.target.base), i, base.length, s.line, True, "c")
                                elif base.kind == "list" and base.bufkind != "unknown":
                                    ln = base.length if not isinstance(base.length, int) else z3.IntVal(base.length)
                                    self._bounds_check(s3, ir.fmt(s.target.base), i, ln, s.line, True,
                                                       s.target.semantics)
                            out.append(s3)
                return out
            for s1, val in self.ev(s.value, st):
                self._store(s.target, val, s1)
                out.append(s1)
            return out
        if isinstance(s, ir.ExprStmt):
            out = []
            for s1, v in self.ev(s.expr, st):
                # a guard call used as a statement (require_admin(); checkOwner(x);) stops the request when it
                # fails: after it, the check holds
                if v is not None and v.kind == "bool" and z3.is_const(v.z) and v.z.decl().name() in self._auth_vars:
                    s1.pc.append(v.z)
                out.append(s1)
            return out
        if isinstance(s, ir.Return):
            if s.value is None:
                st.status, st.ret = "return", NONE
                return [st]
            out = []
            for s1, v in self.ev(s.value, st):
                if s1.status is None:
                    s1.status, s1.ret = "return", v
                out.append(s1)
            return out
        if isinstance(s, ir.Raise):
            st.status = "raise"
            st.trace.append((st.file, s.line, "exception: path ends", "raise", st.func))
            return [st]
        if isinstance(s, ir.Break):
            st.status = "break"
            return [st]
        if isinstance(s, ir.Continue):
            st.status = "continue"
            return [st]
        if isinstance(s, ir.If):
            out = []
            for s1, cv in self.ev(s.cond, st):
                if s1.status is not None:
                    out.append(s1)
                    continue
                for side, s2 in self._branch(cv, s1, s.line, "if"):
                    out += self.exec_block(s.then if side == "T" else s.orelse, [s2])
            return out
        if isinstance(s, ir.While):
            done, active = [], [st]
            entry_state, exploded = st.fork(), False
            for _ in range(self._trip_bound(s, st)):
                nxt = []
                for a in active:
                    for s1, cv in self.ev(s.cond, a):
                        for side, s2 in self._branch(cv, s1, s.line, "loop"):
                            if side == "T":
                                for r in self.exec_block(s.body, [s2]):
                                    if r.status == "break":
                                        r.status = None
                                        done.append(r)
                                    elif r.status == "continue":
                                        r.status = None
                                        nxt.append(r)
                                    elif r.status:
                                        done.append(r)
                                    else:
                                        nxt.append(r)
                            else:
                                done.append(s2)
                active = nxt
                if not active:
                    break
                if len(active) > self._MAX_LOOP_STATES and not entry_state.in_generic and not self._dry:
                    # path explosion inside the unrolled iterations: stop unrolling and generalise the loop from
                    # its ENTRY state; the generic iteration covers every iteration count, so nothing is lost
                    exploded, active = True, []
                    break
            gen = None                              # states leaving the loop from its generic iteration
            if exploded:
                gen = []
                if not self._generic_exits(s, entry_state, gen, "unrolling stopped: too many paths"):
                    self.bounded, gen = True, None
            for a in active:
                for s1, cv in self.ev(s.cond, a):
                    c = self.as_bool(cv)
                    if self.feasible(s1.pc, c):
                        before = self.loops_bounded
                        g = self._havoc_iteration(s, s1)
                        if self.loops_bounded > before:
                            self.bounded = True
                        if g is not None:
                            # leaving the loop after ANY number of iterations: the generic state, cond false
                            for g1, gv in self.ev(s.cond, g):
                                g1.pc.append(z3.Not(self.as_bool(gv)))
                                if self.feasible(g1.pc):
                                    g1.trace.append((g1.file, s.line, f"loop left after any number of iterations "
                                                                      f"(> {self.bound})", "branch", g1.func))
                                    done.append(g1)
                    s1.pc.append(z3.Not(c))
                    if self.feasible(s1.pc):
                        done.append(s1)
            normal = [d for d in done if d.status is None]
            if len(normal) > self._MAX_LOOP_STATES and not entry_state.in_generic and not self._dry:
                # too many distinct ways out of the loop: they all continue through the rest of the function. The
                # generic state covers every one of them (any iteration count), so continue from it instead.
                if gen is None:
                    gen = []
                    if not self._generic_exits(s, entry_state, gen, "exits merged: too many paths"):
                        gen = None
                if gen is not None:
                    return [d for d in done if d.status is not None] + gen
            return done + (gen or [])
        return [st]

    def _generic_exits(self, loop, entry_state, done, why):
        """Append to `done` the states leaving the loop from its generic iteration (any number of iterations)."""
        g = self._havoc_iteration(loop, entry_state)
        if g is None:
            return False
        for g1, gv in self.ev(loop.cond, g):
            g1.pc.append(z3.Not(self.as_bool(gv)))
            if self.feasible(g1.pc):
                g1.trace.append((g1.file, loop.line, f"loop left after any number of iterations ({why})", "branch",
                                 g1.func))
                done.append(g1)
        return True

    _MAX_CONST_TRIPS = 64
    _MAX_LOOP_STATES = 16

    def _trip_bound(self, loop, st):
        """Iterations to unroll: the --bound, or all of them when the loop runs a known constant number of times
        (`for ch in "abc..."`, `for i in range(12)`), up to 64: then nothing needs to be generalised."""
        c = loop.cond
        if not (isinstance(c, ir.Compare) and c.op in ("<", "<=") and isinstance(c.left, ir.Name)):
            return self.bound
        start = st.env.get(c.left.id)
        if start is None or start.kind != "int" or not z3.is_int_value(z3.simplify(start.z)):
            return self.bound
        try:
            vals = self.ev(c.right, st.fork())
        except EntryTimeout:
            raise
        except Exception:
            return self.bound
        if len(vals) != 1:
            return self.bound
        hi = z3.simplify(self.as_int(vals[0][1]))
        if not z3.is_int_value(hi):
            return self.bound
        trips = hi.as_long() - z3.simplify(start.z).as_long() + (1 if c.op == "<=" else 0)
        return max(self.bound, trips + 1) if 0 <= trips <= self._MAX_CONST_TRIPS else self.bound

    @staticmethod
    def _assigned_names(stmts, acc):
        def calls(ex):
            if isinstance(ex, ir.Call):
                last = ex.func.split(".")[-1]
                if last in Analyzer._MUTATORS and "." in ex.func:
                    if ex.func.startswith("__method__.") and ex.args and isinstance(ex.args[0], ir.Name):
                        acc.add(ex.args[0].id)
                    elif not ex.func.startswith("__"):
                        acc.add(ex.func.rsplit(".", 1)[0])
                for a in list(ex.args) + list(ex.kwargs.values()):
                    calls(a)
            elif isinstance(ex, (ir.BinOp, ir.Compare)):
                calls(ex.left)
                calls(ex.right)
        for x in stmts:
            if isinstance(x, ir.Assign) and isinstance(x.target, ir.Name):
                acc.add(x.target.id)
            if isinstance(x, ir.Assign) and isinstance(x.target, ir.Index) and isinstance(x.target.base, ir.Name):
                acc.add(x.target.base.id)
            for sub in ("expr", "value"):
                if isinstance(getattr(x, sub, None), ir.Expr):
                    calls(getattr(x, sub))
            for sub in ("then", "orelse", "body"):
                if hasattr(x, sub):
                    Analyzer._assigned_names(getattr(x, sub), acc)
        return acc

    def _fresh_like(self, name, old, line, taint=None):
        nm = f"{name}@loop{line}#{next(self._fresh)}"
        t = bool(old is not None and old.taint) if taint is None else (taint or bool(old is not None and old.taint))
        cat = "attacker" if t else "state"
        if old is not None and old.kind == "int":
            return V("int", self._new_var(nm, "int", cat), t)
        if old is not None and old.kind == "str":
            return V("str", self._new_var(nm, "str", cat), t)
        if old is not None and old.kind == "list":
            ln = self._new_var(f"len({nm})", "int", "state")
            return V("list", length=ln, taint=t, name=nm)
        if old is not None and old.kind == "buf":
            new = copy.copy(old)
            if old.bufkind == "charbuf" and old.content is not None:
                new.content = V("str", self._new_var(nm, "str", cat), t)
            new.taint = t
            return new
        return self._unk(nm, cat, t)

    def _infer_invariants(self, loop, entry, names):
        """Houdini: start from candidate facts about the loop variables (bounds taken from their
        value at loop entry and from the constants of the loop condition) and keep only those that
        are INDUCTIVE: true at entry and preserved by one generic iteration, proven with Z3.
        Returns (fresh variables, invariant formulas)."""
        fresh, cands = {}, []
        consts = {c.as_long() for c in self._subterms([self.as_bool(v) for _, v in self.ev(loop.cond, entry.fork())])
                  if z3.is_int_value(c) and abs(c.as_long()) < 10 ** 6} | {0}
        for n in names:
            old = entry.env.get(n)
            if old is None or old.kind != "int":
                continue
            x = self._fresh_like(n, old, loop.line)
            fresh[n] = x
            cands += [x.z >= old.z, x.z <= old.z] + [x.z >= k for k in consts] + [x.z <= k for k in consts]
        if not fresh:
            return {}, []
        base = entry.pc + self.assume
        # initiation: a candidate must hold for the entry values
        subst0 = [(fresh[n].z, entry.env[n].z) for n in fresh]
        cands = [c for c in cands if self._solver(base + [z3.Not(z3.substitute(c, *subst0))], 1500).check() == z3.unsat]
        self._dry += 1
        converged = False
        try:
            # Houdini removes at least one candidate per round until nothing changes: it converges in at most
            # len(candidates) + 1 rounds. Without convergence no candidate is known to be inductive.
            for _ in range(len(cands) + 1):
                h = entry.fork()
                h.abstract = 1
                for n, x in fresh.items():
                    h.env[n] = x
                for n in names - set(fresh):
                    h.env[n] = self._fresh_like(n, entry.env.get(n), loop.line)
                h.pc = list(entry.pc) + list(cands)
                ends = []
                for s1, cv in self.ev(loop.cond, h):
                    c = self.as_bool(cv)
                    if not self.feasible(s1.pc, c):
                        continue
                    s1.pc.append(c)
                    ends += [e for e in self.exec_block(loop.body, [s1]) if e.status in (None, "continue")]
                keep = []
                for cand in cands:
                    ok = True
                    for e in ends:
                        new = [(fresh[n].z, self.as_int(e.env[n])) for n in fresh if n in e.env]
                        if self._solver(e.pc + [z3.Not(z3.substitute(cand, *new))], 1500).check() != z3.unsat:
                            ok = False
                            break
                    if ok:
                        keep.append(cand)
                if len(keep) == len(cands):
                    converged = True
                    break
                cands = keep
        except EntryTimeout:
            raise
        finally:
            self._dry -= 1
        if not converged:
            cands = []
        return fresh, cands

    def _havoc_iteration(self, loop, st):
        """Loop generalisation: after the unrolled iterations, run the body once more from a
        GENERIC iteration: every variable the loop modifies (lists and buffers included) is a fresh value
        constrained only by the loop condition and by the inductive invariants found with Houdini. Which of
        them carry attacker data is found by a fixpoint over the generic iteration. A check that is UNSAT here
        holds for ANY number of iterations; SAT results are reported with medium confidence (invariants may be
        weaker than the real reachable states). Returns the generic state (for the exit of the loop), or None
        when the loop was only explored up to the unrolling bound."""
        if st.in_generic or st.depth > 3 or self._dry:
            self.loops_bounded += 1
            st.note(f"the loop at {self.m.rel(st.file)}:{loop.line} is analysed only for its first "
                    f"{self.bound} iterations (nested or deep loop: not generalised)")
            return None
        names = self._assigned_names(loop.body, set())
        fresh, invs = self._infer_invariants(loop, st, names)

        def generic(tainted):
            h = st.fork()
            h.abstract = 1
            h.in_generic = 1
            for name in names:
                old = h.env.get(name)
                if name in fresh:
                    x = fresh[name]
                    if name in tainted and not x.taint:
                        x = V("int", x.z, True)
                        self.cats[x.z.decl().name()] = ("attacker", "int")
                    h.env[name] = x
                elif old is not None or name in tainted:
                    h.env[name] = self._fresh_like(name, old, loop.line, taint=name in tainted)
            h.pc += invs
            return h

        tainted, base, ends, converged = set(), None, [], False
        self._dry += 1
        try:
            # least fixpoint of the taint over one generic iteration: the set only grows and is bounded by the
            # loop's variables, so it converges in at most len(names) + 1 rounds
            for _ in range(len(names) + 1):
                h = generic(tainted)
                base, ends, new = h.fork(), [], set()
                for s1, cv in self.ev(loop.cond, h):
                    c = self.as_bool(cv)
                    if not self.feasible(s1.pc, c):
                        continue
                    s1.pc.append(c)
                    for end in self.exec_block(loop.body, [s1]):
                        if end.status in (None, "continue", "break"):
                            ends.append(end)
                        new |= {n for n in names if end.env.get(n) is not None and end.env[n].taint}
                if new <= tainted:
                    converged = True
                    break
                tainted |= new
        finally:
            self._dry -= 1
        if not converged:
            tainted = set(names)           # unreachable in theory; if it happens, assume the worst: all tainted
        if converged:
            h = base
            # value-set invariant for strings: a string the loop overwrites without reading it keeps either its
            # entry value or one of the values assigned in the body (inductive: the set is closed by one iteration)
            for name in names - set(fresh):
                g = h.env.get(name)
                if g is None or g.kind != "str" or not z3.is_const(g.z):
                    continue
                gname = g.z.decl().name()
                vals = [st.env.get(name)] + [e.env.get(name) for e in ends]
                if any(v is None or v.kind not in ("str", "unk") for v in vals):
                    continue
                zs = [z for z in (self.as_str(v) for v in vals) if not z.eq(g.z)]   # unchanged on that path
                if not zs or any(gname in {x.decl().name() for x in self._vars([z])} for z in zs):
                    continue
                uniq = list({str(z): z for z in zs}.values())[:6]
                h.pc.append(z3.Or(*[g.z == z for z in uniq]))
        else:
            h = generic(tainted)
        inv_txt = "; ".join(self._pretty(i) for i in invs[:4]) or "none"
        h.trace.append((h.file, loop.line, f"generic iteration > {self.bound} (inductive invariants: {inv_txt})",
                        "branch", h.func))
        exit_state = h.fork()
        exit_state.in_generic = st.in_generic          # after the loop: sequential loops are generalised again
        for s1, cv in self.ev(loop.cond, h):
            c = self.as_bool(cv)
            if not self.feasible(s1.pc, c):
                continue
            s1.pc.append(c)
            self.exec_block(loop.body, [s1])
        self.loops_generalised += 1
        return exit_state

    # ===================================================== entry points
    def _param_value(self, p: ir.Param, argc_var=None):
        if p.kind == "int":
            ct = getattr(p, "ctype", "")
            return V("int", self._new_typed(p.name, "attacker", ct), True, ctype=ct)
        if p.kind == "str":
            return V("str", self._new_var(p.name, "str", "attacker"), True)
        if p.kind == "argv":
            ln = argc_var if argc_var is not None else self._new_var("argc", "int", "attacker")
            return V("argv", length=ln, taint=True)
        if p.kind == "state":
            # e.g. (req, res) of a web route: only the request parts listed as sources are the attacker's
            return self._unk(p.name, "state", False)
        return self._unk(p.name, "attacker", True)

    def _start(self, name, params, file):
        self.entry_name, self.entry_params, self.entry_file = name, params, file
        self.cats, self.lazy = {}, {}
        self.assume, self.derived = [], {}

    def run_entry(self, fn: ir.Function, init_states=None, cls=None):
        name = fn.qualname or (fn.name if not cls else f"{cls}.{fn.name}")
        self._root_entry = self.lang not in ("c", "cpp") and id(fn) not in getattr(self, "_rule_entries", set()) \
            and id(fn) not in self._state_param_entries
        self._start(name, fn.params, fn.file)
        self.deadline = time.monotonic() + self.entry_timeout
        starts = init_states or [State(cls=cls)]
        runs = []
        deco = next((d for d in fn.decorators if any(rx.search(d) for rx in self._auth_deco_rx)), "")
        # body validated by a STRICT schema in the route middleware (zod .strict(), Joi .unknown(false),
        # class-validator forbidNonWhitelisted): unknown fields are rejected, so the body is an allowlist
        self._strict_body = any(re.search(r"\.strict\(\)|unknown\(\s*false|forbidNonWhitelisted|additionalProperties\W+false",
                                          d) for d in fn.decorators)
        for base in starts:
            st = base.fork()
            st.file, st.func, st.calls, st.cls = fn.file, fn.name, [fn.name], cls or fn.cls
            st.auth_deco = deco
            st.trace = [(fn.file, fn.line, f"entry: {name}()", "entry", fn.name)]
            argc_var = None
            for p in fn.params:
                v = self._param_value(p if id(fn) not in self._state_param_entries else ir.Param(p.name, "state"),
                                      argc_var)
                if p.name == "argc":
                    argc_var = v.z
                    self.assume.append(z3.And(v.z >= 1, v.z <= 64))
                st.env[p.name] = v
            runs.append(st)
        try:
            ends = self.exec_block(fn.body, runs)
            owned_entry = any(self._OWN_RX.search(v.decl().name()) for e in ends for v in self._vars(e.pc))
            for end in ends:
                self._idor_check(end, owned_entry)
        except EntryTimeout:
            self.timeouts.append(name)
            self.incomplete = True
        except RecursionError:
            self.timeouts.append(name + " (recursion)")
            self.incomplete = True
        finally:
            self.deadline = None
        self.entries_done.append(name)

    def _init_states(self, cls, methods):
        init = methods.get("__init__")
        if not init:
            return [State(cls=cls)]
        self._start(f"{cls}.__init__", init.params, init.file)
        st = State(cls=cls, file=init.file, func="__init__")
        for p in init.params:
            st.env[p.name] = self._unk(f"init_{p.name}", "state", False)
        self.deadline = time.monotonic() + self.entry_timeout
        try:
            ends = self.exec_block(init.body, [st])
        except EntryTimeout:
            ends = [State(cls=cls)]
        finally:
            self.deadline = None
        out = []
        for e in ends[:4]:
            if e.status == "raise":
                continue
            e.status, e.ret, e.trace = None, None, []
            e.env = {k: v for k, v in e.env.items() if k.startswith("self.")}
            out.append(e)
        return out or [State(cls=cls)]

    def select_entries(self, only=None, all_public=False):
        """Pick entry points: web routes, main, or the roots of the call graph."""
        ep = self.spec.get("entry_points", {}).get(self.lang, {})
        called = set()
        for fn in self._all_functions():
            self._collect_calls(fn.body, called)
        called_last = {c.split(".")[-1] for c in called}
        funcs = [(fn, None) for fn in self.m.functions.values()]
        for cls, methods in self.m.classes.items():
            funcs += [(fn, cls) for fn in methods.values()]
        if only:
            return [(fn, c) for fn, c in funcs if only in (fn.name, fn.qualname, f"{c}.{fn.name}")]
        decos = ep.get("decorators", [])
        names = ep.get("functions", [])
        chosen = [(fn, c) for fn, c in funcs
                  if (any(self._match(d, decos) for d in fn.decorators) or fn.name in names)
                  # a handler recognised only by its signature is an entry point when nobody calls it
                  and not (fn.decorators == ["route:handler"] and fn.name in called_last)]
        self._rule_entries = {id(fn) for fn, _ in chosen}
        if self.lang == "typescript" and not all_public:
            # browser code: top-level components / hooks nobody calls are entry points; their props are
            # not the attacker's, only DOM sources (location, URL, referrer...) are
            for fn, c in funcs:
                if c is None and self._is_browser_file(fn.file) and not fn.name.startswith(("<", "_")) \
                        and fn.name not in called_last and (fn.name[:1].isupper() or fn.name.startswith("use")):
                    self._state_param_entries.add(id(fn))
                    chosen.append((fn, c))
        if chosen and not all_public and self.lang != "php":
            return chosen
        roots = []
        for fn, c in funcs:
            if fn.name.startswith("_") or fn.name.startswith("test"):
                continue
            if self.lang == "php" and fn.name.startswith("<anon>"):
                continue                       # closures run where they are passed (routes, groups, callbacks)
            if c is None and (fn.name in called_last) and not all_public:
                continue
            if c is not None and fn.name in ("__init__",):
                continue
            roots.append((fn, c))
        return chosen + [r for r in roots if r not in chosen]

    def run(self, only=None, all_public=False, progress=None):
        entries = self.select_entries(only, all_public)
        for i, (fn, cls) in enumerate(entries):
            if progress:
                progress(i, len(entries), fn)
            if cls:
                self.run_entry(fn, self._init_states(cls, self.m.classes[cls]), cls)
            else:
                self.run_entry(fn)
        self._authz_consistency()
        return self

    def _all_functions(self):
        yield from self.m.functions.values()
        for methods in self.m.classes.values():
            yield from methods.values()

    @staticmethod
    def _collect_calls(stmts, acc):
        def walk(x):
            if isinstance(x, ir.Call):
                acc.add(x.func)
            if isinstance(x, list):
                for y in x:
                    walk(y)
            elif hasattr(x, "__dataclass_fields__"):
                for k in x.__dataclass_fields__:
                    walk(getattr(x, k))
        walk(stmts)

    # ===================================================== the input "space"
    def space(self, sample: dict, res: int = 18, budget: float = 10.0) -> dict:
        """Sample the input space over (up to) two attacker-controlled dimensions.
        For every cell:
            E = exploitable   (path reachable AND forbidden zone)
            R = reachable, safe
            F = forbidden zone, but unreachable from this path
            U = neither reachable nor forbidden
        """
        pc, viol = sample["pc"], sample["violation"]
        if z3.is_false(z3.simplify(viol)):
            return {"axes": [], "grid": [], "forbidden": "False",
                    "note": "empty forbidden zone by construction: the violation is impossible at this point "
                            "(e.g. constant divisor, argument list without a shell, input not controlled "
                            "by the attacker). There is no space to draw."}
        cats = sample.get("cats", {})
        assume = sample.get("assume", [])
        allx = list(pc) + [viol] + list(assume)
        base = z3.Solver()
        base.set("timeout", 1500)
        base.add(*self._domain(allx))
        base.add(*assume)
        base.add(*pc)
        if base.check(viol) == z3.sat:
            base.add(viol)
        ref = base.model() if base.check() == z3.sat else None
        onpath = z3.Solver()
        onpath.set("timeout", 1500)
        onpath.add(*self._domain(allx))
        onpath.add(*assume)
        onpath.add(*pc)

        def fixed(expr):
            """True if the expression can take a single value on the path (useless axis)."""
            if ref is None:
                return False
            val = ref.eval(expr, model_completion=True)
            return onpath.check(expr != val) == z3.unsat

        def limits(expr):
            out = [None, None]
            for i in (0, 1):
                o = z3.Optimize()
                o.set("timeout", 600)
                o.add(*self._domain(allx))
                o.add(*assume)
                h = o.minimize(expr) if i == 0 else o.maximize(expr)
                if o.check() == z3.sat:
                    v = str(o.lower(h) if i == 0 else o.upper(h))
                    if "oo" not in v and "eps" not in v:
                        try:
                            out[i] = int(v)
                        except ValueError:
                            pass
            return out

        cands, seen = [], set()

        def add_axis(expr, label, kind, prio):
            k = str(expr)
            if k not in seen:
                seen.add(k)
                cands.append((prio, expr, label, kind))

        vviol = {str(v) for v in self._vars([viol])}
        for v in self._vars([viol]) + self._vars(pc):
            n = v.decl().name()
            prio = (0 if str(v) in vviol else 2) + (0 if cats.get(n, ("state",))[0] == "attacker" else 1)
            if v.sort() == z3.IntSort():
                add_axis(v, n, "int", prio)
            elif v.sort() == z3.StringSort():
                add_axis(z3.Length(v), f"len({n})", "len", prio + 0.5)
            elif v.sort() == z3.BoolSort():
                add_axis(z3.If(v, 1, 0), n, "bool", prio + 1)
        # for data flows: the presence of the payload is a natural dimension
        for sub in self._subterms(viol):
            if z3.is_app(sub) and sub.decl().kind() == z3.Z3_OP_SEQ_CONTAINS:
                x, y = sub.children()
                if z3.is_string_value(y) and z3.is_const(x):
                    add_axis(z3.If(sub, 1, 0), f"{x.decl().name()} contains {y.as_string()!r}", "bool", 0.2)
        cands.sort(key=lambda c: c[0])
        axes = []
        for prio, expr, label, kind in cands:
            if len(axes) == 2:
                break
            if prio < 2 or not fixed(expr):
                axes.append((expr, label, kind))
        if not axes and cands:
            axes = [cands[0][1:]]
        consts = [c.as_long() for c in self._subterms(allx) if z3.is_int_value(c)]

        def rng(kind, expr):
            if kind == "bool":
                return [0, 1]
            cs = [c for c in consts if abs(c) < 10 ** 6] or [0, 10]
            if ref is not None:
                mv = ref.eval(expr, model_completion=True)
                if z3.is_int_value(mv) and abs(mv.as_long()) < 10 ** 6:
                    cs.append(mv.as_long())
            lo, hi = min(cs + [0]), max(cs + [1])
            pad = max(3, (hi - lo) // 4)
            lo, hi = (lo - pad, hi + pad) if kind == "int" else (0, hi + pad)
            lim = limits(expr)
            if lim[0] is not None:
                lo = max(lo, lim[0])
            if lim[1] is not None:
                hi = min(hi, lim[1])
            hi = max(hi, lo + 1)
            n = min(res if len(axes) > 1 else res * 2, hi - lo + 1)
            step = max(1, (hi - lo) // max(1, n - 1))
            vals = set(range(lo, hi + 1, step))
            # critical values (formula constants and their neighbours) must always be present
            for c in cs:
                for d in (-1, 0, 1):
                    if lo <= c + d <= hi:
                        vals.add(c + d)
            vals = sorted(vals)
            while len(vals) > n + 8:
                crit = {c + d for c in cs for d in (-1, 0, 1)}
                drop = next((v for v in vals[1::2] if v not in crit), None)
                if drop is None:
                    break
                vals.remove(drop)
            return vals

        dims = [(e, lbl, k, rng(k, e)) for e, lbl, k in axes]
        if not dims:
            return {"axes": [], "grid": [], "note": "no numeric dimension to draw"}
        s = z3.Solver()
        s.set("timeout", 400)
        s.add(*self._domain(allx))
        s.add(*assume)
        P, NV = z3.And(*pc) if pc else z3.BoolVal(True), z3.Not(viol)
        xs = dims[0][3]
        ys = dims[1][3] if len(dims) > 1 else [None]
        grid, t0, partial = [], time.monotonic(), False
        for y in ys:
            row = []
            for x in xs:
                if time.monotonic() - t0 > budget:
                    row.append("?")
                    partial = True
                    continue
                fix = [dims[0][0] == x] + ([dims[1][0] == y] if y is not None else [])
                if s.check(*fix, P, viol) == z3.sat:
                    row.append("E")
                elif s.check(*fix, P, NV) == z3.sat:
                    row.append("R")
                elif s.check(*fix, viol) == z3.sat:
                    row.append("F")
                else:
                    row.append("U")
            grid.append(row)
        return {"axes": [{"label": d[1], "kind": d[2], "values": d[3]} for d in dims],
                "grid": grid, "partial": partial,
                "forbidden": self._pretty(viol),
                "path": [self._pretty(c) for c in pc[-6:]]}

    @staticmethod
    def _subterms(exprs):
        if not isinstance(exprs, (list, tuple)):
            exprs = [exprs]
        out, stack, seen = [], list(exprs), set()
        while stack:
            e = stack.pop()
            if e.get_id() in seen:
                continue
            seen.add(e.get_id())
            out.append(e)
            if z3.is_app(e):
                stack.extend(e.children())
        return out
