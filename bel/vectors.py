"""
Attack surfaces beyond the classic web injections, as a mixin of the analyzer:
  - forbidden zones for LDAP, XPath, reflection, uploads and mail headers;
  - argument injection (CWE-88): input at the start of an argument of a program whose options run commands;
  - control of environment variables (CWE-454);
  - language models: user text in the system prompt (CWE-1427), the answer of a model as an untrusted source.
The names of the functions and of the programs are data, in specs/default.json.
"""
from __future__ import annotations

import fnmatch
import os
import re

import z3


class ExtraChecks:
    # value name -> channel, for sources that are not the plain request ("llm", "archive")
    def _channel_source(self, f, last, e, args, st):
        """Results that carry someone else's text: the answer of a language model, the entry names of an archive."""
        src = self.spec.get("sources", {})
        kw = self._kwargs_of(e, args)
        if self._match(f, self._lang_list(src.get("llm_calls"))) and self._resolve_user_fn(f, st) is None and (
                not self._match(f, src.get("llm_need_model")) or "model" in kw):
            self._prompt_check(e, f, args, kw, st)
            v = self._unk(f"{f}()#{next(self._fresh)}", "attacker", True)
            self.channels[v.name] = "llm"
            return v
        if self._match(f, self._lang_list(src.get("archive_calls"))):
            nm = f"{f}()#{next(self._fresh)}"
            self.channels[nm] = "archive"
            return self._str_value(nm)
        return None

    def _str_value(self, nm):
        from .engine import V
        return V("str", self._new_var(nm, "str", "attacker"), True)

    @staticmethod
    def _kwargs_of(e, args):
        """Named arguments: Python f(a=1), and the properties of a JavaScript options object f({a: 1})."""
        kw = {}
        if e.kwargs and "**" not in e.kwargs and len(args) >= len(e.kwargs):
            kw = dict(zip(e.kwargs, args[len(args) - len(e.kwargs):]))
        for a in args:
            if a.kind == "unk" and a.mapv is not None:
                for k, v in a.mapv.items():
                    if k.startswith("s:"):
                        kw[k[2:]] = v
        return kw

    def _channel_of(self, name):
        """Channel of a symbolic variable: its own, or the one of the value it was read from."""
        n = self._base_name(name)
        while n:
            if n in self.channels:
                return self.channels[n]
            m = re.search(r"[.\[][^.\[]*$", n)
            if not m:
                return ""
            n = n[:m.start()]
        return ""

    # ------------------------------------------------------------------ zones
    def _attacker_strings(self, sz):
        return [v for v in self._vars([sz]) if v.sort() == z3.StringSort()
                and self.cats.get(v.decl().name(), ("state",))[0] == "attacker"]

    def _free_choice(self, sz, pc):
        """The attacker chooses the value freely: it differs from every constant the path compares it with
        (an allowlist makes this impossible)."""
        consts = {t.as_string() for t in self._subterms(list(pc) + [sz]) if z3.is_string_value(t)}
        hot = self._attacker_strings(sz)
        if not hot:
            return z3.BoolVal(False)
        allowed = [v for v in self._vars(list(pc)) if v.decl().name().startswith("element_of(")]
        return z3.And(z3.Length(hot[0]) > 0, *[v != x for v in hot for x in allowed], *[v != z3.StringVal(c) for v in hot for c in sorted(consts)])

    def _zone(self, chk, sz, a, st):
        """(violation, description) for the checks that declare a named zone."""
        zone = chk["zone"]
        hot = self._attacker_strings(sz)
        if zone == "any":
            return z3.BoolVal(bool(a.taint)), ""
        if not hot:
            return z3.BoolVal(False), ""
        if zone == "free":
            return self._free_choice(sz, st.pc), "the attacker chooses the name"
        parts = self._concat_parts(sz)
        if zone == "extension":
            exts = self._lang_list(chk.get("extensions")) or []
            tail = parts[-1]
            if z3.is_string_value(tail):
                return z3.BoolVal(False), ""
            return z3.Or(*[z3.SuffixOf(z3.StringVal(x), sz) for x in exts]), \
                "the attacker chooses the extension of the stored file: " + ", ".join(exts)
        if zone == "mail_header":
            prefix, ors = "", []
            for p in parts:
                if z3.is_string_value(p):
                    prefix += p.as_string()
                    continue
                if re.search(r"\r?\n\r?\n", prefix):
                    break                                            # past the headers: the body of the message
                if self._attacker_strings(p):
                    ors.append(z3.Contains(p, z3.StringVal("\n")))
            return (z3.Or(*ors) if ors else z3.BoolVal(False)), \
                "a line break adds headers (Bcc) or a second body to the message"
        return z3.BoolVal(False), ""

    # ------------------------------------------------------------------ CWE-88
    def _unquoted(self, z):
        """The value a program receives for z: quoting for the shell is removed by the shell, so the output of
        escapeshellarg / shlex.quote stands for its input."""
        subs = []
        for v in self._vars([z]):
            for kind, _, _, xs in self.contracts.get(v.decl().name(), []):
                if kind == "shell":
                    subs.append((v, xs))
        return z3.substitute(z, *subs) if subs else z

    def _argument_checks(self, e, f, args, st):
        for chk in self._checks("arg_injection"):
            if not self._match(f, self._lang_list(chk.get("sinks"))) or not args:
                continue
            off = 1 if f.startswith("__method__.") and len(args) > 1 else 0
            progs = chk.get("programs", {})
            a = args[off:]
            words, text = None, None              # the arguments one by one, or a command line as text
            if f in ("mail", "mb_send_mail"):
                if len(a) < 5:
                    continue
                words, text, prog = None, a[4], "mail"
                viol = self._starts_option(self.as_str(text), "", raw=True)
                self._report_argument(chk, e, f, prog, progs, viol, text, st)
                continue
            if self.lang == "go":
                a = a[1:] if f.endswith("CommandContext") else a
                words = list(a)
                if len(words) > 1 and words[-1].kind == "list" and words[-1].elems is not None:      # args...
                    words = words[:-1] + words[-1].elems
            elif a[0].kind == "list" and a[0].elems:
                words = a[0].elems
            elif self.lang == "typescript" and len(a) > 1 and a[1].kind == "list":
                words = [a[0]] + (a[1].elems or [])
            elif self.lang == "ruby" and len(a) > 1 and a[1].kind != "unk":
                words = list(a)
            elif self.lang in ("java", "kotlin") and "ProcessBuilder" in f and a[0].kind == "str":
                words = list(a)
            elif self.lang == "csharp" and len(a) > 1:
                prog, text = self._const_str(a[0]), a[1]
                if prog is None:
                    continue
                text = (prog, text)
            elif a[0].kind in ("str", "unk"):
                text = (None, a[0])
            if words:
                prog = self._program(self._const_str(words[0]))
                if prog not in progs:
                    continue
                viols, subj = [], []
                for w in words[1:]:
                    if self._const_str(w) == "--":
                        break
                    if w.taint and w.kind in ("str", "unk"):
                        viols.append(self._starts_option(self.as_str(w), "", raw=False))
                        subj.append(w)
                if subj:
                    self._report_argument(chk, e, f, prog, progs, z3.Or(*viols), subj, st)
            elif text:
                prog, t = text
                if not t.taint:
                    continue
                sz = z3.simplify(self.as_str(t))
                parts = self._concat_parts(sz)
                shell = self._sink_kind_of(f) == "shell" and self.lang not in ("java", "kotlin", "csharp")
                prefix, viols = (prog + " ") if prog else "", []
                name = self._program(prefix.split()[0]) if prefix.split() else None
                for p in parts:
                    if z3.is_string_value(p):
                        prefix += p.as_string()
                        name = self._program(re.split(r"[|;&]\s*", prefix)[-1].split()[0]) \
                            if re.split(r"[|;&]\s*", prefix)[-1].split() else name
                        continue
                    hot = self._attacker_strings(p)
                    if not hot:
                        prefix += "x"
                        continue
                    raw = any(v.decl().name() not in self.contracts for v in hot)
                    if name in progs and not (shell and raw) and " -- " not in prefix:
                        viols.append(self._starts_option(p, prefix, raw=raw))
                    prefix += "x"
                if viols and name in progs:
                    self._report_argument(chk, e, f, name, progs, z3.Or(*viols), t, st)

    @staticmethod
    def _program(text):
        if not text:
            return None
        n = os.path.basename(text.strip().split()[0] if text.strip() else "").lower()
        return n[:-4] if n.endswith(".exe") else n

    def _starts_option(self, z, prefix, raw):
        x = self._unquoted(z)
        at_start = not prefix or prefix[-1:] in " \t'\""
        out = [z3.PrefixOf(z3.StringVal("-"), x)] if at_start else []
        if raw:
            out.append(z3.Contains(x, z3.StringVal(" -")))
        return z3.Or(*out) if out else z3.BoolVal(False)

    def _report_argument(self, chk, e, f, prog, progs, viol, subj, st):
        self.check(st, chk["id"], {"property": "dataflow", "sink_kind": "argument", "sink": f, "lang": self.lang,
                                   "program": prog}, viol, e.line, guard=chk.get("guard", ""),
                   extra_power=f"the attacker's value can start with '-' and is read as an option of {prog}: {progs[prog]}",
                   subject=subj, confidence="medium",
                   evidence=f"an option of {prog} is accepted in that position; which one helps depends on the rest of the command")

    # ------------------------------------------------------------------ CWE-454
    def _env_check(self, st, line, f, name, value, whole=None):
        for chk in self._checks("env_control"):
            bad = chk.get("dangerous", [])
            const = self._const_str(name) if name is not None else None
            if whole is not None:                                       # putenv("NAME=value")
                parts = self._concat_parts(z3.simplify(self.as_str(whole)))
                if parts and z3.is_string_value(parts[0]):
                    const = parts[0].as_string().split("=")[0] if "=" in parts[0].as_string() else None
                    if const is None:
                        viol, why = self._free_choice(self.as_str(whole), st.pc), "the attacker chooses the variable"
                    else:
                        viol, why = z3.BoolVal(const.upper() in bad), f"the attacker chooses the value of {const}"
                else:
                    viol, why = self._free_choice(self.as_str(whole), st.pc), "the attacker chooses the variable"
                subj = whole
            elif name is not None and name.taint:
                viol, why, subj = self._free_choice(self.as_str(name), st.pc), "the attacker chooses the variable", name
            elif value is not None and value.taint and const is not None:
                viol, why, subj = z3.BoolVal(const.upper() in bad), f"the attacker chooses the value of {const}", value
            else:
                return
            self.check(st, chk["id"], {"property": "dataflow", "sink_kind": "environment", "sink": f, "lang": self.lang},
                       viol, line, guard=chk.get("guard", ""), subject=subj,
                       extra_power=why + ": the programs started later read it (LD_PRELOAD, PATH, NODE_OPTIONS run code)")

    def _env_calls(self, e, f, args, st):
        for chk in self._checks("env_control"):
            if not self._match(f, self._lang_list(chk.get("sinks"))) or not args:
                continue
            if f.endswith("exec"):                                       # Runtime.exec(cmd, envp)
                off = 1 if f.startswith("__method__.") else 0
                if len(args) > off + 1 and args[off + 1].kind == "list":
                    env = args[off + 1]
                    for x in env.elems or []:
                        if x.taint:
                            self._env_check(st, e.line, f, None, None, whole=x)
                continue
            if len(args) == 1:
                if args[0].taint:
                    self._env_check(st, e.line, f, None, None, whole=args[0])
            else:
                self._env_check(st, e.line, f, args[0], args[1])

    def _env_store(self, target, idx, val, st):
        """os.environ[k] = v, process.env[k] = v, ENV[k] = v"""
        for chk in self._checks("env_control"):
            if target.base.id in chk.get("arrays", []):
                self._env_check(st, target.line, target.base.id, idx, val)

    # ------------------------------------------------------------------ CWE-1427
    def _prompt_check(self, e, f, args, kw, st):
        for chk in self._checks("prompt"):
            texts = [kw[k] for k in ("system", "instructions", "system_instruction") if k in kw]
            for m in (kw.get("messages"), kw.get("input")):
                for x in (m.elems or [] if m is not None and m.kind == "list" else []):
                    if x.mapv and self._const_str(x.mapv["s:role"] if "s:role" in x.mapv else x) in ("system", "developer") \
                            and "s:content" in x.mapv:
                        texts.append(x.mapv["s:content"])
            for t in texts:
                if t.kind not in ("str", "unk", "list"):
                    continue
                viol = z3.BoolVal(False)
                if t.taint:
                    viol = self._free_choice(self.as_str(t), st.pc) if t.kind != "list" else z3.BoolVal(True)
                self.check(st, chk["id"], {"property": "dataflow", "sink_kind": "prompt", "sink": f, "lang": self.lang},
                           viol, e.line, guard=chk.get("guard", ""), subject=t, confidence="medium",
                           extra_power="the attacker's text becomes part of the instructions of the model",
                           evidence="what the attacker obtains depends on the tools and data the model can reach")
