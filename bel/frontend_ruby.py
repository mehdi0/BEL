"""
Ruby frontend (tree-sitter) -> common IR.

Entry points:
  * Rails controllers (classes ending in Controller): every public method is an action; before_action /
    skip_before_action filters (with only: / except:, inherited from parent controllers) become decorators,
    so `before_action :require_admin` counts as an access check
  * Sinatra / Roda style blocks: get '/x' do ... end
Ruby idioms:
  * params[:x], request.*, cookies are sources (spec); @x is self.x
  * "a #{x}" interpolation and `cmd #{x}` backticks become concatenations; backticks / %x() are a shell sink
  * system / exec / spawn with several arguments start no shell (lowered as an argument list)
  * x.to_i is an integer conversion, x.to_s a string, x.size / length a length; URI(x) and URI.parse(x)
    are transparent
  * `render html: s` and s.html_safe are HTML sinks, `render inline: s` evaluates ERB (code)
  * strong parameters (params.require(:u).permit(...)) produce an allowlisted object
  * the value of the last expression of a method is its return value
  * an index out of range returns nil (no crash): no bounds check
"""
import os
import re

from . import ir

try:
    from tree_sitter import Language, Parser
    import tree_sitter_ruby as _tsrb
    _RB = Language(_tsrb.language())
except ImportError:                    # pragma: no cover
    _RB = None

PIP = "tree-sitter-ruby"

SINATRA_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH",
                 "options": "OPTIONS", "head": "HEAD"}
SHELL_CALLS = {"system", "exec", "spawn", "Kernel.system", "Kernel.exec", "Kernel.spawn", "Process.spawn",
               "Open3.capture2", "Open3.capture2e", "Open3.capture3", "Open3.popen2", "Open3.popen2e", "Open3.popen3",
               "IO.popen", "PTY.spawn"}
UNITS = {"byte": 1, "bytes": 1, "kilobyte": 1024, "kilobytes": 1024, "megabyte": 1024 ** 2, "megabytes": 1024 ** 2,
         "gigabyte": 1024 ** 3, "gigabytes": 1024 ** 3, "second": 1, "seconds": 1, "minute": 60, "minutes": 60,
         "hour": 3600, "hours": 3600, "day": 86400, "days": 86400, "week": 604800, "weeks": 604800}
BLOCK_INLINE = {"each", "each_with_index", "each_with_object", "map", "flat_map", "collect", "select", "filter",
                "reject", "times", "tap", "then", "transaction", "find_each", "find_in_batches", "each_line",
                "each_pair", "each_key", "each_value", "upto", "downto", "step", "loop", "synchronize",
                "with_lock", "open", "respond_to", "html", "json", "format"}


def available():
    return _RB is not None


def _t(n):
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _line(n):
    return n.start_point[0] + 1


def _f(n, name):
    return n.child_by_field_name(name) if n is not None else None


def _op(n):
    o = _f(n, "operator")
    if o is not None:
        return _t(o)
    for c in n.children:
        if not c.is_named:
            return c.type
    return ""


class Unsupported(Exception):
    pass


class Lower:
    def __init__(self, mod, path, rel):
        self.mod, self.path, self.rel, self.tmp = mod, path, rel, 0
        self.locals = set()
        self.methods = set()           # methods of the current class (bare identifiers that are calls)

    def warn(self, n, what):
        self.mod.warnings.append((self.path, _line(n), what))

    def fresh(self, p="__t"):
        self.tmp += 1
        return f"{p}{self.tmp}"

    # ------------------------------------------------------------------ strings
    def string(self, n):
        L = _line(n)
        parts, buf = [], []
        esc = {"\\n": "\n", "\\t": "\t", "\\\"": "\"", "\\\\": "\\", "\\'": "'", "\\r": "\r", "\\#": "#"}
        for c in n.named_children:
            if c.type == "string_content":
                buf.append(_t(c))
            elif c.type == "escape_sequence":
                buf.append(esc.get(_t(c), _t(c)[-1:]))
            elif c.type == "interpolation":
                if buf:
                    parts.append(ir.Const(L, "".join(buf)))
                    buf = []
                kids = [k for k in c.named_children if k.type != "comment"]
                parts.append(self.expr(kids[-1]) if kids else ir.Const(L, ""))
        if buf:
            parts.append(ir.Const(L, "".join(buf)))
        if not parts:
            return ir.Const(L, "")
        if len(parts) == 1 and isinstance(parts[0], ir.Const):
            return parts[0]
        return ir.StrConcat(L, parts)

    def const_str(self, n):
        if n is None:
            return None
        if n.type in ("string", "bare_string") and all(c.type == "string_content" for c in n.named_children):
            return "".join(_t(c) for c in n.named_children)
        if n.type in ("simple_symbol", "hash_key_symbol"):
            return _t(n).lstrip(":")
        return None

    # ------------------------------------------------------------------ names
    def dotted(self, n):
        if n is None:
            return None
        t = n.type
        if t in ("identifier", "constant"):
            return _t(n)
        if t == "self":
            return "self"
        if t == "instance_variable":
            return "self." + _t(n)[1:]
        if t == "class_variable":
            return "self." + _t(n)[2:]
        if t == "global_variable":
            return _t(n)
        if t == "scope_resolution":
            scope = _f(n, "scope")
            nm = _t(_f(n, "name"))
            if scope is None:
                return nm
            b = self.dotted(scope)
            return f"{b}.{nm}" if b else None
        if t == "call" and _f(n, "arguments") is None and _f(n, "block") is None:
            recv = _f(n, "receiver")
            meth = _t(_f(n, "method"))
            if recv is None:
                return None
            b = self.dotted(recv)
            return f"{b}.{meth}" if b else None
        return None

    # ------------------------------------------------------------------ expressions
    def _operands(self, n):
        """Sub-expressions of a construct the front end does not support, so their taint (and the sinks inside
        them) still reach the engine: see __unknown__ in engine.py."""
        out = []
        for c in getattr(n, "named_children", None) or []:
            if c.type in ("comment", "line_comment", "block_comment"):
                continue
            try:
                out.append(self.expr(c))
            except Exception:
                pass
        return out

    def expr(self, n):
        if n is None:
            return ir.Const(0, None)
        try:
            return self._expr(n)
        except Unsupported as e:
            self.warn(n, f"unsupported expression: {e}")
            return ir.Call(_line(n), "__unknown__", self._operands(n))
        except RecursionError:
            return ir.Call(_line(n), "__unknown__", [])

    def arglist(self, an):
        """argument_list -> (positional args, {keyword: value})"""
        pos, kw = [], {}
        for a in an.named_children if an is not None else []:
            if a.type == "comment":
                continue
            if a.type == "pair":
                k = self.const_str(_f(a, "key"))
                v = self.expr(_f(a, "value"))
                if k is not None:
                    kw[k] = v
                else:
                    pos.append(ir.Call(_line(a), "__obj__", [v]))
            elif a.type in ("block_argument",):
                continue
            elif a.type in ("splat_argument", "hash_splat_argument"):
                pos.append(self.expr(a.named_children[0]) if a.named_children else ir.Call(_line(a), "__opaque__", []))
            else:
                pos.append(self.expr(a))
        return pos, kw

    def _expr(self, n):
        L, t = _line(n), n.type
        if t == "integer":
            s = _t(n).replace("_", "")
            try:
                return ir.Const(L, int(s, 0))
            except ValueError:
                return ir.Const(L, 0)
        if t == "float":
            try:
                return ir.Const(L, int(float(_t(n).replace("_", ""))))
            except ValueError:
                return ir.Const(L, 0)
        if t in ("string", "heredoc_body", "bare_string"):
            return self.string(n)
        if t in ("simple_symbol", "hash_key_symbol"):
            return ir.Const(L, _t(n).lstrip(":"))
        if t == "delimited_symbol":
            return self.string(n)
        if t == "character":
            return ir.Const(L, _t(n)[1:])
        if t in ("true", "false"):
            return ir.Const(L, t == "true")
        if t == "nil":
            return ir.Const(L, None)
        if t == "subshell":
            return ir.Call(L, "__backtick__", [self.string(n)])
        if t == "regex":
            return ir.Const(L, _t(n))
        if t in ("string_array", "symbol_array"):
            return ir.ListLit(L, [ir.Const(L, _t(c)) for c in n.named_children])
        if t == "array":
            return ir.ListLit(L, [self.expr(c) for c in n.named_children if c.type != "comment"])
        if t == "hash":
            vals = []
            for p in n.named_children:
                if p.type == "pair":
                    vals.append(self.expr(_f(p, "value")))
                elif p.type == "hash_splat_argument" and p.named_children:
                    vals.append(self.expr(p.named_children[0]))
            return ir.Call(L, "__obj__", vals)
        if t == "identifier":
            nm = _t(n)
            if nm not in self.locals and nm in self.methods:
                return ir.Call(L, f"self.{nm}", [])
            if nm not in self.locals and nm in self.mod.functions:
                return ir.Call(L, nm, [])
            return ir.Name(L, nm)
        if t in ("constant", "scope_resolution", "instance_variable", "class_variable", "global_variable", "self"):
            d = self.dotted(n)
            return ir.Name(L, d) if d else ir.Call(L, "__opaque__", [])
        if t in ("parenthesized_statements", "begin_block") or t == "parenthesized_expression":
            kids = [c for c in n.named_children if c.type != "comment"]
            return self.expr(kids[-1]) if kids else ir.Const(L, None)
        if t == "element_reference":
            obj = _f(n, "object")
            kids = [c for c in n.named_children if c.id != (obj.id if obj is not None else -1)]
            idx = self.expr(kids[0]) if kids else ir.Const(L, 0)
            return ir.Index(L, self.expr(obj), idx, "js")
        if t == "binary":
            op = _op(n)
            a, b = _f(n, "left"), _f(n, "right")
            if op in ("+", "-", "*", "/", "%"):
                return ir.BinOp(L, op, self.expr(a), self.expr(b))
            if op in ("==", "!=", "<", "<=", ">", ">=", "===", "eql?"):
                return ir.Compare(L, "==" if op == "===" else op, self.expr(a), self.expr(b))
            if op in ("&&", "and"):
                return ir.BoolOp(L, "and", [self.expr(a), self.expr(b)])
            if op in ("||", "or"):
                return ir.BoolOp(L, "or", [self.expr(a), self.expr(b)])
            if op == "<<":
                return ir.Call(L, "__method__.concat", [self.expr(a), self.expr(b)])
            return ir.Call(L, f"__op__{op}", [self.expr(a), self.expr(b)])
        if t == "unary":
            op = _op(n)
            arg = _f(n, "operand") or (n.named_children[0] if n.named_children else None)
            if op in ("!", "not"):
                return ir.UnOp(L, "not", self.expr(arg))
            if op in ("-", "-@"):
                return ir.UnOp(L, "neg", self.expr(arg))
            if op == "defined?":
                return ir.Call(L, "__opaque__", [])
            return self.expr(arg)
        if t == "conditional":
            return ir.CondExpr(L, self.expr(_f(n, "condition")), self.expr(_f(n, "consequence")),
                               self.expr(_f(n, "alternative")))
        if t in ("if", "unless"):
            cond = self.expr(_f(n, "condition"))
            if t == "unless":
                cond = ir.UnOp(L, "not", cond)
            a = self.last_value(_f(n, "consequence"))
            alt = _f(n, "alternative")
            b = self.last_value(alt) if alt is not None else ir.Const(L, None)
            return ir.CondExpr(L, cond, a, b)
        if t in ("lambda", "block", "do_block"):
            return ir.Name(L, f"__fnref__:<block>@{self.rel}:{L}")
        if t == "call":
            return self.call(n, L)
        if t == "range":
            return ir.Call(L, "__opaque__", [])
        if t in ("assignment", "operator_assignment"):
            return ir.as_expr(L, self._stmt(n), self.expr(_f(n, "right")))
        if t in ("yield", "super", "return", "next", "break", "redo", "retry"):
            return ir.Call(L, "__opaque__", [])
        if t == "case":
            vals = [self.last_value(_f(w, "body")) for w in n.named_children if w.type == "when"] + \
                   [self.last_value(w) for w in n.named_children if w.type == "else"]
            out = vals[-1] if vals else ir.Call(L, "__opaque__", [])
            for v in reversed(vals[:-1]):
                out = ir.CondExpr(L, ir.Call(L, "__choice__", []), v, out)
            return out
        if t in ("begin", "while", "until", "for"):
            return self.last_value(n) if t == "begin" else ir.Call(L, "__opaque__", [])
        raise Unsupported(t)

    def last_value(self, n):
        if n is None:
            return ir.Const(0, None)
        kids = [c for c in n.named_children if c.type != "comment"]
        if not kids:
            return ir.Const(_line(n), None)
        pre = [s for c in kids[:-1] for s in self.stmt(c)] if n.type in ("then", "else", "begin", "body_statement") else []
        return ir.Do(_line(n), pre, self.expr(kids[-1])) if pre else self.expr(kids[-1])

    def call(self, n, L):
        recv = _f(n, "receiver")
        meth = _t(_f(n, "method"))
        an = _f(n, "arguments")
        args, kw = self.arglist(an)
        # ---- idioms on a receiver
        if recv is not None and recv.type in ("integer", "float") and meth in UNITS:
            try:
                return ir.Const(L, int(float(_t(recv).replace("_", ""))) * UNITS[meth])
            except ValueError:
                pass
        if recv is not None:
            rname = self.dotted(recv)
            if meth in ("to_i", "to_int", "to_f", "floor", "ceil", "round", "abs") and not args:
                return ir.Call(L, "int", [self.expr(recv)])
            if meth in ("Integer",):
                return ir.Call(L, "int", args[:1])
            if meth in ("to_s", "to_str", "to_sym", "freeze", "dup", "presence", "itself", "to_h", "to_a",
                        "to_unsafe_h", "permit!", "with_indifferent_access", "deep_symbolize_keys", "symbolize_keys",
                        "stringify_keys", "compact", "flatten", "first", "last") and not args:
                return self.expr(recv)
            if meth in ("length", "size", "count", "bytesize") and not args:
                return ir.Call(L, "len", [self.expr(recv)])
            if meth == "html_safe":
                return ir.Call(L, "html_safe", [self.expr(recv)])
            if meth == "permit":
                return ir.Call(L, "__obj__", [])                  # strong parameters: allowlisted fields only
            if meth in ("require", "fetch", "dig") and rname is not None and rname.split(".")[-1] == "params" and args:
                return ir.Index(L, self.expr(recv), args[0], "js")
            if rname == "URI" and meth in ("parse", "join") and args:
                return args[0] if meth == "parse" else ir.StrConcat(L, args)
            if rname == "File" and meth == "join":
                parts = []
                for i, a in enumerate(args):
                    parts += ([ir.Const(L, "/")] if i else []) + [a]
                return ir.StrConcat(L, parts) if len(parts) > 1 else (parts[0] if parts else ir.Const(L, ""))
            if meth in ("strip", "downcase", "upcase", "chomp", "squish", "capitalize") and rname is None:
                return ir.Call(L, f"__method__.{meth}", [self.expr(recv)])
        name = None
        if recv is None:
            name = meth
            if name in self.methods and name not in ("render", "redirect_to", "head", "params"):
                name = f"self.{name}"
        else:
            rn = self.dotted(recv)
            if rn is not None:
                name = f"{rn}.{meth}"
        # ---- Kernel / Rails helpers
        if recv is None and meth in ("URI", "Array", "String"):
            return args[0] if args else ir.Const(L, "")
        if recv is None and meth in ("Integer", "Float"):
            return ir.Call(L, "int", args[:1])
        if recv is None and meth == "render":
            if "html" in kw:
                return ir.Call(L, "render_html", [kw["html"]])
            if "inline" in kw:
                return ir.Call(L, "render_inline", [kw["inline"]])
            if "file" in kw:
                return ir.Call(L, "send_file", [kw["file"]])
            return ir.Call(L, "render", args + list(kw.values()))
        if name in SHELL_CALLS or (name and name.split(".")[-1] in ("system", "exec", "spawn") and
                                   name.split(".")[0] in ("Kernel", "Process")):
            if kw and not args:
                return ir.Call(L, name, [])
            real = [a for a in args if not (isinstance(a, ir.Call) and a.func == "__obj__")]   # env hash
            if len(real) > 1:
                return ir.Call(L, name, [ir.ListLit(L, real)])
            return ir.Call(L, name, real)
        if name in ("redirect_to", "redirect") and not args and kw:
            return ir.Call(L, name, [ir.Call(L, "__obj__", [])])
        if name is not None:
            c = ir.Call(L, name, args)
            if kw:
                c.args = args + [ir.Call(L, "__obj__", list(kw.values()))]
            return c
        return ir.Call(L, f"__method__.{meth}", [self.expr(recv)] + args + ([ir.Call(L, "__obj__", list(kw.values()))]
                                                                           if kw else []))

    # ------------------------------------------------------------------ statements
    def block(self, n):
        if n is None:
            return []
        if n.type in ("body_statement", "then", "else", "do", "begin", "ensure", "block_body", "program"):
            out = []
            for c in n.named_children:
                if c.type in ("rescue", "ensure", "block_parameters", "exceptions", "exception_variable"):
                    continue
                out += self.stmt(c)
            hs = []
            for c in n.named_children:
                if c.type == "rescue":
                    v = _f(c, "variable")
                    v = v.named_children[0] if v is not None and v.named_children else None
                    hs.append((_t(v) if v is not None and v.type == "identifier" else None, self.block(_f(c, "body"))))
            ens = next((c for c in n.named_children if c.type == "ensure"), None) if n.type != "begin" else None
            return ir.lower_try(_line(n), out, hs, self.block(ens) if ens is not None else [])
        return self.stmt(n)

    def stmt(self, n):
        try:
            return self._stmt(n)
        except Unsupported as e:
            self.warn(n, f"unsupported statement: {e}")
            return [ir.ExprStmt(_line(n), ir.Call(_line(n), "__unknown_stmt__", self._operands(n)))]
        except RecursionError:
            return []

    def target(self, n):
        if n is None:
            return None
        if n.type == "identifier":
            self.locals.add(_t(n))
            return ir.Name(_line(n), _t(n))
        d = self.dotted(n)
        if d is not None:
            return ir.Name(_line(n), d)
        if n.type == "element_reference":
            e = self.expr(n)
            return e if isinstance(e, ir.Index) else None
        if n.type == "call" and _f(n, "receiver") is not None:
            b = self.dotted(_f(n, "receiver"))
            if b:
                return ir.Name(_line(n), f"{b}.{_t(_f(n, 'method'))}")
        return None

    def _stmt(self, n):
        L, t = _line(n), n.type
        if t in ("comment", "empty_statement", "class", "module", "method", "singleton_method", "singleton_class",
                 "alias", "undef", "uninterpreted", "__END__"):
            return []
        if t in ("body_statement", "then", "else", "do", "begin_block", "end_block"):
            return self.block(n)
        if t == "assignment":
            left, right = _f(n, "left"), _f(n, "right")
            if left is not None and left.type in ("left_assignment_list", "destructured_left_assignment"):
                out = []
                rv = right.named_children if right is not None and right.type == "right_assignment_list" else None
                if rv is not None:                              # a, b = b, a: read everything, then assign
                    tmps = [ir.Name(L, self.fresh("__rhs")) for _ in rv]
                    out = [ir.Assign(L, nm, self.expr(x)) for nm, x in zip(tmps, rv)]
                    return out + [ir.Assign(L, tg, tmps[i])
                                  for i, tg in enumerate([self.target(x) for x in left.named_children])
                                  if tg is not None and i < len(tmps)]
                for i, x in enumerate(left.named_children):
                    tg = self.target(x)
                    if tg is None:
                        continue
                    v = self.expr(rv[i]) if rv is not None and i < len(rv) else ir.Call(L, "__opaque__", [self.expr(right)])
                    out.append(ir.Assign(L, tg, v))
                return out
            val = self.expr(right)
            tgt = self.target(left)
            return [ir.Assign(L, tgt, val)] if tgt is not None else [ir.ExprStmt(L, val)]
        if t == "operator_assignment":
            left, right = _f(n, "left"), _f(n, "right")
            op = _op(n)
            tgt = self.target(left)
            if tgt is None:
                return [ir.ExprStmt(L, self.expr(right))]
            if op in ("||=", "&&="):
                return [ir.Assign(L, tgt, ir.CondExpr(L, ir.Call(L, "__opaque__", []), self.expr(left), self.expr(right)))]
            if op[:1] in "+-*/%":
                return [ir.Assign(L, tgt, ir.BinOp(L, op[0], self.expr(left), self.expr(right)))]
            return [ir.Assign(L, tgt, ir.Call(L, "__opaque__", [self.expr(right)]))]
        if t in ("if", "unless", "elsif"):
            cond = self.expr(_f(n, "condition"))
            if t == "unless":
                cond = ir.UnOp(L, "not", cond)
            then = self.block(_f(n, "consequence"))
            alt = _f(n, "alternative")
            orelse = []
            if alt is not None:
                orelse = self.stmt(alt) if alt.type == "elsif" else self.block(alt)
            return [ir.If(L, cond, then, orelse)]
        if t in ("if_modifier", "unless_modifier"):
            cond = self.expr(_f(n, "condition"))
            if t == "unless_modifier":
                cond = ir.UnOp(L, "not", cond)
            return [ir.If(L, cond, self.stmt(_f(n, "body")), [])]
        if t in ("while", "until", "while_modifier", "until_modifier"):
            cond = self.expr(_f(n, "condition"))
            if t.startswith("until"):
                cond = ir.UnOp(L, "not", cond)
            body = _f(n, "body")
            return [ir.While(L, cond, self.block(body) if body is not None and body.type == "do" else self.stmt(body))]
        if t == "for":
            pat = _f(n, "pattern")
            coll = _f(n, "value")
            if coll is not None and coll.type == "in" and coll.named_children:
                coll = coll.named_children[0]
            seq, idx = self.fresh("__seq"), self.fresh("__it")
            pre = []
            tg = self.target(pat)
            if tg is not None:
                pre.append(ir.Assign(L, tg, ir.Index(L, ir.Name(L, seq), ir.Name(L, idx), "js")))
            body = pre + self.block(_f(n, "body")) + [ir.Assign(L, ir.Name(L, idx), ir.BinOp(L, "+", ir.Name(L, idx),
                                                                                            ir.Const(L, 1)))]
            return [ir.Assign(L, ir.Name(L, seq), self.expr(coll)), ir.Assign(L, ir.Name(L, idx), ir.Const(L, 0)),
                    ir.While(L, ir.Compare(L, "<", ir.Name(L, idx), ir.Call(L, "len", [ir.Name(L, seq)])), body)]
        if t == "case":
            val = _f(n, "value")
            v = self.expr(val) if val is not None else None
            out = []
            els = next((c for c in n.named_children if c.type == "else"), None)
            if els is not None:
                out = self.block(els)
            for w in reversed([c for c in n.named_children if c.type == "when"]):
                pats = [c for i, c in enumerate(w.children) if w.field_name_for_child(i) == "pattern"]
                conds = []
                for p in pats:
                    pe = p.named_children[0] if p.type == "pattern" and p.named_children else p
                    if v is None:
                        conds.append(self.expr(pe))
                    elif pe.type in ("string", "simple_symbol", "integer", "nil", "true", "false"):
                        conds.append(ir.Compare(L, "==", v, self.expr(pe)))
                    else:
                        conds.append(ir.Call(L, "__opaque__", []))
                cond = conds[0] if len(conds) == 1 else ir.BoolOp(L, "or", conds) if conds else ir.Const(L, True)
                out = [ir.If(L, cond, self.block(_f(w, "body")), out)]
            return out
        if t == "begin":
            out = self.block(n)
            ens = next((c for c in n.named_children if c.type == "ensure"), None)
            if ens is not None:
                out += self.block(ens)
            return out
        if t == "return":
            kids = n.named_children
            if kids and kids[0].type == "argument_list":
                kids = kids[0].named_children
            return [ir.Return(L, self.expr(kids[0]) if kids else None)]
        if t == "break":
            return [ir.Break(L)]
        if t == "next":
            return [ir.Continue(L)]
        if t == "call":
            blk = _f(n, "block")
            meth = _t(_f(n, "method"))
            recv = _f(n, "receiver")
            if meth == "raise" and recv is None:
                return [ir.Raise(L)]
            if blk is not None and (meth in BLOCK_INLINE or recv is None):
                pre = []
                params = _f(blk, "parameters")
                pnames = [c for c in (params.named_children if params is not None else []) if c.type == "identifier"]
                if pnames and recv is not None:
                    src = self.expr(recv)
                    self.locals.add(_t(pnames[0]))
                    pre.append(ir.Assign(L, ir.Name(L, _t(pnames[0])),
                                         ir.Index(L, src, ir.Call(L, "__opaque__", []), "js")))
                head = [ir.ExprStmt(L, self.call_without_block(n, L))] if meth not in BLOCK_INLINE else []
                body = _f(blk, "body")
                return head + pre + (self.block(body) if body is not None else [])
            return [ir.ExprStmt(L, self.expr(n))]
        return [ir.ExprStmt(L, self.expr(n))]

    def call_without_block(self, n, L):
        return self.call(n, L)

    # ------------------------------------------------------------------ functions
    def params(self, node, plain):
        ps = []
        pl = _f(node, "parameters")
        for p in pl.named_children if pl is not None else []:
            nm = p if p.type == "identifier" else _f(p, "name")
            if nm is None:
                continue
            self.locals.add(_t(nm))
            ps.append(ir.Param(_t(nm), "unknown" if plain else "state"))
        return ps

    def function(self, node, name, cls=None, decorators=(), qual=None, plain=True):
        saved = self.locals
        self.locals = set()
        ps = self.params(node, plain) if node.type in ("method", "singleton_method") else []
        body = _f(node, "body")
        stmts = self.block(body) if body is not None else []
        if stmts and isinstance(stmts[-1], ir.ExprStmt):
            stmts[-1] = ir.Return(stmts[-1].line, stmts[-1].expr)       # implicit return value
        self.locals = saved
        return ir.Function(name, ps, stmts, _line(node), cls, file=self.path, decorators=list(decorators),
                           qualname=qual or name)


def _symbols(lower, n):
    """[:a, :b] / :a / %i[a b] -> ['a', 'b']"""
    if n is None:
        return []
    if n.type in ("array", "symbol_array", "string_array"):
        out = []
        for c in n.named_children:
            s = lower.const_str(c)
            out.append(s if s is not None else _t(c).lstrip(":"))
        return out
    s = lower.const_str(n)
    return [s] if s is not None else []


def parse_ruby_into(mod, path, root=""):
    if _RB is None:
        raise RuntimeError("Ruby support needs tree-sitter-ruby: pip install -r requirements.txt")
    src = open(path, "rb").read()
    tree = Parser(_RB).parse(src)
    mod.files[path] = src.decode("utf-8", "replace").splitlines()
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    low = Lower(mod, path, rel)
    reg = mod.__dict__.setdefault("_rb_reg", {"filters": {}, "parent": {}, "actions": {}})

    def add_function(fn):
        key = fn.name
        if key in mod.functions:
            key = f"{fn.name}@{rel}:{fn.line}"
        mod.functions[key] = fn

    def visit_class(n, prefix=""):
        cname = prefix + (_t(_f(n, "name")).replace("::", ".") if _f(n, "name") is not None else f"<class>@{_line(n)}")
        sup = _f(n, "superclass")
        parent = _t(sup.named_children[0]).replace("::", ".") if sup is not None and sup.named_children else ""
        reg["parent"][cname] = parent
        is_ctrl = cname.endswith("Controller") or parent.endswith(("Controller", "Controller.Base", "ActionController.API"))
        body = _f(n, "body")
        members = body.named_children if body is not None else []
        low.methods = {_t(_f(m, "name")) for m in members if m.type in ("method", "singleton_method")
                       and _f(m, "name") is not None}
        methods, visibility, filters = {}, "public", []
        for m in members:
            if m.type in ("class", "module"):
                saved = low.methods
                visit_class(m, cname + ".") if m.type == "class" else visit_module(m, cname + ".")
                low.methods = saved
                continue
            if m.type == "identifier" and _t(m) in ("private", "protected", "public"):
                visibility = _t(m)
                continue
            if m.type == "call" and _f(m, "receiver") is None:
                meth = _t(_f(m, "method"))
                an = _f(m, "arguments")
                if meth in ("private", "protected", "public") and an is None:
                    visibility = meth
                    continue
                if meth in ("before_action", "prepend_before_action", "append_before_action", "before_filter",
                            "skip_before_action", "skip_before_filter", "around_action", "skip_around_action"):
                    names, only, exc = [], None, None
                    for a in an.named_children if an is not None else []:
                        if a.type == "pair":
                            k = low.const_str(_f(a, "key"))
                            if k == "only":
                                only = _symbols(low, _f(a, "value"))
                            elif k == "except":
                                exc = _symbols(low, _f(a, "value"))
                        else:
                            names += _symbols(low, a)
                    for nm in names:
                        filters.append((nm, only, exc, meth.startswith("skip")))
                    continue
            if m.type == "method":
                mname = _t(_f(m, "name"))
                if is_ctrl and visibility == "public" and mname != "initialize":
                    fn = low.function(m, mname, cname, ["route:ACTION"], f"ACTION {cname}#{mname}", plain=False)
                    reg["actions"].setdefault(cname, []).append(fn)
                else:
                    fn = low.function(m, mname, cname, [], f"{cname}#{mname}")
                methods["__init__" if mname == "initialize" else mname] = fn
            elif m.type == "singleton_method":
                mname = _t(_f(m, "name"))
                methods[mname] = low.function(m, mname, cname, [], f"{cname}.{mname}")
        reg["filters"][cname] = filters
        key = cname if cname not in mod.classes else f"{rel}:{cname}"
        mod.classes[key] = methods
        low.methods = set()

    def visit_module(n, prefix=""):
        mname = prefix + (_t(_f(n, "name")).replace("::", ".") if _f(n, "name") is not None else "")
        body = _f(n, "body")
        low.methods = {_t(_f(m, "name")) for m in (body.named_children if body is not None else [])
                       if m.type in ("method", "singleton_method") and _f(m, "name") is not None}
        methods = {}
        for m in body.named_children if body is not None else []:
            if m.type == "class":
                visit_class(m, mname + ".")
            elif m.type == "module":
                visit_module(m, mname + ".")
            elif m.type in ("method", "singleton_method"):
                nm = _t(_f(m, "name"))
                methods[nm] = low.function(m, nm, mname, [], f"{mname}.{nm}")
        if methods:
            mod.classes[mname if mname not in mod.classes else f"{rel}:{mname}"] = methods

    def sinatra(n, mws):
        for c in n.named_children:
            if c.type == "call" and _f(c, "receiver") is None and _f(c, "block") is not None:
                meth = _t(_f(c, "method"))
                if meth in SINATRA_VERBS:
                    args, _ = low.arglist(_f(c, "arguments"))
                    rp = args[0].value if args and isinstance(args[0], ir.Const) else ""
                    label = f"{SINATRA_VERBS[meth]} {rp}"
                    blk = _f(c, "block")
                    fn = low.function(blk, label, None, [f"route:{SINATRA_VERBS[meth]}"] + mws, label)
                    add_function(fn)
                    continue
            if c.type in ("class",):
                continue
            sinatra(c, mws)

    top_stmts = []
    for top in tree.root_node.named_children:
        if top.type == "class":
            visit_class(top)
        elif top.type == "module":
            visit_module(top)
        elif top.type == "method":
            nm = _t(_f(top, "name"))
            add_function(low.function(top, nm, None, [], nm))
    sinatra(tree.root_node, [])
    if tree.root_node.has_error:
        mod.warnings.append((path, 0, "syntax errors in the file: some parts were skipped"))


def finalize(mod):
    """Rails filters: an action gets the before_action callbacks of its controller and of its parents
    (only: / except: respected, skip_before_action removes an inherited one)."""
    reg = getattr(mod, "_rb_reg", None)
    if not reg:
        return

    def chain(c, seen=()):
        if not c or c in seen:
            return []
        parent = reg["parent"].get(c) or reg["parent"].get(c.split(".")[-1], "")
        return chain(parent, seen + (c,)) + reg["filters"].get(c, [])

    for cname, actions in reg["actions"].items():
        filters = chain(cname)
        for fn in actions:
            active = []
            for nm, only, exc, skip in filters:
                applies = (only is None or fn.name in only) and (exc is None or fn.name not in exc)
                if not applies:
                    continue
                if skip:
                    active = [a for a in active if a != nm]
                elif nm not in active:
                    active.append(nm)
            fn.decorators = ["route:ACTION"] + active
