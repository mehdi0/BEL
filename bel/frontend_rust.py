"""
Rust frontend (tree-sitter) -> common IR.

Entry points:
  * axum: Router::new().route("/x", get(handler).post(other)); handlers registered before a
    .route_layer(...) / .layer(...) whose name looks like an access check get it as a decorator
  * actix-web / rocket: #[get("/x")], #[post("/x")]... attributes; actix .route(web::get().to(handler))
  * main
Handler parameters: extractors that carry request data (Query, Path, Json, Form, Bytes, String, web::*)
belong to the attacker; State / Data / Extension are the server's; any other extractor type whose name looks
like an identity (AdminUser, AuthUser, Claims, Session...) is an access check and becomes a decorator.
Rust idioms:
  * format!("a {} {name}", x) becomes a concatenation; println! / log macros are ignored; panic! raises;
    assert! / ensure! become a check that raises
  * x? , x.await, &x, x.unwrap() / expect() / clone() / to_string() / into() are transparent;
    x.parse::<T>() is an integer conversion, x.len() a length
  * std::process::Command::new(p).arg(a).args([..]) is folded into one call process.Command(p, a, ...):
    it is a shell injection only when p is a shell started with -c (as for Go's exec.Command)
  * an index out of range and an integer division by zero panic (managed semantics); unsigned parameters
    are never negative
  * #[cfg(test)] modules are skipped
"""
import os
import re

from . import ir

try:
    from tree_sitter import Language, Parser
    import tree_sitter_rust as _tsrs
    _RS = Language(_tsrs.language())
except ImportError:                    # pragma: no cover
    _RS = None

PIP = "tree-sitter-rust"

INT_TYPES = re.compile(r"^(i8|i16|i32|i64|i128|isize|u8|u16|u32|u64|u128|usize)$")
UNSIGNED = re.compile(r"^(u8|u16|u32|u64|u128|usize)$")
STR_TYPES = re.compile(r"^(&?\s*(mut\s+)?str|String|&String|Cow<.*str>)$")
ATTACKER_EXTRACTORS = {"Query", "Path", "Json", "Form", "Bytes", "String", "RawQuery", "HeaderMap", "TypedHeader",
                       "Multipart", "RawForm", "Body", "Payload", "BodyStream", "Request", "OriginalUri", "Uri",
                       "MatchedPath", "Host", "ConnectInfo", "QsQuery", "Validated", "ValidatedJson",
                       "WithRejection"}
SERVER_EXTRACTORS = {"State", "Data", "Extension", "Arc", "Pool", "PgPool", "SqlitePool", "MySqlPool",
                     "DatabaseConnection", "HttpRequest", "Config", "Settings", "Ctx", "AppState"}
AUTH_TYPES = re.compile(r"(Admin|Auth|Claims|Session|CurrentUser|LoggedIn|Jwt|Identity|Guard|Principal|"
                        r"Authenticated|RequireRole|Token|^User$|ApiKey)")
HTTP_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH", "head": "HEAD",
              "options": "OPTIONS", "any": "ANY", "route": "ANY"}
TRANSPARENT = {"unwrap", "expect", "unwrap_or_default", "unwrap_or_else", "cloned", "clone", "to_owned", "as_str",
               "as_ref", "as_deref", "into", "into_inner", "borrow", "ok", "ok_or", "ok_or_else", "copied", "to_vec",
               "as_bytes", "into_bytes", "into_string", "as_slice", "deref", "map_err", "context", "with_context",
               "into_owned", "as_path", "to_path_buf", "display", "to_str", "to_string_lossy", "lock", "read",
               "write", "boxed", "into_response"}
CMD_METHODS = {"arg", "args", "env", "envs", "env_clear", "env_remove", "current_dir", "stdin", "stdout", "stderr",
               "output", "spawn", "status", "kill_on_drop", "uid", "gid", "creation_flags", "process_group"}
IGNORED_MACROS = {"println", "print", "eprintln", "eprint", "dbg", "debug", "info", "warn", "error", "trace",
                  "log", "tracing", "debug_assert", "debug_assert_eq", "debug_assert_ne", "todo", "unimplemented",
                  "include_str", "include_bytes", "env", "concat", "stringify", "matches", "cfg", "compile_error",
                  "event", "span"}


def available():
    return _RS is not None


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


def _fmt(fmt, args, L, names):
    """format!("a {} {x} {0:?}", ..) -> concatenation. names: {name: expr} of named arguments."""
    parts, ai, pos = [], 0, 0
    for m in re.finditer(r"\{\{|\}\}|\{([^{}]*)\}", fmt):
        if m.start() > pos:
            parts.append(ir.Const(L, fmt[pos:m.start()]))
        tok = m.group(0)
        if tok in ("{{", "}}"):
            parts.append(ir.Const(L, tok[0]))
        else:
            spec = m.group(1).split(":")[0].strip()
            if spec == "":
                parts.append(args[ai] if ai < len(args) else ir.Call(L, "__opaque__", []))
                ai += 1
            elif spec.isdigit():
                k = int(spec)
                parts.append(args[k] if k < len(args) else ir.Call(L, "__opaque__", []))
            else:
                parts.append(names.get(spec, ir.Name(L, spec)))      # inline captured identifier
        pos = m.end()
    if pos < len(fmt):
        parts.append(ir.Const(L, fmt[pos:]))
    if not parts:
        return ir.Const(L, "")
    return parts[0] if len(parts) == 1 else ir.StrConcat(L, parts)


class Unsupported(Exception):
    pass


class Lower:
    def __init__(self, mod, path, rel):
        self.mod, self.path, self.rel, self.tmp = mod, path, rel, 0
        self._macro_cache = {}
        self.refs, self.cmds, self.loops = {}, {}, []

    def warn(self, n, what):
        self.mod.warnings.append((self.path, _line(n), what))

    def fresh(self, p="__t"):
        self.tmp += 1
        return f"{p}{self.tmp}"

    # ------------------------------------------------------------------ literals
    def string(self, n):
        if n.type == "raw_string_literal":
            s = _t(n)
            m = re.match(r'^r(#*)"(.*)"\1$', s, re.S)
            return m.group(2) if m else s
        out = []
        esc = {"\\n": "\n", "\\t": "\t", "\\\"": "\"", "\\\\": "\\", "\\'": "'", "\\r": "\r", "\\0": "\0"}
        for c in n.named_children:
            if c.type == "string_content":
                out.append(_t(c))
            elif c.type == "escape_sequence":
                out.append(esc.get(_t(c), _t(c)[-1:]))
        return "".join(out)

    def const_str(self, n):
        if n is not None and n.type in ("string_literal", "raw_string_literal"):
            return self.string(n)
        if n is not None and n.type == "reference_expression":
            return self.const_str(_f(n, "value"))
        return None

    # ------------------------------------------------------------------ names
    def dotted(self, n):
        if n is None:
            return None
        t = n.type
        if t in ("identifier", "field_identifier", "type_identifier", "primitive_type"):
            return _t(n)
        if t == "self":
            return "self"
        if t == "scoped_identifier" or t == "scoped_type_identifier":
            path, name = _f(n, "path"), _f(n, "name")
            b = self.dotted(path) if path is not None else None
            nm = _t(name)
            if path is not None and b is None:
                b = _t(path).replace("::", ".").split("<")[0]
            return f"{b}.{nm}" if b else nm
        if t == "field_expression":
            b = self.dotted(_f(n, "value"))
            if b is None:
                v = _f(n, "value")
                if v is not None and v.type in ("reference_expression", "try_expression", "await_expression",
                                                "parenthesized_expression"):
                    inner = _f(v, "value") or (v.named_children[0] if v.named_children else None)
                    b = self.dotted(inner)
            return f"{b}.{_t(_f(n, 'field'))}" if b else None
        if t == "generic_function":
            return self.dotted(_f(n, "function"))
        if t == "generic_type":
            return self.dotted(_f(n, "type"))
        if t in ("reference_expression", "parenthesized_expression"):
            inner = _f(n, "value") or (n.named_children[0] if n.named_children else None)
            return self.dotted(inner)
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

    def args(self, an):
        return [self.expr(a) for a in (an.named_children if an is not None else [])
                if a.type not in ("line_comment", "block_comment", "attribute_item")]

    def _expr(self, n):
        L, t = _line(n), n.type
        if t == "integer_literal":
            s = re.sub(r"(i8|i16|i32|i64|i128|isize|u8|u16|u32|u64|u128|usize)$", "", _t(n).replace("_", ""))
            try:
                return ir.Const(L, int(s, 0))
            except ValueError:
                return ir.Const(L, 0)
        if t == "float_literal":
            try:
                return ir.Const(L, int(float(re.sub(r"f(32|64)$", "", _t(n).replace("_", "")))))
            except ValueError:
                return ir.Const(L, 0)
        if t in ("string_literal", "raw_string_literal"):
            return ir.Const(L, self.string(n))
        if t == "char_literal":
            return ir.Const(L, _t(n).strip("'"))
        if t == "boolean_literal":
            return ir.Const(L, _t(n) == "true")
        if t == "unit_expression":
            return ir.Const(L, None)
        if t in ("identifier", "self"):
            s = _t(n)
            if s == "None":
                return ir.Const(L, None)
            return ir.Name(L, s)
        if t in ("scoped_identifier", "field_expression"):
            if t == "field_expression":
                fld = _t(_f(n, "field"))
                if fld.isdigit():                     # tuple field t.0
                    return ir.Index(L, self.expr(_f(n, "value")), ir.Const(L, int(fld)), "js")
            d = self.dotted(n)
            if d is not None:
                return ir.Name(L, d)
            return ir.Call(L, f"__attr__.{_t(_f(n, 'field'))}", [self.expr(_f(n, "value"))])
        if t in ("reference_expression", "try_expression", "await_expression", "parenthesized_expression"):
            inner = _f(n, "value") or (n.named_children[0] if n.named_children else None)
            return self.expr(inner)
        if t == "type_cast_expression":
            ty = _t(_f(n, "type"))
            v = self.expr(_f(n, "value"))
            return ir.Call(L, "int", [v]) if INT_TYPES.match(ty) else v
        if t == "unary_expression":
            op = _op(n)
            arg = n.named_children[0] if n.named_children else None
            if op == "!":
                return ir.UnOp(L, "not", self.expr(arg))
            if op == "-":
                return ir.UnOp(L, "neg", self.expr(arg))
            return self.expr(arg)                       # *x deref
        if t == "binary_expression":
            op = _op(n)
            a, b = _f(n, "left"), _f(n, "right")
            if op in ("+", "-", "*", "/", "%"):
                return ir.BinOp(L, op, self.expr(a), self.expr(b))
            if op in ("==", "!=", "<", "<=", ">", ">="):
                return ir.Compare(L, op, self.expr(a), self.expr(b))
            if op == "&&":
                return ir.BoolOp(L, "and", [self.expr(a), self.expr(b)])
            if op == "||":
                return ir.BoolOp(L, "or", [self.expr(a), self.expr(b)])
            return ir.Call(L, f"__op__{op}", [self.expr(a), self.expr(b)])
        if t == "index_expression":
            kids = n.named_children
            base = self.expr(kids[0]) if kids else ir.Const(L, None)
            if len(kids) > 1 and kids[1].type == "range_expression":
                return base                            # slicing: s[a..b]
            idx = self.expr(kids[1]) if len(kids) > 1 else ir.Const(L, 0)
            return ir.Index(L, base, idx, "managed")
        if t in ("tuple_expression",):
            return ir.ListLit(L, [self.expr(c) for c in n.named_children if not c.type.endswith("comment")])
        if t == "array_expression":
            kids = [c for c in n.named_children if not c.type.endswith("comment")]
            if _f(n, "length") is not None:            # [x; n]
                return ir.ListRepeat(L, self.expr(kids[0]), self.expr(_f(n, "length")))
            return ir.ListLit(L, [self.expr(c) for c in kids])
        if t == "struct_expression":
            body = _f(n, "body")
            vals = []
            for fi in body.named_children if body is not None else []:
                if fi.type == "field_initializer":
                    vals.append(self.expr(_f(fi, "value")))
                elif fi.type == "shorthand_field_initializer" and fi.named_children:
                    vals.append(self.expr(fi.named_children[0]))
                elif fi.type == "base_field_initializer" and fi.named_children:
                    vals.append(self.expr(fi.named_children[0]))
            return ir.Call(L, "__obj__", vals)
        if t == "range_expression":
            return ir.Call(L, "__opaque__", [])
        if t == "closure_expression":
            key = f"<closure>@{self.rel}:{L}.{n.start_point[1]}"
            if key not in self.mod.functions:
                ps = []
                for p in (_f(n, "parameters").named_children if _f(n, "parameters") is not None else []):
                    p = _f(p, "pattern") if p.type == "parameter" else p
                    while p is not None and p.type != "identifier" and p.named_children:
                        p = p.named_children[-1]
                    ps.append(ir.Param(_t(p) if p is not None else self.fresh("__p"), "unknown"))
                body = _f(n, "body")
                stmts = self.block(body, implicit_return=True) if body is not None and body.type == "block" else \
                    [ir.Return(L, self.expr(body))]
                fn = ir.Function(key, ps, stmts, L, None, file=self.path, qualname=key)
                fn.nested = True
                self.mod.functions[key] = fn
            return ir.Name(L, f"__fnref__:{key}")
        if t == "if_expression":
            cond = self.condition(_f(n, "condition"))
            a = self.value_of(_f(n, "consequence"))
            alt = _f(n, "alternative")
            b = self.value_of(alt.named_children[0] if alt is not None and alt.named_children else None)
            return ir.CondExpr(L, cond, a, b)
        if t == "match_expression":
            return self.match_value(n)
        if t in ("block", "unsafe_block", "async_block", "const_block"):
            return self.value_of(n)
        if t == "macro_invocation":
            return self.macro(n)
        if t == "call_expression":
            return self.call(n, L)
        if t in ("return_expression", "break_expression", "continue_expression", "yield_expression"):
            return ir.Call(L, "__opaque__", [])
        if t == "loop_expression":                              # let x = loop { ... break v; };
            tmp = ir.Name(L, self.fresh("__loop"))
            self.loops.append(tmp)
            body = self.block(_f(n, "body"))
            self.loops.pop()
            return ir.Do(L, [ir.While(L, ir.Const(L, True), body)], tmp)
        if t in ("while_expression", "for_expression"):
            return ir.Do(L, self.stmt(n), ir.Const(L, None))
        if t in ("assignment_expression", "compound_assignment_expr"):
            return ir.Do(L, self.stmt(n), ir.Const(L, None))
        if t in ("generic_function",):
            d = self.dotted(n)
            return ir.Name(L, d) if d else ir.Call(L, "__opaque__", [])
        raise Unsupported(t)

    def value_of(self, n):
        if n is None:
            return ir.Const(0, None)
        if n.type in ("block", "unsafe_block", "async_block", "else_clause"):
            kids = [c for c in n.named_children if not c.type.endswith("comment")]
            if not kids:
                return ir.Const(_line(n), None)
            last = kids[-1]
            if last.type == "expression_statement":
                return ir.Do(_line(n), [s for c in kids for s in self.stmt(c)], ir.Const(_line(n), None))
            pre = [s for c in kids[:-1] for s in self.stmt(c)]
            return ir.Do(_line(n), pre, self.value_of(last)) if pre else self.value_of(last)
        return self.expr(n)

    def condition(self, c):
        if c is None:
            return ir.Const(0, True)
        if c.type == "let_condition":                      # if let Some(x) = f(): x is bound, the test is unknown
            L = _line(c)
            return ir.Do(L, self.bind(_f(c, "pattern"), self.expr(_f(c, "value")), L), ir.Call(L, "__choice__", []))
        if c.type == "let_chain":
            return ir.BoolOp(_line(c), "and", [self.condition(k) for k in c.named_children])
        return self.expr(c)

    def match_value(self, n):
        L = _line(n)
        v = self.expr(_f(n, "value"))
        body = _f(n, "body")
        arms = [a for a in (body.named_children if body is not None else []) if a.type == "match_arm"]
        out = ir.Const(L, None)
        for arm in reversed(arms):
            cond = self.arm_cond(v, _f(arm, "pattern"), L)
            names = self.arm_bind(_f(arm, "pattern"), v, L)
            val = self.value_of(_f(arm, "value"))
            if names:
                val = ir.Do(L, names, val)
            out = val if cond is None else ir.CondExpr(L, cond, val, out)
        return out

    def arm_bind(self, pat, v, L):
        """Names bound by a match arm: Some(x) => ..., E::A(s) => ..., n => ..."""
        p = pat.named_children[0] if pat is not None and pat.type == "match_pattern" and pat.named_children else pat
        if p is None or p.type.endswith("_literal") or p.type in ("scoped_identifier", "or_pattern", "range_pattern") \
                or _t(p) in ("_", "None"):
            return []
        return [s for s in self.bind(p, v, L) if isinstance(s, ir.Assign)]

    def arm_cond(self, v, pat, L):
        """None = always matches (wildcard / binding)."""
        if pat is None:
            return None
        p = pat.named_children[0] if pat.type == "match_pattern" and pat.named_children else pat
        if pat.type == "match_pattern" and not pat.named_children:
            return None                                # `_`
        guard = _f(pat, "condition")
        if p.type in ("integer_literal", "string_literal", "boolean_literal", "char_literal"):
            c = ir.Compare(L, "==", v, self.expr(p))
        elif p.type == "or_pattern":
            c = ir.BoolOp(L, "or", [ir.Compare(L, "==", v, self.expr(x)) for x in p.named_children
                                    if x.type in ("integer_literal", "string_literal", "boolean_literal")]
                          or [ir.Call(L, "__opaque__", [])])
        elif p.type == "identifier" and _t(p) == "_":
            c = None
        elif p.type == "identifier":
            c = None
        else:
            c = ir.Call(L, "__opaque__", [])
        if guard is not None:
            g = self.expr(guard)
            c = g if c is None else ir.BoolOp(L, "and", [c, g])
        return c

    def macro_args(self, n):
        """Arguments of a macro, re-parsed as the arguments of a call."""
        tt = next((c for c in n.named_children if c.type == "token_tree"), None)
        if tt is None:
            return []
        key = (tt.start_byte, tt.end_byte)
        if key in self._macro_cache:
            return self._macro_cache[key]
        text = _t(tt)
        if text[:1] in "[{":
            text = "(" + text[1:-1] + ")"
        src = ("fn __bel() { __m" + text + "; }").encode("utf-8")
        tree = Parser(_RS).parse(src)
        call = None
        stack = [tree.root_node]
        while stack:
            x = stack.pop()
            if x.type == "call_expression" and _t(_f(x, "function")) == "__m":
                call = x
                break
            stack.extend(reversed(x.named_children))
        args = []
        if call is not None:
            an = _f(call, "arguments")
            offset = _line(n) - 1
            for a in an.named_children if an is not None else []:
                if a.type.endswith("comment"):
                    continue
                args.append(a)
            # expressions keep the macro's line: wrap the lowering so lines point at the macro
            low_args = []
            for a in args:
                e = self.expr(a)
                _relabel(e, _line(n))
                low_args.append((a, e))
            self._macro_cache[key] = low_args
            return low_args
        self._macro_cache[key] = []
        return []

    def macro(self, n):
        L = _line(n)
        name = _t(_f(n, "macro")).split("::")[-1]
        if name in ("format", "format_args", "write", "writeln", "concat"):
            items = self.macro_args(n)
            if name in ("write", "writeln") and items:
                items = items[1:]
            if not items:
                return ir.Const(L, "")
            fmt_node, fmt_e = items[0]
            fmt = self.const_str(fmt_node)
            if fmt is None:
                return ir.Call(L, "__opaque__", [e for _, e in items])
            pos, named = [], {}
            for node, e in items[1:]:
                if node.type == "assignment_expression":
                    named[_t(_f(node, "left"))] = self.expr(_f(node, "right"))
                else:
                    pos.append(e)
            v = _fmt(fmt, pos, L, named)
            return v if name != "writeln" else ir.StrConcat(L, [v, ir.Const(L, "\n")])
        if name in ("vec",):
            tt = next((c for c in n.named_children if c.type == "token_tree"), None)
            text = _t(tt)
            m = re.match(r"^\[(.*);(.*)\]$", text, re.S)
            if m:
                src = ("fn __bel() { let __v = [" + m.group(1) + ";" + m.group(2) + "]; }").encode()
                tree = Parser(_RS).parse(src)
                arr = _find(tree.root_node, "array_expression")
                if arr is not None and _f(arr, "length") is not None:
                    kids = [c for c in arr.named_children]
                    e = ir.ListRepeat(L, self.expr(kids[0]), self.expr(_f(arr, "length")))
                    _relabel(e, L)
                    return e
            return ir.ListLit(L, [e for _, e in self.macro_args(n)])
        if name in ("query", "query_as", "query_scalar", "query_file", "query_as_unchecked", "query_unchecked"):
            return ir.Call(L, "__opaque__", [e for _, e in self.macro_args(n)[1:]])   # sqlx compile-time checked
        if name in ("json",):
            return ir.Call(L, "__obj__", [])
        if name in ("html",):
            return ir.Call(L, "__opaque__", [])
        return ir.Call(L, "__opaque__", [])

    def call(self, n, L):
        fn = _f(n, "function")
        an = _f(n, "arguments")
        args = self.args(an)
        if fn is not None and fn.type == "generic_function":
            gfn = _f(fn, "function")
            if gfn is not None and gfn.type == "field_expression" and _t(_f(gfn, "field")) == "parse":
                return ir.Call(L, "int", [self.expr(_f(gfn, "value"))])
            fn = gfn
        if fn is not None and fn.type == "field_expression":
            recv = _f(fn, "value")
            meth = _t(_f(fn, "field"))
            if meth in ("output", "spawn", "status") and self.dotted(recv) in self.cmds:
                return ir.Call(L, "process.Command", list(self.cmds[self.dotted(recv)]))
            if meth in ("read_line", "read_to_string", "read_to_end", "read_until") and an is not None and an.named_children \
                    and an.named_children[-1].type == "reference_expression":
                tgt = self.target(_f(an.named_children[-1], "value"))
                if tgt is not None:                              # r.read_line(&mut x): x receives what r holds
                    src = ir.Call(L, "io.stdin.read_line", []) if "stdin" in _t(recv) else ir.Call(L, "__opaque__", [self.expr(recv)])
                    return ir.Do(L, [ir.Assign(L, tgt, src)], ir.Call(L, "__opaque__", []))
            if meth in CMD_METHODS:
                chain = self.command_chain(n)
                if chain is not None:
                    return chain
            if meth in TRANSPARENT and not args:
                return self.expr(recv)
            if meth in ("unwrap_or", "or", "unwrap_or_else", "or_else") and args:
                return ir.CondExpr(L, ir.Call(L, "__opaque__", []), self.expr(recv), args[0])
            if meth in ("to_string", "to_owned") and not args:
                return ir.Call(L, "str", [self.expr(recv)])
            if meth == "parse" and not args:
                return ir.Call(L, "int", [self.expr(recv)])
            if meth == "get" and len(args) == 1 and isinstance(args[0], ir.Const) and isinstance(args[0].value, str):
                return ir.Index(L, self.expr(recv), args[0], "js")       # map.get("key"): a keyed read
            if meth in ("len", "count") and not args:
                return ir.Call(L, "len", [self.expr(recv)])
            if meth in ("join",) and recv is not None and self.dotted(recv) is None:
                return ir.Call(L, "__method__.join", [self.expr(recv)] + args)
            if meth in ("map", "and_then", "filter", "for_each", "iter", "into_iter", "collect", "unwrap_or_default"):
                if not args or meth in ("iter", "into_iter", "collect"):
                    return self.expr(recv)
        name = self.dotted(fn)
        if name and (args or "." in name) and name.split(".")[-1] in HTTP_VERBS and (name in HTTP_VERBS or name.startswith(
                ("axum.routing.", "routing.", "web.", "actix_web.web."))) \
                and all(isinstance(a, ir.Name) for a in args):
            return ir.Call(L, "__opaque__", [])            # router helper get(handler) / web::delete(): no effect
        if name in ("Ok", "Some", "Box.new", "Rc.new", "Arc.new", "Cow.from", "String.from", "PathBuf.from",
                    "Path.new", "std.path.Path.new", "std.path.PathBuf.from", "Json", "Cow.Owned", "Cow.Borrowed",
                    "Mutex.new", "RwLock.new", "RefCell.new", "Cell.new", "std.borrow.Cow.from") and args:
            return args[0] if name not in ("Json",) else ir.Call(L, "__obj__", args)
        if name in ("Err",):
            return ir.Call(L, "__opaque__", args)
        if name in ("String.new", "String.with_capacity", "String.default"):
            return ir.Const(L, "")
        if name in ("Vec.new", "HashMap.new", "Vec.with_capacity", "BTreeMap.new", "HashSet.new"):
            return ir.Call(L, "__obj__", []) if "Map" in name or "Set" in name else ir.ListLit(L, [])
        if name is not None:
            return ir.Call(L, name, args)
        if fn is not None and fn.type == "field_expression":
            return ir.Call(L, f"__method__.{_t(_f(fn, 'field'))}", [self.expr(_f(fn, "value"))] + args)
        return ir.Call(L, "__opaque__", ([self.expr(fn)] if fn is not None else []) + args)

    def command_chain(self, n):
        """Command::new(p).arg(a).args([b, c]).output() -> process.Command(p, a, b, c)"""
        steps = []
        x = n
        while x is not None and x.type == "call_expression":
            fn = _f(x, "function")
            if fn is not None and fn.type == "field_expression":
                steps.append((_t(_f(fn, "field")), _f(x, "arguments")))
                x = _f(fn, "value")
                while x is not None and x.type in ("reference_expression", "try_expression", "await_expression",
                                                   "parenthesized_expression"):
                    x = _f(x, "value") or (x.named_children[0] if x.named_children else None)
                continue
            name = self.dotted(fn) or ""
            if name.endswith("Command.new") and all(s[0] in CMD_METHODS for s in steps):
                L = _line(n)
                out = self.args(_f(x, "arguments"))[:1]
                for meth, an in reversed(steps):
                    a = self.args(an)
                    if meth == "arg" and a:
                        out.append(a[0])
                    elif meth == "args" and a:
                        if isinstance(a[0], ir.ListLit):
                            out += a[0].elems
                        else:
                            out.append(ir.Call(L, "__opaque__", a))
                return ir.Call(L, "process.Command", out)
            return None
        return None

    # ------------------------------------------------------------------ statements
    def block(self, n, implicit_return=False):
        if n is None:
            return []
        if n.type in ("block", "unsafe_block", "async_block", "else_clause", "declaration_list"):
            kids = [c for c in n.named_children if not c.type.endswith("comment") and c.type != "attribute_item"]
            out = []
            for i, c in enumerate(kids):
                if implicit_return and i == len(kids) - 1 and c.type not in (
                        "expression_statement", "let_declaration", "empty_statement", "macro_invocation",
                        "function_item", "use_declaration", "struct_item", "enum_item", "impl_item", "const_item",
                        "static_item", "return_expression"):
                    if c.type in ("if_expression", "match_expression"):
                        out += self.stmt(c, tail=True)
                    else:
                        out.append(ir.Return(_line(c), self.expr(c)))
                    continue
                if implicit_return and i == len(kids) - 1 and c.type == "macro_invocation":
                    v = self.macro_stmt(c)
                    out += v
                    continue
                out += self.stmt(c, tail=False)
            return out
        return self.stmt(n)

    def stmt(self, n, tail=False):
        try:
            return self._stmt(n, tail)
        except Unsupported as e:
            self.warn(n, f"unsupported statement: {e}")
            return [ir.ExprStmt(_line(n), ir.Call(_line(n), "__unknown_stmt__", self._operands(n)))]
        except RecursionError:
            return []

    def target(self, n):
        if n is None:
            return None
        if n.type == "identifier":
            return ir.Name(_line(n), _t(n))
        d = self.dotted(n)
        if d is not None:
            return ir.Name(_line(n), d)
        if n.type == "index_expression":
            e = self.expr(n)
            return e if isinstance(e, ir.Index) else None
        if n.type == "unary_expression" and n.named_children:
            return self.target(n.named_children[0])
        return None

    def bind(self, pat, value, L):
        """let pattern = value"""
        if pat is None:
            return [ir.ExprStmt(L, value)]
        t = pat.type
        if t == "identifier":
            if isinstance(value, ir.Call) and value.func.endswith("Command.new"):         # let mut c = Command::new(p);
                tmp = ir.Name(L, self.fresh("__cmd"))
                self.cmds[_t(pat)] = [tmp]
                return [ir.Assign(L, tmp, value.args[0] if value.args else ir.Const(L, ""))]
            return [ir.Assign(L, ir.Name(L, _t(pat)), value)]
        if t in ("mut_pattern", "ref_pattern", "reference_pattern"):
            inner = next((c for c in pat.named_children if c.type != "mutable_specifier"), None)
            return self.bind(inner, value, L)
        if t == "tuple_struct_pattern":
            kids = [c for c in pat.named_children if c.id != (_f(pat, "type").id if _f(pat, "type") else -1)]
            if len(kids) == 1:
                return self.bind(kids[0], value, L)
            tmp = self.fresh()
            out = [ir.Assign(L, ir.Name(L, tmp), value)]
            for i, k in enumerate(kids):
                out += self.bind(k, ir.Index(L, ir.Name(L, tmp), ir.Const(L, i), "js"), L)
            return out
        if t in ("tuple_pattern", "slice_pattern"):
            tmp = self.fresh()
            out = [ir.Assign(L, ir.Name(L, tmp), value)]
            for i, k in enumerate(pat.named_children):
                out += self.bind(k, ir.Index(L, ir.Name(L, tmp), ir.Const(L, i), "js"), L)
            return out
        if t == "struct_pattern":
            tmp = self.fresh()
            out = [ir.Assign(L, ir.Name(L, tmp), value)]
            for fp in pat.named_children:
                if fp.type == "field_pattern":
                    nm = _f(fp, "name")
                    sub = _f(fp, "pattern")
                    fname = _t(nm)
                    out += self.bind(sub, ir.Name(L, f"{tmp}.{fname}"), L) if sub is not None else \
                        [ir.Assign(L, ir.Name(L, fname), ir.Name(L, f"{tmp}.{fname}"))]
            return out
        return [ir.ExprStmt(L, value)]

    def macro_stmt(self, n):
        L = _line(n)
        name = _t(_f(n, "macro")).split("::")[-1]
        if name in ("panic", "unreachable", "bail"):
            return [ir.Raise(L)]
        if name in ("assert", "ensure", "assert_eq", "assert_ne"):
            items = self.macro_args(n)
            if not items:
                return []
            if name in ("assert_eq", "assert_ne") and len(items) >= 2:
                cond = ir.Compare(L, "==" if name == "assert_eq" else "!=", items[0][1], items[1][1])
            else:
                cond = items[0][1]
            return [ir.If(L, ir.UnOp(L, "not", cond), [ir.Raise(L)], [])]
        if name in IGNORED_MACROS:
            return []
        return [ir.ExprStmt(L, self.macro(n))]

    def _stmt(self, n, tail=False):
        L, t = _line(n), n.type
        if t.endswith("comment") or t in ("use_declaration", "struct_item", "enum_item", "type_item", "trait_item",
                                          "impl_item", "function_item", "mod_item", "const_item", "static_item",
                                          "attribute_item", "inner_attribute_item", "empty_statement",
                                          "extern_crate_declaration", "macro_definition", "union_item"):
            return []
        if t == "expression_statement":
            inner = n.named_children[0] if n.named_children else None
            return self.stmt(inner) if inner is not None else []
        if t == "let_declaration":
            val = _f(n, "value")
            if val is None:
                return []
            if val.type == "reference_expression" and any(c.type == "mutable_specifier" for c in val.named_children) \
                    and _f(n, "pattern").type == "identifier" and self.dotted(_f(val, "value")):
                self.refs[_t(_f(n, "pattern"))] = self.dotted(_f(val, "value"))            # let y = &mut x;
            out = self.bind(_f(n, "pattern"), self.expr(val), L)
            alt = _f(n, "alternative")
            if alt is not None:
                pass                                        # let-else: the else branch diverges
            return out
        if t == "assignment_expression":
            tgt = self.target(_f(n, "left"))
            val = self.expr(_f(n, "right"))
            return [ir.Assign(L, tgt, val)] + self.through(tgt, L) if tgt is not None else [ir.ExprStmt(L, val)]
        if t == "compound_assignment_expr":
            left = _f(n, "left")
            op = _op(n)
            tgt = self.target(left)
            val = self.expr(_f(n, "right"))
            if tgt is None:
                return [ir.ExprStmt(L, val)]
            return [ir.Assign(L, tgt, ir.BinOp(L, op[0], self.expr(left), val) if op[:1] in "+-*/%" else val)] + \
                self.through(tgt, L)
        if t == "if_expression":
            cnode = _f(n, "condition")
            cond = self.condition(cnode)
            then = self.block(_f(n, "consequence"), implicit_return=tail)
            alt = _f(n, "alternative")
            orelse = []
            if alt is not None:
                inner = alt.named_children[0] if alt.named_children else None
                orelse = self.stmt(inner, tail) if inner is not None and inner.type == "if_expression" else \
                    self.block(inner, implicit_return=tail)
            return [ir.If(L, cond, then, orelse)]
        if t == "match_expression":
            v = self.expr(_f(n, "value"))
            body = _f(n, "body")
            arms = [a for a in (body.named_children if body is not None else []) if a.type == "match_arm"]
            out = []
            for arm in reversed(arms):
                cond = self.arm_cond(v, _f(arm, "pattern"), L)
                names = self.arm_bind(_f(arm, "pattern"), v, L)
                val = _f(arm, "value")
                if val is not None and val.type == "block":
                    stmts = self.block(val, implicit_return=tail)
                elif tail and val is not None and val.type not in ("return_expression", "macro_invocation"):
                    stmts = [ir.Return(_line(val), self.expr(val))]
                else:
                    stmts = self.stmt(val) if val is not None else []
                stmts = names + stmts
                out = stmts if cond is None else [ir.If(L, cond, stmts, out)]
            return out
        if t == "for_expression":
            pat, coll, body = _f(n, "pattern"), _f(n, "value"), _f(n, "body")
            if coll is not None and coll.type == "range_expression" and len(coll.named_children) == 2 \
                    and pat is not None and pat.type == "identifier":
                lo, hi = coll.named_children
                i = _t(pat)
                incl = "..=" in _t(coll)
                stmts = self.block(body) + [ir.Assign(L, ir.Name(L, i), ir.BinOp(L, "+", ir.Name(L, i), ir.Const(L, 1)))]
                return [ir.Assign(L, ir.Name(L, i), self.expr(lo)),
                        ir.While(L, ir.Compare(L, "<=" if incl else "<", ir.Name(L, i), self.expr(hi)), stmts)]
            seq, idx = self.fresh("__seq"), self.fresh("__it")
            pre = self.bind(pat, ir.Index(L, ir.Name(L, seq), ir.Name(L, idx), "js"), L)
            stmts = pre + self.block(body) + [ir.Assign(L, ir.Name(L, idx), ir.BinOp(L, "+", ir.Name(L, idx), ir.Const(L, 1)))]
            return [ir.Assign(L, ir.Name(L, seq), self.expr(coll)), ir.Assign(L, ir.Name(L, idx), ir.Const(L, 0)),
                    ir.While(L, ir.Compare(L, "<", ir.Name(L, idx), ir.Call(L, "len", [ir.Name(L, seq)])), stmts)]
        if t == "while_expression":
            cnode = _f(n, "condition")
            return [ir.While(L, self.condition(cnode), self.block(_f(n, "body")))]
        if t == "loop_expression":
            return [ir.While(L, ir.Const(L, True), self.block(_f(n, "body")))]
        if t == "return_expression":
            kids = n.named_children
            return [ir.Return(L, self.expr(kids[0]) if kids else None)]
        if t == "break_expression":
            v = next((c for c in n.named_children if c.type != "label"), None)
            return ([ir.Assign(L, self.loops[-1], self.expr(v))] if v is not None and self.loops else []) + [ir.Break(L)]
        if t == "continue_expression":
            return [ir.Continue(L)]
        if t in ("block", "unsafe_block", "async_block"):
            return self.block(n, implicit_return=tail)
        if t == "macro_invocation":
            return self.macro_stmt(n)
        if t == "try_expression":
            return self.stmt(n.named_children[0]) if n.named_children else []
        if t == "call_expression":
            fn, an = _f(n, "function"), _f(n, "arguments")
            kids = [a for a in (an.named_children if an is not None else []) if not a.type.endswith("comment")]
            if fn is not None and fn.type == "field_expression" and self.dotted(_f(fn, "value")) in self.cmds:
                return self.command_step(self.dotted(_f(fn, "value")), n, L)
            name = self.dotted(fn) or ""
            if name.endswith("mem.swap") and len(kids) == 2:
                a, b = self.target(kids[0]), self.target(kids[1])
                if a is not None and b is not None:
                    tmp = ir.Name(L, self.fresh("__rhs"))
                    return [ir.Assign(L, tmp, a), ir.Assign(L, a, b), ir.Assign(L, b, tmp)]
            recv = self.dotted(_f(fn, "value")) if fn is not None and fn.type == "field_expression" else None
            return [ir.ExprStmt(L, self.expr(n))] + (self.through(ir.Name(L, recv), L) if recv else [])
        return [ir.ExprStmt(L, self.expr(n))]

    def through(self, tgt, L):
        """A write through y, where let y = &mut x, also changes x."""
        x = self.refs.get(tgt.id) if isinstance(tgt, ir.Name) else None
        return [ir.Assign(L, ir.Name(L, x), tgt)] if x else []

    def command_step(self, var, n, L):
        """c.arg(x); c.args([..]); c.output() on a Command kept in a variable: folded into process.Command(...)"""
        steps, x = [], n
        while x is not None and x.type == "call_expression":
            fn = _f(x, "function")
            if fn is None or fn.type != "field_expression":
                break
            steps.append((_t(_f(fn, "field")), _f(x, "arguments")))
            x = _f(fn, "value")
        out = []
        for meth, an in reversed(steps):
            a = self.args(an)
            if meth in ("arg", "args") and a:
                for v in (a[0].elems if isinstance(a[0], ir.ListLit) else a[:1]):
                    tmp = ir.Name(L, self.fresh("__cmd"))
                    out.append(ir.Assign(L, tmp, v))
                    self.cmds[var] = self.cmds[var] + [tmp]
            elif meth in ("output", "spawn", "status"):
                out.append(ir.ExprStmt(L, ir.Call(L, "process.Command", list(self.cmds[var]))))
        return out

    # ------------------------------------------------------------------ functions
    def params(self, fn, route):
        ps, decos, pre = [], [], []
        pl = _f(fn, "parameters")
        for p in pl.named_children if pl is not None else []:
            if p.type != "parameter":
                continue
            pat, ty = _f(p, "pattern"), _f(p, "type")
            tyt = re.sub(r"\s+", "", _t(ty))
            base = re.sub(r"^&(mut)?|^mut", "", tyt)
            outer = base.split("<")[0].split("::")[-1]
            inner = base[len(base.split("<")[0]) + 1:-1] if "<" in base else ""
            names = []
            if pat is not None and pat.type == "identifier":
                names = [_t(pat)]
            elif pat is not None and pat.type == "tuple_struct_pattern":
                sub = [c for c in pat.named_children if c.id != (_f(pat, "type").id if _f(pat, "type") else -1)]
                if len(sub) == 1 and sub[0].type == "identifier":
                    names = [_t(sub[0])]
                elif len(sub) == 1 and sub[0].type in ("tuple_pattern",):
                    names = [_t(c) for c in sub[0].named_children if c.type == "identifier"]
                elif len(sub) == 1 and sub[0].type in ("mut_pattern",):
                    names = [_t(c) for c in sub[0].named_children if c.type == "identifier"]
            elif pat is not None and pat.type in ("mut_pattern",):
                names = [_t(c) for c in pat.named_children if c.type == "identifier"]
            if not names:
                names = [self.fresh("__p")]
            if route:
                if outer in SERVER_EXTRACTORS:
                    kinds = ["state"] * len(names)
                elif outer in ATTACKER_EXTRACTORS or outer in ("web",):
                    if inner.startswith("("):
                        itys = [x for x in inner[1:-1].split(",") if x]
                    else:
                        itys = [inner] * len(names)
                    kinds = []
                    for k, nm in enumerate(names):
                        ity = itys[k] if k < len(itys) else ""
                        kinds.append("int" if INT_TYPES.match(ity) else "str" if STR_TYPES.match(ity) or ity == "String"
                                     else "unknown")
                        if UNSIGNED.match(ity):
                            pre.append(nm)
                    if outer in ("Bytes", "String") and not inner:
                        kinds = ["str"] * len(names)
                elif INT_TYPES.match(base):
                    kinds = ["int"] * len(names)
                    if UNSIGNED.match(base):
                        pre += names
                elif STR_TYPES.match(tyt) or base == "String":
                    kinds = ["str"] * len(names)
                elif AUTH_TYPES.search(outer) and not outer.startswith(("Maybe", "Optional", "Option")):
                    kinds = ["state"] * len(names)
                    decos.append(f"require_auth:{outer}")
                else:
                    kinds = ["state"] * len(names)
            else:
                if INT_TYPES.match(base):
                    kinds = ["int"] * len(names)
                    if UNSIGNED.match(base):
                        pre += names
                elif STR_TYPES.match(tyt) or base == "String":
                    kinds = ["str"] * len(names)
                else:
                    kinds = ["unknown"] * len(names)
            for nm, k in zip(names, kinds):
                ps.append(ir.Param(nm, k))
                ps[-1].byref = tyt.startswith("&mut") and not route
        return ps, decos, pre

    def function(self, node, name, cls=None, decorators=(), qual=None, route=False):
        ps, extra, unsigned = self.params(node, route)
        L = _line(node)
        self.refs, self.cmds, self.loops = {}, {}, []
        guard = [ir.If(L, ir.Compare(L, "<", ir.Name(L, u), ir.Const(L, 0)), [ir.Return(L, None)], [])
                 for u in unsigned]                       # unsigned values are never negative
        body = self.block(_f(node, "body"), implicit_return=True)
        return ir.Function(name, ps, guard + body, L, cls, file=self.path,
                           decorators=list(decorators) + extra, qualname=qual or name)


def _relabel(e, line):
    """Expressions re-parsed from a macro get the macro's line."""
    stack = [e]
    while stack:
        x = stack.pop()
        if hasattr(x, "line"):
            x.line = line
        for v in getattr(x, "__dict__", {}).values():
            if isinstance(v, (ir.Expr,)):
                stack.append(v)
            elif isinstance(v, list):
                stack.extend(y for y in v if isinstance(y, ir.Expr))


def _find(n, typ):
    stack = [n]
    while stack:
        x = stack.pop()
        if x.type == typ:
            return x
        stack.extend(reversed(x.named_children))
    return None


def _attr_route(attrs):
    """#[get("/x")] / #[post("/x", data = "<f>")] / #[route("/x", method = "GET")] -> (verb, path)"""
    for a in attrs:
        m = re.match(r"^#\[\s*(?:actix_web::|rocket::)?(get|post|put|delete|patch|head|options|route)\s*\((.*)\)\s*\]$",
                     a, re.S)
        if m:
            p = re.search(r"\"([^\"]*)\"", m.group(2))
            verb = m.group(1).upper()
            if verb == "ROUTE":
                mm = re.search(r"method\s*=\s*\"(\w+)\"", m.group(2))
                verb = mm.group(1).upper() if mm else "ANY"
            return verb, p.group(1) if p else ""
    return None


def parse_rust_into(mod, path, root=""):
    if _RS is None:
        raise RuntimeError("Rust support needs tree-sitter-rust: pip install -r requirements.txt")
    src = open(path, "rb").read()
    tree = Parser(_RS).parse(src)
    mod.files[path] = src.decode("utf-8", "replace").splitlines()
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    low = Lower(mod, path, rel)
    reg = mod.__dict__.setdefault("_rs_reg", {"routes": {}, "fns": []})

    # ---- pass 1: router registrations
    def router_chain(call):
        """Walk a method chain Router::new().route(..).route_layer(..) from its innermost call outwards."""
        chain = []
        x = call
        while x is not None and x.type == "call_expression":
            fn = _f(x, "function")
            if fn is None or fn.type != "field_expression":
                break
            chain.append((_t(_f(fn, "field")), _f(x, "arguments")))
            x = _f(fn, "value")
        return list(reversed(chain))

    def handlers_in(n):
        """get(h).post(h2) / web::get().to(h) / axum::routing::get(h) -> [(verb, handler name)]"""
        out = []
        stack = [n]
        while stack:
            x = stack.pop()
            if x.type == "call_expression":
                fn = _f(x, "function")
                nm = (low.dotted(fn) or "") if fn is not None and fn.type != "field_expression" else \
                    _t(_f(fn, "field")) if fn is not None else ""
                verb = HTTP_VERBS.get(nm.split(".")[-1])
                args = [a for a in (_f(x, "arguments").named_children if _f(x, "arguments") is not None else [])]
                if nm.split(".")[-1] == "to" and args:
                    h = low.dotted(args[0])
                    if h:
                        out.append(("ANY", h.split(".")[-1]))
                elif verb and args and args[0].type in ("identifier", "scoped_identifier", "generic_function"):
                    h = low.dotted(args[0])
                    if h:
                        out.append((verb, h.split(".")[-1]))
            stack.extend(x.named_children)
        return out

    def scan_routers(n):
        if n.type == "call_expression":
            chain = router_chain(n)
            if any(m in ("route", "route_service", "service", "resource") for m, _ in chain):
                pending = []
                for meth, an in chain:
                    args = an.named_children if an is not None else []
                    if meth == "route" and len(args) >= 2:
                        p = low.const_str(args[0]) or ""
                        for verb, h in handlers_in(args[1]):
                            pending.append((h, f"{verb} {p}", []))
                    elif meth in ("route_layer", "layer", "wrap") and args:
                        txt = _t(args[0])
                        if re.search(r"(auth|admin|role|jwt|login|guard|permission|require|session)", txt, re.I):
                            tag = "require_auth:" + re.sub(r"\s+", " ", txt)[:80]
                            for item in pending:
                                item[2].append(tag)
                for h, label, decos in pending:
                    reg["routes"].setdefault(h, []).append((label, decos))
                return
        for c in n.named_children:
            scan_routers(c)

    scan_routers(tree.root_node)

    # ---- pass 2: functions
    def visit(container, cls=None, prefix=""):
        attrs = []
        for top in container.named_children:
            if top.type == "attribute_item":
                attrs.append(_t(top))
                continue
            if top.type in ("line_comment", "block_comment"):
                continue
            if any(re.match(r"^#\[\s*cfg\s*\(\s*test\s*\)\s*\]$", a) for a in attrs) or \
                    any(re.match(r"^#\[\s*(tokio::)?test", a) for a in attrs):
                attrs = []
                continue
            if top.type == "function_item":
                name = _t(_f(top, "name"))
                route = _attr_route(attrs)
                decos = [a.strip("#[]") for a in attrs if not a.startswith("#[derive")]
                if route is not None:
                    verb, rp = route
                    label = f"{verb} {rp}"
                    fn = low.function(top, name, cls, [f"route:{verb}"] + decos, f"{label} -> {name}", True)
                else:
                    fn = low.function(top, name, cls, decos, f"{prefix}{name}" if not cls else f"{cls}.{name}", False)
                    reg["fns"].append((fn, top, cls))
                if cls:
                    mod.classes.setdefault(cls, {})[name] = fn
                else:
                    key = name if name not in mod.functions else f"{name}@{rel}:{fn.line}"
                    mod.functions[key] = fn
            elif top.type == "impl_item":
                ty = _f(top, "type")
                cname = re.sub(r"<.*", "", _t(ty)).split("::")[-1] if ty is not None else "Impl"
                body = _f(top, "body")
                if body is not None:
                    visit(body, cname)
            elif top.type == "mod_item":
                body = _f(top, "body")
                if body is not None:
                    visit(body, None, prefix + _t(_f(top, "name")) + ".")
            elif top.type in ("const_item", "static_item"):
                v = _f(top, "value")
                s = low.const_str(v)
                if s is not None:
                    mod.constants.setdefault(path, {})[_t(_f(top, "name"))] = s
            attrs = []

    visit(tree.root_node)
    if tree.root_node.has_error:
        mod.warnings.append((path, 0, "syntax errors in the file: some parts were skipped"))


def finalize(mod):
    """Functions registered on a router (in any file) become entry points, with their extractors read as
    request data and the router's access-check layers as decorators."""
    reg = getattr(mod, "_rs_reg", None)
    if not reg:
        return
    for fn, node, cls in reg["fns"]:
        routes = reg["routes"].get(fn.name)
        if not routes or cls:
            continue
        label, decos = routes[0]
        low = Lower(mod, fn.file, os.path.basename(fn.file))
        verb = label.split(" ")[0]
        new = low.function(node, fn.name, None, [f"route:{verb}"] + list(dict.fromkeys(decos)),
                           f"{label} -> {fn.name}", True)
        fn.params, fn.body, fn.decorators, fn.qualname = new.params, new.body, new.decorators, new.qualname
