"""
Kotlin frontend (tree-sitter) -> common IR.

Kotlin runs on the JVM, so it reuses the Java conventions of the engine:
  * Spring controllers: @GetMapping / @PostMapping / @RequestMapping methods are entry points, parameters bound
    from the request (@RequestParam, @PathVariable, @RequestBody...) belong to the attacker, framework objects
    (HttpServletResponse, Model...) are "state"
  * Ktor routing DSL: get("/x") { ... } blocks are entry points; routes nested in authenticate(...) { } carry it
    as a decorator; call.parameters / call.request.queryParameters / call.receiveText() are sources
  * string templates "a $x ${y}" become string concatenations
  * getter chains with no arguments are collapsed: Runtime.getRuntime().exec(x) -> Runtime.getRuntime.exec(x)
  * x.toInt() / toLong() are integer conversions, x.size / x.length are lengths, `?:` forks on both values,
    `!!`, `?.` and `as` are transparent
  * arrays and lists throw on an index out of range (managed semantics)
"""
import os
import re

from . import ir

try:
    from tree_sitter import Language, Parser
    import tree_sitter_kotlin as _tskt
    _KT = Language(_tskt.language())
except ImportError:                    # pragma: no cover
    _KT = None

PIP = "tree-sitter-kotlin"

JAVA_ROUTE = re.compile(r"^(Get|Post|Put|Delete|Patch|Request)Mapping$")
REQ_BOUND = re.compile(r"^(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|"
                       r"RequestPart|MatrixVariable|QueryParam|PathParam|FormParam|HeaderParam|CookieParam)$")
NOT_BOUND = re.compile(r"^(AuthenticationPrincipal|CurrentUser|Value|Autowired)$")
STATE_TYPES = re.compile(
    r"^(HttpServletRequest|HttpServletResponse|ServletRequest|ServletResponse|HttpSession|Model|ModelMap|"
    r"Principal|Authentication|BindingResult|Errors|RedirectAttributes|Locale|WebRequest|ServerHttpRequest|"
    r"ServerHttpResponse|ServerWebExchange|HttpHeaders|UriComponentsBuilder|Pageable|Sort|ApplicationCall|"
    r"RoutingContext|PipelineContext|Logger)$")
INT_TYPES = re.compile(r"^(Int|Long|Short|Byte|UInt|ULong|UShort|UByte|Integer|BigInteger)\??$")
STR_TYPES = re.compile(r"^(String|CharSequence)\??$")
KTOR_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH", "head": "HEAD",
              "options": "OPTIONS"}
INT_CONV = {"toInt", "toLong", "toShort", "toByte", "toIntOrNull", "toLongOrNull", "toBigInteger", "toUInt",
            "toULong", "roundToInt", "roundToLong"}
TRANSPARENT = {"orEmpty", "toString", "trimIndent", "trimMargin", "also", "apply", "let", "run",
               "takeIf", "requireNotNull", "checkNotNull", "toTypedArray", "toList", "toMutableList", "toCharArray"}


def available():
    return _KT is not None


def _t(n):
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _line(n):
    return n.start_point[0] + 1


def _f(n, name):
    return n.child_by_field_name(name) if n is not None else None


def _named(n, *types):
    return [c for c in (n.named_children if n is not None else []) if not types or c.type in types]


def _op(n):
    """Operator token of a binary / unary node (operators are anonymous children)."""
    for c in n.children:
        if not c.is_named:
            return c.type
    return ""


class Unsupported(Exception):
    pass


class Lower:
    def __init__(self, mod, path, rel):
        self.this = "self"
        self.mod, self.path, self.rel, self.tmp = mod, path, rel, 0

    def warn(self, n, what):
        self.mod.warnings.append((self.path, _line(n), what))

    def fresh(self, p="__t"):
        self.tmp += 1
        return f"{p}{self.tmp}"

    # ------------------------------------------------------------------ strings
    def string(self, n):
        """String literal (or template) -> Const or StrConcat."""
        L = _line(n)
        parts, buf, dollar = [], [], False
        esc = {"\\n": "\n", "\\t": "\t", "\\\"": "\"", "\\\\": "\\", "\\$": "$", "\\'": "'", "\\r": "\r"}

        def flush():
            if buf:
                parts.append(ir.Const(L, "".join(buf)))
                buf.clear()

        for c in n.named_children:
            if c.type == "string_content":
                s = _t(c)
                if dollar:
                    m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", s)
                    if m:
                        flush()
                        parts.append(ir.Name(L, m.group(0)))
                        s = s[m.end():]
                    else:
                        buf.append("$")
                    dollar = False
                if s == "$":
                    dollar = True
                    continue
                m = re.search(r"\$([A-Za-z_][A-Za-z0-9_]*)", s)
                while m:                                   # "$x" inside one content token
                    buf.append(s[:m.start()])
                    flush()
                    parts.append(ir.Name(L, m.group(1)))
                    s = s[m.end():]
                    m = re.search(r"\$([A-Za-z_][A-Za-z0-9_]*)", s)
                buf.append(s)
            elif c.type == "escape_sequence":
                if dollar:
                    buf.append("$")
                    dollar = False
                buf.append(esc.get(_t(c), _t(c)[-1:]))
            elif c.type == "interpolation":
                if dollar:
                    buf.append("$")
                    dollar = False
                flush()
                inner = c.named_children[0] if c.named_children else None
                parts.append(self.expr(inner) if inner is not None else ir.Const(L, ""))
        if dollar:
            buf.append("$")
        flush()
        if not parts:
            return ir.Const(L, "")
        if len(parts) == 1 and isinstance(parts[0], ir.Const):
            return parts[0]
        return ir.StrConcat(L, parts)

    def const_str(self, n):
        if n is not None and n.type == "string_literal" and not _named(n, "interpolation") \
                and "$" not in "".join(_t(c) for c in _named(n, "string_content")):
            return "".join(_t(c) for c in _named(n, "string_content"))
        return None

    # ------------------------------------------------------------------ names
    def dotted(self, n):
        if n is None:
            return None
        t = n.type
        if t == "identifier":
            return _t(n)
        if t == "this_expression":
            return self.this
        if t == "navigation_expression":
            kids = n.named_children
            if len(kids) < 2:
                return None
            base = self.dotted(kids[0])
            if base is None and kids[0].type == "call_expression":
                args = _f(kids[0], "arguments") or next((c for c in kids[0].named_children
                                                         if c.type == "value_arguments"), None)
                if not _named(args, "value_argument") and not _named(kids[0], "annotated_lambda"):
                    base = self.dotted(kids[0].named_children[0])     # zero-argument call in a chain
            if base is None and kids[0].type == "unary_expression" and _op(kids[0]) in ("!!",):
                base = self.dotted(_f(kids[0], "argument"))
            if base is None and kids[0].type == "parenthesized_expression" and kids[0].named_children:
                base = self.dotted(kids[0].named_children[0])
            return f"{base}.{_t(kids[-1])}" if base else None
        if t == "parenthesized_expression" and n.named_children:
            return self.dotted(n.named_children[0])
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

    def args(self, n):
        """value_arguments -> list of IR expressions (the trailing lambda is not an argument value)."""
        out = []
        for a in _named(n, "value_argument"):
            kids = [c for c in a.named_children if c.type not in ("value_argument_label", "simple_identifier")
                    and not c.type.endswith("comment")]
            v = kids[-1] if kids else None
            named = [c for c in a.named_children if not c.type.endswith("comment")]
            if v is not None and named and named[0].type == "identifier" and len(named) > 1:
                v = named[-1]                                  # named argument: name = value
            out.append(self.expr(v))
        return out

    def _expr(self, n):
        L, t = _line(n), n.type
        if t == "number_literal":
            s = _t(n).replace("_", "").rstrip("lLuU")
            try:
                return ir.Const(L, int(s, 0))
            except ValueError:
                try:
                    return ir.Const(L, int(float(s.rstrip("fF"))))
                except ValueError:
                    return ir.Const(L, 0)
        if t in ("float_literal", "real_literal"):
            try:
                return ir.Const(L, int(float(_t(n).rstrip("fFdD"))))
            except ValueError:
                return ir.Const(L, 0)
        if t == "string_literal" or t == "multiline_string_literal":
            return self.string(n)
        if t == "character_literal":
            return ir.Const(L, _t(n).strip("'"))
        if t == "identifier":
            s = _t(n)
            if s in ("true", "false"):
                return ir.Const(L, s == "true")
            if s == "null":
                return ir.Const(L, None)
            return ir.Name(L, s)
        if t in ("boolean_literal",):
            return ir.Const(L, _t(n) == "true")
        if t == "null_literal":
            return ir.Const(L, None)
        if t == "this_expression":
            return ir.Name(L, self.this)
        if t == "parenthesized_expression" and n.named_children:
            return self.expr(n.named_children[0])
        if t == "navigation_expression":
            kids = n.named_children
            last = _t(kids[-1]) if kids else ""
            if last in ("size", "length") and kids:
                return ir.Call(L, "len", [self.expr(kids[0])])
            if last in ("indices", "lastIndex"):
                return ir.Call(L, "__opaque__", [])
            d = self.dotted(n)
            if d is not None:
                return ir.Name(L, d)
            return ir.Call(L, f"__attr__.{last}", [self.expr(kids[0])])
        if t == "binary_expression":
            op = _op(n)
            a, b = _f(n, "left"), _f(n, "right")
            if op in ("+", "-", "*", "/", "%"):
                return ir.BinOp(L, op, self.expr(a), self.expr(b))
            if op in ("==", "!=", "<", "<=", ">", ">=", "===", "!=="):
                return ir.Compare(L, op[:2], self.expr(a), self.expr(b))
            if op == "&&":
                return ir.BoolOp(L, "and", [self.expr(a), self.expr(b)])
            if op == "||":
                return ir.BoolOp(L, "or", [self.expr(a), self.expr(b)])
            if op == "?:":
                return ir.CondExpr(L, ir.Call(L, "__opaque__", []), self.expr(a), self.expr(b))
            if op in ("in", "!in"):
                c = ir.Compare(L, "in", self.expr(a), self.expr(b))
                return c if op == "in" else ir.UnOp(L, "not", c)
            return ir.Call(L, f"__op__{op}", [self.expr(a), self.expr(b)])
        if t == "unary_expression":
            op = _op(n)
            arg = _f(n, "argument") or (n.named_children[0] if n.named_children else None)
            if op == "!":
                return ir.UnOp(L, "not", self.expr(arg))
            if op == "-":
                return ir.UnOp(L, "neg", self.expr(arg))
            if op in ("!!", "+"):
                return self.expr(arg)
            if op in ("++", "--"):
                return self.expr(arg)
            return ir.Call(L, f"__op__{op}", [self.expr(arg)])
        if t == "spread_expression":
            return self.expr(n.named_children[0]) if n.named_children else ir.Const(L, None)
        if t in ("as_expression", "is_expression"):
            inner = _f(n, "left") or (n.named_children[0] if n.named_children else None)
            return self.expr(inner) if t == "as_expression" else ir.Call(L, "__opaque__", [])
        if t == "index_expression":
            kids = n.named_children
            base = self.expr(kids[0]) if kids else ir.Const(L, None)
            idx = self.expr(kids[1]) if len(kids) > 1 else ir.Const(L, 0)
            return ir.Index(L, base, idx, "managed")
        if t == "infix_expression":
            kids = n.named_children
            if len(kids) == 3:
                fn = _t(kids[1])
                if fn in ("until", "downTo", "step", "to"):
                    return ir.Call(L, "__opaque__", [self.expr(kids[0]), self.expr(kids[2])])
                return ir.Call(L, f"__method__.{fn}", [self.expr(kids[0]), self.expr(kids[2])])
            raise Unsupported(t)
        if t == "range_expression":
            return ir.Call(L, "__opaque__", [])
        if t == "if_expression":
            cond = self.expr(_f(n, "condition"))
            branches = [c for c in n.named_children if c.id != (_f(n, "condition").id if _f(n, "condition") else -1)]
            vals = [self.value_of(b) for b in branches[:2]]
            if len(vals) == 2:
                return ir.CondExpr(L, cond, vals[0], vals[1])
            return vals[0] if vals else ir.Const(L, None)
        if t == "when_expression":
            return self.when_value(n)
        if t in ("lambda_literal", "annotated_lambda", "anonymous_function", "callable_reference"):
            return ir.Name(L, f"__fnref__:<lambda>@{self.rel}:{L}")
        if t == "collection_literal":
            return ir.ListLit(L, [self.expr(c) for c in n.named_children])
        if t == "call_expression":
            return self.call(n, L)
        if t in ("try_expression",):
            blk = next((c for c in n.named_children if c.type == "block"), None)
            return self.value_of(blk) if blk is not None else ir.Call(L, "__opaque__", [])
        if t in ("jump_expression", "throw_expression", "return_expression"):
            return ir.Call(L, "__opaque__", [])
        if t in ("object_literal",):
            return ir.Call(L, "__obj__", [])
        raise Unsupported(t)

    def value_of(self, n):
        """Value of a branch of an if / when used as an expression: the last expression of a block."""
        if n is None:
            return ir.Const(0, None)
        if n.type in ("block", "control_structure_body", "statements"):
            kids = [c for c in n.named_children if not c.type.endswith("comment")]
            if not kids:
                return ir.Const(_line(n), None)
            pre = [s for c in kids[:-1] for s in self.stmt(c)]
            return ir.Do(_line(n), pre, self.value_of(kids[-1])) if pre else self.value_of(kids[-1])
        return self.expr(n)

    def _when_subject(self, subj, L):
        """(statements, expression) of when (x) / when (val x = f())"""
        if subj is None or not subj.named_children:
            return [], None
        v = self.expr(subj.named_children[-1])
        d = subj.named_children[0]
        if d.type == "variable_declaration" and d.named_children and len(subj.named_children) > 1:
            nm = ir.Name(L, _t(d.named_children[0]))
            return [ir.Assign(L, nm, v)], nm
        return [], v

    def _scope_function(self, recv, meth, lam, L):
        """x.let { }, x.also { }, x.apply { }, x.run { }: the block runs once, with x as `it` / its parameter"""
        ps = next((c for c in lam.named_children if c.type == "lambda_parameters"), None)
        kids = [c for c in lam.named_children if c.type != "lambda_parameters" and not c.type.endswith("comment")]
        kids = [c for k in kids for c in (k.named_children if k.type == "statements" else [k])]
        nm = "it"
        if ps is not None and ps.named_children and ps.named_children[0].type == "variable_declaration":
            nm = _t(ps.named_children[0].named_children[0])
        val = self.expr(recv)
        tmp = ir.Name(L, self.fresh("__scope"))
        pre = [ir.Assign(L, tmp, val), ir.Assign(L, ir.Name(L, nm), tmp)]
        saved = self.this
        if meth in ("apply", "run"):
            self.this = tmp.id
        try:
            if meth in ("also", "apply"):
                return ir.Do(L, pre + [s for c in kids for s in self.stmt(c)], tmp)
            return ir.Do(L, pre + [s for c in kids[:-1] for s in self.stmt(c)],
                         self.value_of(kids[-1]) if kids else ir.Const(L, None))
        finally:
            self.this = saved

    def when_value(self, n):
        L = _line(n)
        subj = next((c for c in n.named_children if c.type == "when_subject"), None)
        before, sv = self._when_subject(subj, L)
        out = ir.Const(L, None)
        for entry in reversed([c for c in n.named_children if c.type == "when_entry"]):
            conds = [c for i, c in enumerate(entry.children) if entry.field_name_for_child(i) == "condition"]
            body = [c for i, c in enumerate(entry.children) if c.is_named and entry.field_name_for_child(i) != "condition"
                    and not c.type.endswith("comment")]
            val = self.value_of(body[-1]) if body else ir.Const(L, None)
            if not conds:
                out = val
                continue
            out = ir.CondExpr(L, self.when_cond(sv, conds, L), val, out)
        return ir.Do(L, before, out) if before else out

    def when_cond(self, sv, conds, L):
        cs = []
        for c in conds:
            if sv is None:
                cs.append(self.expr(c))
            elif c.type == "range_test" or _t(c).startswith(("in ", "!in ")):
                cs.append(ir.Call(L, "__opaque__", []))
            elif c.type == "type_test" or _t(c).startswith(("is ", "!is ")):
                cs.append(ir.Call(L, "__opaque__", []))
            else:
                cs.append(ir.Compare(L, "==", sv, self.expr(c)))
        return cs[0] if len(cs) == 1 else ir.BoolOp(L, "or", cs)

    def call(self, n, L):
        kids = n.named_children
        fn = kids[0] if kids else None
        argn = next((c for c in kids if c.type == "value_arguments"), None)
        args = self.args(argn)
        lam = next((c for c in kids if c.type == "annotated_lambda"), None)
        if fn is not None and fn.type == "navigation_expression":
            recv, meth = fn.named_children[0], _t(fn.named_children[-1])
            if meth in INT_CONV:
                return ir.Call(L, "int", [self.expr(recv)])
            if meth in ("let", "also", "apply", "run") and lam is not None and lam.named_children \
                    and lam.named_children[-1].type == "lambda_literal":
                return self._scope_function(recv, meth, lam.named_children[-1], L)
            if meth in TRANSPARENT and not args:
                return self.expr(recv)
            if meth in ("lowercase", "uppercase", "trim", "toLowerCase", "toUpperCase") and not args:
                d = self.dotted(recv)
                if d is None:
                    return ir.Call(L, f"__method__.{meth}", [self.expr(recv)])
            if meth in ("readText", "readBytes", "readLines", "inputStream", "openStream", "openConnection",
                        "bufferedReader", "readAllBytes", "forEachLine", "useLines", "start", "waitFor"):
                inner = recv
                if inner.type == "call_expression" and inner.named_children:
                    inner_name = self.dotted(inner.named_children[0])
                    if inner_name in ("File", "URL", "URI", "java.io.File", "java.net.URL", "ProcessBuilder",
                                      "Paths.get", "Path.of", "File.createTempFile"):
                        # File(x).readText(), URL(x).readText(), ProcessBuilder(...).start(): the constructor is the sink
                        return self.call(inner, _line(inner))
            if meth == "use" and lam is not None:
                return self.expr(recv)
        name = self.dotted(fn)
        if name in ("arrayOf", "listOf", "mutableListOf", "setOf", "mutableSetOf", "arrayListOf", "intArrayOf",
                    "longArrayOf", "listOfNotNull", "emptyList", "emptyArray"):
            return ir.ListLit(L, args)
        if name in ("IntArray", "LongArray", "ByteArray", "CharArray", "BooleanArray", "ShortArray", "DoubleArray",
                    "arrayOfNulls", "Array") and args:
            return ir.ListRepeat(L, ir.Const(L, 0), args[0])
        if name in ("mapOf", "mutableMapOf", "hashMapOf", "linkedMapOf"):
            return ir.Call(L, "__obj__", args)
        if name in ("String",) and args:
            return ir.Call(L, "str", args[:1])
        if name in ("buildString",):
            return ir.Call(L, "__opaque__", [])
        if name is not None:
            if name.startswith("self.") and name.count(".") == 1:
                return ir.Call(L, name, args)
            return ir.Call(L, name, args)
        if fn is not None and fn.type == "navigation_expression":
            meth = _t(fn.named_children[-1])
            return ir.Call(L, f"__method__.{meth}", [self.expr(fn.named_children[0])] + args)
        if fn is not None and fn.type == "call_expression":
            return ir.Call(L, "__opaque__", [self.expr(fn)] + args)
        return ir.Call(L, "__opaque__", ([self.expr(fn)] if fn is not None else []) + args)

    # ------------------------------------------------------------------ statements
    def block(self, n):
        if n is None:
            return []
        if n.type in ("block", "statements", "control_structure_body", "lambda_literal", "class_body", "function_body"):
            out = []
            for c in n.named_children:
                if c.type in ("lambda_parameters",):
                    continue
                out += self.block(c) if c.type in ("statements", "control_structure_body") else self.stmt(c)
            return out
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
            return ir.Name(_line(n), _t(n))
        d = self.dotted(n)
        if d is not None:
            return ir.Name(_line(n), d)
        if n.type == "index_expression":
            e = self.expr(n)
            return e if isinstance(e, ir.Index) else None
        return None

    def _stmt(self, n):
        L, t = _line(n), n.type
        if t.endswith("comment") or t in ("import_list", "import_header", "package_header", "type_alias",
                                          "class_declaration", "object_declaration", "function_declaration",
                                          "companion_object", "label", "annotation", "file_annotation"):
            return []
        if t in ("block", "statements", "control_structure_body"):
            return self.block(n)
        if t == "property_declaration":
            vd = next((c for c in n.named_children if c.type in ("variable_declaration", "multi_variable_declaration")), None)
            val = next((c for c in n.named_children if c.type not in ("variable_declaration", "multi_variable_declaration",
                                                                      "modifiers", "type_constraints", "getter",
                                                                      "setter", "property_delegate")
                        and not c.type.endswith("_type") and c.type != "user_type"), None)
            if vd is None:
                return []
            if vd.type == "multi_variable_declaration":
                v = self.expr(val) if val is not None else ir.Call(L, "__opaque__", [])
                tmp = self.fresh()
                out = [ir.Assign(L, ir.Name(L, tmp), v)]
                for i, x in enumerate(_named(vd, "variable_declaration")):
                    out.append(ir.Assign(L, ir.Name(L, _t(x.named_children[0])), ir.Index(L, ir.Name(L, tmp),
                                                                                           ir.Const(L, i), "js")))
                return out
            name = _t(vd.named_children[0]) if vd.named_children else None
            if name is None:
                return []
            if val is None:
                return [ir.Assign(L, ir.Name(L, name), ir.Call(L, "__opaque__", []))]
            if val.type == "lambda_literal":
                return []
            return [ir.Assign(L, ir.Name(L, name), self.expr(val))]
        if t == "assignment":
            left, right = _f(n, "left"), _f(n, "right")
            op = _op(n)
            tgt = self.target(left)
            val = self.expr(right)
            if op in ("+=", "-=", "*=", "/=", "%="):
                val = ir.BinOp(L, op[0], self.expr(left), val)
            return [ir.Assign(L, tgt, val)] if tgt is not None else [ir.ExprStmt(L, val)]
        if t == "unary_expression" and _op(n) in ("++", "--"):
            arg = _f(n, "argument")
            tgt = self.target(arg)
            if tgt is None:
                return []
            return [ir.Assign(L, tgt, ir.BinOp(L, "+" if _op(n) == "++" else "-", self.expr(arg), ir.Const(L, 1)))]
        if t == "return_expression":
            kids = [c for c in n.named_children if c.type != "label"]
            return [ir.Return(L, self.expr(kids[0]) if kids else None)]
        if t == "throw_expression":
            kids = n.named_children
            return ([ir.ExprStmt(L, self.expr(kids[0]))] if kids else []) + [ir.Raise(L)]
        if t == "jump_expression":
            s = _t(n)
            if s.startswith("break"):
                return [ir.Break(L)]
            if s.startswith("continue"):
                return [ir.Continue(L)]
            if s.startswith("return"):
                kids = [c for c in n.named_children if c.type != "label"]
                return [ir.Return(L, self.expr(kids[0]) if kids else None)]
            if s.startswith("throw"):
                return [ir.Raise(L)]
            return []
        if t == "if_expression":
            cnode = _f(n, "condition")
            cond = self.expr(cnode)
            branches = [c for c in n.named_children if c.id != (cnode.id if cnode is not None else -1)
                        and not c.type.endswith("comment")]
            then = self.block(branches[0]) if branches else []
            orelse = self.block(branches[1]) if len(branches) > 1 else []
            return [ir.If(L, cond, then, orelse)]
        if t == "when_expression":
            subj = next((c for c in n.named_children if c.type == "when_subject"), None)
            before, sv = self._when_subject(subj, L)
            out = []
            for entry in reversed([c for c in n.named_children if c.type == "when_entry"]):
                conds = [c for i, c in enumerate(entry.children) if entry.field_name_for_child(i) == "condition"]
                body = [c for i, c in enumerate(entry.children) if c.is_named and entry.field_name_for_child(i) != "condition"
                        and not c.type.endswith("comment")]
                stmts = []
                for b in body:
                    stmts += self.block(b)
                if not conds:
                    out = stmts
                    continue
                out = [ir.If(L, self.when_cond(sv, conds, L), stmts, out)]
            return before + out
        if t == "for_statement":
            vd = next((c for c in n.named_children if c.type in ("variable_declaration", "multi_variable_declaration")), None)
            rest = [c for c in n.named_children if c is not vd and c.type not in ("annotation",)]
            coll = rest[0] if rest else None
            body = rest[-1] if len(rest) > 1 else None
            seq, idx = self.fresh("__seq"), self.fresh("__it")
            out = [ir.Assign(L, ir.Name(L, seq), self.expr(coll)), ir.Assign(L, ir.Name(L, idx), ir.Const(L, 0))]
            pre = []
            if vd is not None and vd.type == "variable_declaration" and vd.named_children:
                pre.append(ir.Assign(L, ir.Name(L, _t(vd.named_children[0])),
                                     ir.Index(L, ir.Name(L, seq), ir.Name(L, idx), "js")))
            stmts = pre + self.block(body) + [ir.Assign(L, ir.Name(L, idx), ir.BinOp(L, "+", ir.Name(L, idx), ir.Const(L, 1)))]
            return out + [ir.While(L, ir.Compare(L, "<", ir.Name(L, idx), ir.Call(L, "len", [ir.Name(L, seq)])), stmts)]
        if t == "while_statement":
            cnode = _f(n, "condition")
            body = [c for c in n.named_children if c.id != (cnode.id if cnode is not None else -1)]
            return [ir.While(L, self.expr(cnode), self.block(body[0]) if body else [])]
        if t == "do_while_statement":
            cnode = _f(n, "condition")
            body = [c for c in n.named_children if c.id != (cnode.id if cnode is not None else -1)]
            b = self.block(body[0]) if body else []
            return b + [ir.While(L, self.expr(cnode), b)]
        if t == "try_expression":
            out = []
            blk = next((c for c in n.named_children if c.type == "block"), None)
            hs = [(_t(c.named_children[0]) if c.named_children and c.named_children[0].type == "identifier" else None,
                   self.block(next((x for x in c.named_children if x.type == "block"), None)))
                  for c in n.named_children if c.type == "catch_block"]
            fin = next((c for c in n.named_children if c.type == "finally_block"), None)
            return ir.lower_try(L, self.block(blk), hs, self.block(next(
                (c for c in fin.named_children if c.type == "block"), None)) if fin is not None else [])
        if t == "call_expression" and n.named_children and n.named_children[0].type == "identifier" \
                and _t(n.named_children[0]) in ("require", "check", "requireNotNull", "checkNotNull"):
            argn = next((c for c in n.named_children if c.type == "value_arguments"), None)
            a = self.args(argn)
            if a and _t(n.named_children[0]) in ("require", "check"):
                return [ir.If(L, ir.UnOp(L, "not", a[0]), [ir.Raise(L)], [])]
            return []
        if t == "call_expression":
            # scope functions with a trailing lambda: x.let { ... }, run { ... }, synchronized(x) { ... }
            lam = next((c for c in n.named_children if c.type == "annotated_lambda"), None)
            fn = n.named_children[0] if n.named_children else None
            if lam is not None and fn is not None:
                nm = self.dotted(fn) or (fn.type == "navigation_expression" and _t(fn.named_children[-1])) or ""
                last = nm.split(".")[-1] if isinstance(nm, str) else ""
                if last in ("let", "run", "apply", "also", "with", "use", "synchronized", "transaction", "runBlocking",
                            "launch", "async", "withContext", "forEach", "onEach", "repeat", "ifEmpty", "takeIf"):
                    lit = next((c for c in lam.named_children if c.type == "lambda_literal"), None)
                    pre = []
                    if last in ("let", "also", "forEach", "onEach", "use") and fn.type == "navigation_expression":
                        params = next((c for c in (lit.named_children if lit is not None else [])
                                       if c.type == "lambda_parameters"), None)
                        pname = _t(params.named_children[0]) if params is not None and params.named_children else "it"
                        recv = self.expr(fn.named_children[0])
                        pre.append(ir.Assign(L, ir.Name(L, pname), recv if last not in ("forEach", "onEach") else
                                             ir.Index(L, recv, ir.Call(L, "__opaque__", []), "js")))
                    return pre + self.block(lit)
            return [ir.ExprStmt(L, self.expr(n))]
        return [ir.ExprStmt(L, self.expr(n))]

    # ------------------------------------------------------------------ functions
    def annotations(self, n):
        out = []
        for mods in [c for c in n.named_children if c.type in ("modifiers", "parameter_modifiers")]:
            for a in mods.named_children:
                if a.type != "annotation":
                    continue
                inner = a.named_children[0] if a.named_children else None
                if inner is None:
                    continue
                if inner.type == "constructor_invocation":
                    nm = _t(inner.named_children[0]).split(".")[-1] if inner.named_children else ""
                    args = next((c for c in inner.named_children if c.type == "value_arguments"), None)
                    out.append(f"{nm}({_t(args)[1:-1][:120]})" if args is not None and _t(args) != "()" else nm)
                else:
                    out.append(_t(inner).split(".")[-1])
        return out

    def params(self, fn_node, route):
        ps = []
        pl = next((c for c in fn_node.named_children if c.type == "function_value_parameters"), None)
        if pl is None:
            return ps
        pending = []
        for p in pl.named_children:
            if p.type == "parameter_modifiers":
                pending = self.annotations_of_modifiers(p)
                continue
            if p.type != "parameter":
                continue
            nm = p.named_children[0] if p.named_children else None
            ty_node = p.named_children[1] if len(p.named_children) > 1 else None
            ty = _t(ty_node).split("<")[0].split(".")[-1].strip() if ty_node is not None else ""
            annos = [a.split("(")[0] for a in pending]
            pending = []
            kind = "unknown"
            if STATE_TYPES.match(ty.rstrip("?")) or any(NOT_BOUND.match(a) for a in annos):
                kind = "state"
            elif route and not any(REQ_BOUND.match(a) for a in annos) and ty[:1].isupper() \
                    and not INT_TYPES.match(ty) and not STR_TYPES.match(ty) and ty not in ("Map", "MultiValueMap", "List"):
                kind = "unknown"                       # bound DTO: its fields are the attacker's
            elif INT_TYPES.match(ty):
                kind = "int"
            elif STR_TYPES.match(ty):
                kind = "str"
            ps.append(ir.Param(_t(nm), kind))
        return ps

    def annotations_of_modifiers(self, mods):
        out = []
        for a in mods.named_children:
            if a.type == "annotation" and a.named_children:
                inner = a.named_children[0]
                nm = _t(inner.named_children[0] if inner.type == "constructor_invocation" and inner.named_children
                        else inner).split(".")[-1]
                out.append(nm)
        return out

    def tail(self, n):
        """Statements that compute the value of n and return it (if / when / try keep their side effects)."""
        L = _line(n)
        if n.type in ("block", "control_structure_body", "statements"):
            kids = [c for c in n.named_children if not c.type.endswith("comment")]
            if not kids:
                return [ir.Return(L, None)]
            out = []
            for c in kids[:-1]:
                out += self.stmt(c)
            return out + self.tail(kids[-1])
        if n.type == "if_expression":
            cnode = _f(n, "condition")
            branches = [c for c in n.named_children if c.id != (cnode.id if cnode is not None else -1)
                        and not c.type.endswith("comment")]
            then = self.tail(branches[0]) if branches else [ir.Return(L, None)]
            orelse = self.tail(branches[1]) if len(branches) > 1 else [ir.Return(L, None)]
            return [ir.If(L, self.expr(cnode), then, orelse)]
        if n.type == "when_expression":
            subj = next((c for c in n.named_children if c.type == "when_subject"), None)
            before, sv = self._when_subject(subj, L)
            out = [ir.Return(L, None)]
            for entry in reversed([c for c in n.named_children if c.type == "when_entry"]):
                conds = [c for i, c in enumerate(entry.children) if entry.field_name_for_child(i) == "condition"]
                body = [c for i, c in enumerate(entry.children) if c.is_named and entry.field_name_for_child(i) != "condition"
                        and not c.type.endswith("comment")]
                stmts = self.tail(body[-1]) if body else [ir.Return(L, None)]
                out = stmts if not conds else [ir.If(L, self.when_cond(sv, conds, L), stmts, out)]
            return before + out
        if n.type == "try_expression":
            blk = next((c for c in n.named_children if c.type == "block"), None)
            return self.tail(blk) if blk is not None else [ir.Return(L, None)]
        if n.type in ("throw_expression", "return_expression", "jump_expression"):
            return self.stmt(n)
        return [ir.Return(L, self.expr(n))]

    def function(self, node, name, cls=None, decorators=(), qual=None, route=False):
        ps = self.params(node, route) if node.type == "function_declaration" else []
        body = next((c for c in node.named_children if c.type == "function_body"), None)
        bkids = [c for c in body.named_children if not c.type.endswith("comment")] if body is not None else []
        if bkids and bkids[0].type != "block":
            stmts = self.tail(bkids[0])                                               # fun f() = expr
        elif body is not None:
            stmts = self.block(bkids[0] if bkids else None)
        elif node.type == "lambda_literal":
            stmts = self.block(node)
        else:
            stmts = []
        return ir.Function(name, ps, stmts, _line(node), cls, file=self.path, decorators=list(decorators),
                           qualname=qual or name)


def _route_of(decos):
    for d in decos:
        m = re.match(r"^(\w+)(?:\((.*)\))?$", d, re.S)
        if m and JAVA_ROUTE.match(m.group(1)):
            p = re.search(r"\"([^\"]*)\"", m.group(2) or "")
            verb = m.group(1).replace("Mapping", "").upper()
            if verb == "REQUEST":
                mm = re.search(r"RequestMethod\.(\w+)", m.group(2) or "")
                verb = mm.group(1) if mm else "ANY"
            return verb, (p.group(1) if p else "")
    return None


def parse_kotlin_into(mod, path, root=""):
    if _KT is None:
        raise RuntimeError("Kotlin support needs tree-sitter-kotlin: pip install -r requirements.txt")
    src = open(path, "rb").read()
    tree = Parser(_KT).parse(src)
    mod.files[path] = src.decode("utf-8", "replace").splitlines()
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    low = Lower(mod, path, rel)

    def add_function(fn):
        key = fn.name
        if key in mod.functions:
            key = f"{fn.name}@{rel}:{fn.line}"
        mod.functions[key] = fn

    def visit_class(n):
        nm = _f(n, "name") or next((c for c in n.named_children if c.type in ("identifier", "type_identifier")), None)
        cname = _t(nm) if nm is not None else f"<class>@{_line(n)}"
        cdecos = low.annotations(n)
        class_route = _route_of(cdecos)
        body = next((c for c in n.named_children if c.type in ("class_body", "enum_class_body")), None)
        methods, fields = {}, []
        for m in body.named_children if body is not None else []:
            if m.type in ("class_declaration", "object_declaration"):
                visit_class(m)
                continue
            if m.type == "companion_object":
                cb = next((c for c in m.named_children if c.type == "class_body"), None)
                for x in cb.named_children if cb is not None else []:
                    if x.type == "function_declaration":
                        fname = _t(_f(x, "name") or x.named_children[0])
                        methods[fname] = low.function(x, fname, cname, low.annotations(x), f"{cname}.{fname}")
                continue
            if m.type == "property_declaration":
                fields += low.stmt(m)
                continue
            if m.type != "function_declaration":
                continue
            nmn = _f(m, "name") or next((c for c in m.named_children if c.type == "identifier"), None)
            mname = _t(nmn)
            mdecos = low.annotations(m)
            route = _route_of(mdecos)
            decos = list(mdecos)
            if route is not None:
                verb, rp = route
                cp = class_route[1] if class_route else ""
                label = f"{verb} {('/' + cp.strip('/')) if cp else ''}{('/' + rp.lstrip('/')) if rp else ''}".strip()
                decos = [f"route:{verb}"] + decos + [d for d in cdecos if d not in decos]
                qual = f"{label} -> {cname}.{mname}"
            else:
                decos += [d for d in cdecos if d not in decos and not d.startswith(("RestController", "Controller",
                                                                                     "RequestMapping"))]
                qual = f"{cname}.{mname}"
            ir.add_method(methods, mname, low.function(m, mname, cname, decos, qual, route is not None))
            ktor_routes(m, [], "")
        for f in fields:
            if isinstance(f, ir.Assign) and isinstance(f.target, ir.Name) and not f.target.id.startswith("self."):
                f.target = ir.Name(f.target.line, f"self.{f.target.id}")
        if fields:
            methods.setdefault("__init__", ir.Function("__init__", [], [], _line(n), cname, file=path,
                                                       qualname=f"{cname}.__init__"))
            methods["__init__"].body = fields + methods["__init__"].body
        key = cname if cname not in mod.classes else f"{rel}:{cname}"
        mod.classes[key] = methods

    def ktor_routes(n, mws, prefix):
        """routing { get("/x") { ... } }, route("/a") { }, authenticate("jwt") { }"""
        for c in n.named_children:
            if c.type == "call_expression":
                kids = c.named_children
                lam = next((k for k in kids if k.type == "annotated_lambda"), None)
                head = kids[0] if kids else None
                if lam is not None and head is not None:
                    hname, hargs = None, []
                    if head.type == "call_expression" and head.named_children:
                        hname = low.dotted(head.named_children[0])
                        argn = next((k for k in head.named_children if k.type == "value_arguments"), None)
                        hargs = [low.const_str(a.named_children[-1]) for a in _named(argn, "value_argument")]
                    elif head.type == "identifier":
                        hname = _t(head)
                    last = (hname or "").split(".")[-1]
                    lit = next((k for k in lam.named_children if k.type == "lambda_literal"), None)
                    if last in KTOR_VERBS:
                        path_ = (hargs[0] if hargs and hargs[0] is not None else "")
                        label = f"{KTOR_VERBS[last]} {prefix}{path_}"
                        fn = low.function(lit, label, None, [f"route:{KTOR_VERBS[last]}"] + mws, label)
                        add_function(fn)
                        continue
                    if last == "route":
                        ktor_routes(lit, mws, prefix + (hargs[0] or "" if hargs else ""))
                        continue
                    if last in ("authenticate", "authorize", "withRole", "requireRole"):
                        tag = f"{last}({', '.join(a for a in hargs if a)})"
                        ktor_routes(lit, mws + [tag], prefix)
                        continue
                    if lit is not None:
                        ktor_routes(lit, mws, prefix)
                        continue
            ktor_routes(c, mws, prefix)

    for top in tree.root_node.named_children:
        if top.type in ("class_declaration", "object_declaration"):
            visit_class(top)
        elif top.type == "function_declaration":
            nmn = _f(top, "name") or next((c for c in top.named_children if c.type == "identifier"), None)
            name = _t(nmn)
            add_function(low.function(top, name, None, low.annotations(top), name))
            ktor_routes(top, [], "")
        elif top.type == "property_declaration":
            vd = next((c for c in top.named_children if c.type == "variable_declaration"), None)
            val = next((c for c in top.named_children if c.type == "string_literal"), None)
            if vd is not None and val is not None and low.const_str(val) is not None:
                mod.constants.setdefault(path, {})[_t(vd.named_children[0])] = low.const_str(val)
    if tree.root_node.has_error:
        mod.warnings.append((path, 0, "syntax errors in the file: some parts were skipped"))
