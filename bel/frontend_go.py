"""
Go frontend (tree-sitter) -> common IR.

Entry points:
  * net/http: http.HandleFunc("/x", h), mux.HandleFunc / Handle, also wrapped: mux.Handle("/x", auth(h))
  * gin / echo / chi / fiber / gorilla: r.GET("/x", mw..., h), groups g := r.Group("/admin", mw), g.Use(mw)
  * any func(w http.ResponseWriter, r *http.Request) / func(c *gin.Context) / echo.Context handler
  * main
Go idioms:
  * fmt.Sprintf with a constant format becomes a string concatenation (that is how queries / URLs / commands
    are usually built), strconv.Atoi / ParseInt become int conversions
  * x, err := f()  -> x gets the value, err is opaque
  * a zero-argument call inside a chain is collapsed: r.URL.Query().Get("id") -> r.URL.Query.Get("id")
  * slices / arrays: index out of range panics (managed semantics), make([]T, n) has length n
"""
import os
import re

from . import ir

try:
    from tree_sitter import Language, Parser
    import tree_sitter_go as _tsgo
    _GO = Language(_tsgo.language())
except ImportError:                    # pragma: no cover
    _GO = None

PIP = "tree-sitter-go"


def available():
    return _GO is not None


def _t(n):
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _line(n):
    return n.start_point[0] + 1


def _f(n, name):
    return n.child_by_field_name(name) if n is not None else None


class Unsupported(Exception):
    pass


HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "Any", "Get", "Post", "Put", "Delete",
              "Patch", "Handle", "HandleFunc", "Match", "Add", "Methods"}
STATE_TYPES = re.compile(r"(ResponseWriter|Request|Context|Ctx|Logger|DB|Tx|Conn|Engine|Router|Echo|App)$")
INT_TYPES = re.compile(r"^(int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64|uintptr|byte|rune)$")


def _verb_fmt(fmt, args, L):
    """fmt.Sprintf("a %s b %d", x, y) -> "a " + x + " b " + y   (constant format only)"""
    parts, ai, pos = [], 0, 0
    for m in re.finditer(r"%(?:[-+# 0]*\d*(?:\.\d+)?)([a-zA-Z%])", fmt):
        if m.start() > pos:
            parts.append(ir.Const(L, fmt[pos:m.start()]))
        if m.group(1) == "%":
            parts.append(ir.Const(L, "%"))
        else:
            if ai < len(args):
                a = args[ai]
                parts.append(ir.Call(L, "int", [a]) if m.group(1) == "d" and False else a)
            ai += 1
        pos = m.end()
    if pos < len(fmt):
        parts.append(ir.Const(L, fmt[pos:]))
    if not parts:
        return ir.Const(L, "")
    return parts[0] if len(parts) == 1 else ir.StrConcat(L, parts)


class Lower:
    def __init__(self, mod, path, rel):
        self.mod, self.path, self.rel, self.tmp = mod, path, rel, 0
        self.addr = {}                      # p := &x: pointer -> variable

    def warn(self, n, what):
        self.mod.warnings.append((self.path, _line(n), what))

    def fresh(self, p="__t"):
        self.tmp += 1
        return f"{p}{self.tmp}"

    def string(self, n):
        if n.type == "raw_string_literal":
            return _t(n)[1:-1]
        out = []
        for c in n.named_children:
            if c.type == "interpreted_string_literal_content":
                out.append(_t(c))
            elif c.type == "escape_sequence":
                out.append({"\\n": "\n", "\\t": "\t", "\\\"": "\"", "\\\\": "\\"}.get(_t(c), _t(c)))
        return "".join(out)

    # ------------------------------------------------------------------ names
    def dotted(self, n):
        if n is None:
            return None
        t = n.type
        if t in ("identifier", "field_identifier", "package_identifier", "type_identifier"):
            return _t(n)
        if t == "selector_expression":
            b = self.dotted(_f(n, "operand"))
            if b is None:
                inner = _f(n, "operand")
                if inner is not None and inner.type == "call_expression":
                    an = _f(inner, "arguments")
                    d = self.dotted(_f(inner, "function"))
                    if d is not None and (an is None or not an.named_children):
                        b = d                      # zero-argument call in a chain: r.URL.Query().Get
            return f"{b}.{_t(_f(n, 'field'))}" if b else None
        if t == "parenthesized_expression" and n.named_children:
            return self.dotted(n.named_children[0])
        if t == "unary_expression" and _t(_f(n, "operator")) in ("*", "&"):
            return self.dotted(_f(n, "operand"))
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
        if an is None:
            return []
        return [self.expr(a) for a in an.named_children if a.type != "comment"
                and not a.type.endswith("_type") and a.type != "type_identifier"]

    def _expr(self, n):
        L, t = _line(n), n.type
        if t == "int_literal":
            s = _t(n).replace("_", "")
            try:
                return ir.Const(L, int(s, 0))
            except ValueError:
                return ir.Const(L, 0)
        if t in ("float_literal", "imaginary_literal"):
            try:
                return ir.Const(L, int(float(_t(n))))
            except ValueError:
                return ir.Const(L, 0)
        if t in ("interpreted_string_literal", "raw_string_literal"):
            return ir.Const(L, self.string(n))
        if t == "rune_literal":
            return ir.Const(L, _t(n).strip("'"))
        if t in ("true", "false"):
            return ir.Const(L, t == "true")
        if t in ("nil", "iota"):
            return ir.Const(L, None if t == "nil" else 0)
        if t == "identifier":
            return ir.Name(L, _t(n))
        if t == "selector_expression":
            d = self.dotted(n)
            if d is not None:
                return ir.Name(L, d)
            return ir.Call(L, f"__attr__.{_t(_f(n, 'field'))}", [self.expr(_f(n, "operand"))])
        if t == "parenthesized_expression" and n.named_children:
            return self.expr(n.named_children[0])
        if t == "binary_expression":
            op = _t(_f(n, "operator"))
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
        if t == "unary_expression":
            op = _t(_f(n, "operator"))
            arg = _f(n, "operand")
            if op == "!":
                return ir.UnOp(L, "not", self.expr(arg))
            if op == "-":
                return ir.UnOp(L, "neg", self.expr(arg))
            if op in ("&", "*", "+"):
                return self.expr(arg)
            if op == "<-":
                return ir.Call(L, "__opaque__", [self.expr(arg)])
            return ir.Call(L, f"__op__{op}", [self.expr(arg)])
        if t == "index_expression":
            return ir.Index(L, self.expr(_f(n, "operand")), self.expr(_f(n, "index")), "managed")
        if t == "slice_expression":
            return self.expr(_f(n, "operand"))
        if t == "type_assertion_expression":
            return self.expr(_f(n, "operand"))
        if t == "type_conversion_expression":
            ty = _t(_f(n, "type"))
            v = self.expr(_f(n, "operand"))
            return ir.Call(L, "int", [v]) if INT_TYPES.match(ty) else v
        if t == "composite_literal":
            body = _f(n, "body")
            ty = _t(_f(n, "type"))
            vals = []
            for el in body.named_children if body is not None else []:
                if el.type == "keyed_element":
                    kids = el.named_children
                    v = kids[-1] if kids else None
                    if v is not None and v.type == "literal_element" and v.named_children:
                        v = v.named_children[0]
                    vals.append(self.expr(v))
                elif el.type == "literal_element":
                    vals.append(self.expr(el.named_children[0]) if el.named_children else ir.Const(L, None))
                else:
                    vals.append(self.expr(el))
            m = re.match(r"^\[(\d+)\]", ty)
            if m and not vals:
                return ir.ListRepeat(L, ir.Const(L, 0), ir.Const(L, int(m.group(1))))
            if ty.startswith("[") or not ty:
                return ir.ListLit(L, vals)
            return ir.Call(L, "__obj__", vals)
        if t == "func_literal":
            return ir.Name(L, "__fnref__:" + self.literal(n))
        if t == "call_expression":
            return self.call(n, L)
        raise Unsupported(t)

    def call(self, n, L):
        fn = _f(n, "function")
        an = _f(n, "arguments")
        args = self.args(an)
        if fn is not None and fn.type in ("generic_type", "index_expression") and fn.named_children:
            fn = fn.named_children[0]
        name = self.dotted(fn)
        if name in ("make",) and an is not None:
            kids = [c for c in an.named_children]
            if kids and kids[0].type in ("slice_type", "array_type") and len(kids) >= 2:
                return ir.ListRepeat(L, ir.Const(L, 0), self.expr(kids[1]))
            return ir.Call(L, "__obj__", [])
        if name in ("len", "cap"):
            return ir.Call(L, "len", args[:1])
        if name in ("int", "int64", "int32", "uint", "uint64", "uint32", "int16", "int8", "uint8", "byte"):
            return ir.Call(L, "int", args[:1])
        if name in ("string",) and args:
            return args[0]
        if name in ("strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint"):
            return ir.Call(L, "int", args[:1])
        if name in ("fmt.Sprintf", "fmt.Errorf") and args and isinstance(args[0], ir.Const) and isinstance(args[0].value, str):
            v = _verb_fmt(args[0].value, args[1:], L)
            return v if name == "fmt.Sprintf" else ir.Call(L, "__opaque__", [v])
        if name in ("fmt.Fprintf",) and len(args) >= 2 and isinstance(args[1], ir.Const) and isinstance(args[1].value, str):
            return ir.Call(L, "fmt.Fprintf", [args[0], _verb_fmt(args[1].value, args[2:], L)])
        if name in ("fmt.Fprint", "fmt.Fprintln", "io.WriteString") and len(args) >= 2:
            return ir.Call(L, name, [args[0], ir.StrConcat(L, args[1:]) if len(args) > 2 else args[1]])
        if name in ("strings.Join",):
            return ir.Call(L, name, args)
        if name is not None:
            return ir.Call(L, name, args)
        if fn is not None and fn.type == "selector_expression":
            return ir.Call(L, f"__method__.{_t(_f(fn, 'field'))}", [self.expr(_f(fn, "operand"))] + args)
        if fn is not None and fn.type == "func_literal":
            return ir.Call(L, "__opaque__", [self.expr(fn)] + args)
        return ir.Call(L, "__opaque__", [self.expr(fn)] + args)

    # ------------------------------------------------------------------ statements
    def block(self, n):
        if n is None:
            return []
        if n.type == "block":
            out = []
            for c in n.named_children:
                out += self.block(c) if c.type == "statement_list" else self.stmt(c)
            return out
        if n.type == "statement_list":
            out = []
            for c in n.named_children:
                out += self.stmt(c)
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
            return None if _t(n) == "_" else ir.Name(_line(n), _t(n))
        d = self.dotted(n)
        if d is not None:
            return ir.Name(_line(n), d)
        if n.type == "index_expression":
            e = self.expr(n)
            return e if isinstance(e, ir.Index) else None
        if n.type == "unary_expression":
            return self.target(_f(n, "operand"))
        return None

    def assign(self, left, right, L, op="="):
        lefts = [c for c in left.named_children] if left is not None and left.type == "expression_list" else [left]
        rights = [c for c in right.named_children] if right is not None and right.type == "expression_list" else [right]
        out = []
        if len(rights) == 1 and len(lefts) > 1:
            r = rights[0]
            val = self.expr(r)
            if r is not None and r.type == "call_expression":          # a, b, err := f(x)
                tmp = ir.Name(L, self.fresh("__rhs"))
                out.append(ir.Assign(L, tmp, val))
                for i, x in enumerate(lefts):
                    tg = self.target(x)
                    if tg is None:
                        continue
                    flag = i > 0 and isinstance(tg, ir.Name) and re.search(r"(?i)^(err|ok|found|exists)|err$", tg.id)
                    out.append(ir.Assign(L, tg, ir.Call(L, "__opaque__", []) if flag else
                                         ir.Index(L, tmp, ir.Const(L, i), "js") if i else ir.Call(L, "__first__", [tmp])))
                return out
            tgt = self.target(lefts[0])
            if r is not None and r.type == "index_expression":         # v, ok := m[k]
                pass
            if tgt is not None:
                out.append(ir.Assign(L, tgt, val))
            else:
                out.append(ir.ExprStmt(L, val))
            for extra in lefts[1:]:
                tg = self.target(extra)
                if tg is not None:
                    out.append(ir.Assign(L, tg, ir.Call(L, "__opaque__", [])))
            return out
        vals = [self.expr(r) if r is not None else None for r in rights]
        if len(lefts) > 1:                                             # a, b = b, a: read everything, then assign
            tmps = [ir.Name(L, self.fresh("__rhs")) for _ in vals]
            out += [ir.Assign(L, nm, v) for nm, v in zip(tmps, vals)]
            vals = tmps
        for lft, r, val in zip(lefts, rights, vals):
            tgt = self.target(lft)
            if r is not None and r.type == "unary_expression" and _t(_f(r, "operator")) == "&" and isinstance(tgt, ir.Name):
                x = self.dotted(_f(r, "operand"))
                if x:
                    self.addr[tgt.id] = x                              # p := &x
            if lft is not None and lft.type == "unary_expression" and isinstance(tgt, ir.Name) and tgt.id in self.addr:
                out.append(ir.Assign(L, ir.Name(L, self.addr[tgt.id]), val))      # *p = v
            if op in ("+=", "-=", "*=", "/=", "%="):
                val = ir.BinOp(L, op[0], self.expr(lft), val)
            if tgt is None:
                out.append(ir.ExprStmt(L, val))
            else:
                out.append(ir.Assign(L, tgt, val))
        return out

    def _stmt(self, n):
        L, t = _line(n), n.type
        if t in ("comment", "empty_statement", "type_declaration", "const_declaration", "import_declaration",
                 "package_clause", "function_declaration", "method_declaration", "labeled_statement",
                 "goto_statement", "fallthrough_statement"):
            if t == "labeled_statement" and n.named_children:
                return self.stmt(n.named_children[-1])
            return []
        if t == "send_statement":                                      # c <- v
            c, v = _f(n, "channel"), _f(n, "value")
            tg = self.target(c)
            return [ir.Assign(L, tg, ir.Call(L, "__opaque__", [self.expr(c), self.expr(v)]))] if tg is not None else []
        if t in ("block", "statement_list"):
            return self.block(n)
        if t == "short_var_declaration":
            return self.assign(_f(n, "left"), _f(n, "right"), L)
        if t == "assignment_statement":
            return self.assign(_f(n, "left"), _f(n, "right"), L, _t(_f(n, "operator")))
        if t == "var_declaration":
            out = []
            for spec in n.named_children:
                specs = spec.named_children if spec.type == "var_spec_list" else [spec]
                for s in specs:
                    if s.type != "var_spec":
                        continue
                    names = [c for c in s.named_children if c.type == "identifier"]
                    val = _f(s, "value")
                    ty = _f(s, "type")
                    if val is not None:
                        vals = val.named_children if val.type == "expression_list" else [val]
                        for nm, v in zip(names, vals):
                            out.append(ir.Assign(L, ir.Name(L, _t(nm)), self.expr(v)))
                    elif ty is not None:
                        m = re.match(r"^\[(\d+)\]", _t(ty))
                        for nm in names:
                            out.append(ir.Assign(L, ir.Name(L, _t(nm)),
                                                 ir.ListRepeat(L, ir.Const(L, 0), ir.Const(L, int(m.group(1))))
                                                 if m else (ir.Const(L, 0) if INT_TYPES.match(_t(ty)) else ir.Const(L, ""))))
            return out
        if t == "inc_statement" or t == "dec_statement":
            arg = n.named_children[0] if n.named_children else None
            tgt = self.target(arg)
            if tgt is None:
                return []
            return [ir.Assign(L, tgt, ir.BinOp(L, "+" if t == "inc_statement" else "-", self.expr(arg), ir.Const(L, 1)))]
        if t == "expression_statement":
            e = n.named_children[0] if n.named_children else None
            return [ir.ExprStmt(L, self.expr(e))] if e is not None else []
        if t in ("go_statement", "defer_statement"):
            e = n.named_children[0] if n.named_children else None
            if e is not None and e.type == "call_expression" and _f(e, "function") is not None \
                    and _f(e, "function").type == "func_literal":
                return [ir.ExprStmt(L, self.expr(e))]
            return [ir.ExprStmt(L, self.expr(e))] if e is not None else []
        if t == "if_statement":
            pre = self.stmt(_f(n, "initializer")) if _f(n, "initializer") is not None else []
            cond = self.expr(_f(n, "condition"))
            then = self.block(_f(n, "consequence"))
            alt = _f(n, "alternative")
            orelse = self.block(alt) if alt is not None else []
            return pre + [ir.If(L, cond, then, orelse)]
        if t == "for_statement":
            body = self.block(_f(n, "body"))
            head = next((c for c in n.named_children if c.type in ("for_clause", "range_clause")), None)
            if head is None:
                cond = next((c for c in n.named_children if c.id != (_f(n, "body").id if _f(n, "body") else -1)), None)
                return [ir.While(L, self.expr(cond) if cond is not None else ir.Const(L, True), body)]
            if head.type == "for_clause":
                init = _f(head, "initializer")
                cond = _f(head, "condition")
                upd = _f(head, "update")
                out = self.stmt(init) if init is not None else []
                if upd is not None:
                    body = body + self.stmt(upd)
                return out + [ir.While(L, self.expr(cond) if cond is not None else ir.Const(L, True), body)]
            left, right = _f(head, "left"), _f(head, "right")
            sname, idx = self.fresh("__seq"), self.fresh("__it")
            out = [ir.Assign(L, ir.Name(L, sname), self.expr(right)), ir.Assign(L, ir.Name(L, idx), ir.Const(L, 0))]
            pre = []
            if left is not None:
                names = left.named_children if left.type == "expression_list" else [left]
                if names:
                    t0 = self.target(names[0])
                    if t0 is not None:
                        pre.append(ir.Assign(L, t0, ir.Name(L, idx)))
                if len(names) > 1:
                    t1 = self.target(names[1])
                    if t1 is not None:
                        pre.append(ir.Assign(L, t1, ir.Index(L, ir.Name(L, sname), ir.Name(L, idx), "js")))
            body = pre + body + [ir.Assign(L, ir.Name(L, idx), ir.BinOp(L, "+", ir.Name(L, idx), ir.Const(L, 1)))]
            return out + [ir.While(L, ir.Compare(L, "<", ir.Name(L, idx), ir.Call(L, "len", [ir.Name(L, sname)])), body)]
        if t == "return_statement":
            kids = [c for c in n.named_children]
            if kids and kids[0].type == "expression_list":
                kids = kids[0].named_children
            if len(kids) > 1:                                          # return a, b, nil
                return [ir.Return(L, ir.ListLit(L, [self.expr(k) for k in kids]))]
            return [ir.Return(L, self.expr(kids[0]) if kids else None)]
        if t in ("expression_switch_statement", "type_switch_statement"):
            pre = self.stmt(_f(n, "initializer")) if _f(n, "initializer") is not None else []
            val = _f(n, "value")
            v = self.expr(val) if val is not None else ir.Const(L, True)
            cases, default = [], []
            for c in n.named_children:
                if c.type in ("expression_case", "type_case"):
                    vals = _f(c, "value")
                    stmts = []
                    for s in c.named_children:
                        if s.type == "statement_list":
                            stmts += self.block(s)
                        elif s.id != (vals.id if vals is not None else -1) and s.type not in ("expression_list",):
                            stmts += self.stmt(s)
                    vs = vals.named_children if vals is not None and vals.type == "expression_list" else ([vals] if vals is not None else [])
                    if t == "type_switch_statement" or not vs:
                        default = default or stmts
                        continue
                    conds = [ir.Compare(L, "==", v, self.expr(x)) for x in vs]
                    cases.append((conds[0] if len(conds) == 1 else ir.BoolOp(L, "or", conds), stmts))
                elif c.type == "default_case":
                    for s in c.named_children:
                        default += self.block(s) if s.type == "statement_list" else self.stmt(s)
            out = default
            for cond, stmts in reversed(cases):
                out = [ir.If(L, cond, stmts, out)]
            return pre + out
        if t == "select_statement":
            out = []
            for c in n.named_children:
                for s in c.named_children:
                    if s.type == "statement_list":
                        out += self.block(s)
            return out
        if t == "break_statement":
            return [ir.Break(L)]
        if t == "continue_statement":
            return [ir.Continue(L)]
        return [ir.ExprStmt(L, self.expr(n))]

    # ------------------------------------------------------------------ functions
    def params(self, fn_node, route):
        ps = []
        for pl in [c for c in [_f(fn_node, "parameters")] if c is not None]:
            for p in pl.named_children:
                if p.type not in ("parameter_declaration", "variadic_parameter_declaration"):
                    continue
                ty = _t(_f(p, "type")).lstrip("*").split(".")[-1]
                names = [c for c in p.named_children if c.type == "identifier"]
                for nm in names:
                    if STATE_TYPES.search(ty):
                        kind = "state"
                    elif route:
                        kind = "state"
                    elif INT_TYPES.match(ty):
                        kind = "int"
                    elif ty == "string":
                        kind = "str"
                    else:
                        kind = "unknown"
                    ps.append(ir.Param(_t(nm), kind))
        return ps

    def literal(self, n):
        """A function literal: a function of its own, that sees the variables around it."""
        key = f"<anon>@{self.rel}:{_line(n)}.{n.start_point[1]}"
        if key not in self.mod.functions:
            fn = self.function(n, key)
            fn.nested = True
            self.mod.functions[key] = fn
        return key

    def function(self, node, name, decorators=(), qual=None, route=False, cls=None):
        ps = self.params(node, route)
        body = self.block(_f(node, "body"))
        return ir.Function(name, ps, body, _line(node), cls, file=self.path, decorators=list(decorators),
                           qualname=qual or name)


def _is_handler_sig(node):
    pl = _f(node, "parameters")
    txt = _t(pl) if pl is not None else ""
    return bool(re.search(r"http\.ResponseWriter|\*http\.Request|gin\.Context|echo\.Context|fiber\.Ctx|mcp\.CallToolRequest", txt))


def parse_go_into(mod, path, root=""):
    if _GO is None:
        raise RuntimeError("Go support needs tree-sitter-go: pip install -r requirements.txt")
    src = open(path, "rb").read()
    tree = Parser(_GO).parse(src)
    mod.files[path] = src.decode("utf-8", "replace").splitlines()
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    low = Lower(mod, path, rel)

    def add_function(fn):
        key = fn.name
        if key in mod.functions:
            key = f"{fn.name}@{rel}:{fn.line}"
        mod.functions[key] = fn

    # ---- pass 1: route registrations, groups and middlewares
    groups = {}                 # router variable -> (prefix, [middlewares])
    routes = []                 # (verb, path, handler node, middlewares)

    def mw_name(a):
        if a.type == "call_expression":
            return low.dotted(_f(a, "function"))
        return low.dotted(a)

    def unwrap(h, mws):
        """mux.Handle("/x", auth(http.HandlerFunc(h)))  ->  handler h with middleware auth"""
        while h is not None and h.type == "call_expression":
            fname = low.dotted(_f(h, "function")) or ""
            an = _f(h, "arguments")
            inner = an.named_children[-1] if an is not None and an.named_children else None
            if inner is None:
                break
            if fname not in ("http.HandlerFunc", "http.Handler", "http.StripPrefix", "http.TimeoutHandler"):
                mws.append(fname)
            h = inner
        return h

    reg = mod.__dict__.setdefault("_go_reg", {"param_routes": {}, "calls": []})
    cur = {"fn": None, "params": []}

    def group_of(a):
        """(prefix, middlewares) of an argument that is a router group: v1 or v1.Group("/x", mw)"""
        if a.type == "identifier" and _t(a) in groups:
            return groups[_t(a)]
        if a.type == "call_expression":
            fn = _f(a, "function")
            if fn is not None and fn.type == "selector_expression" and _t(_f(fn, "field")) in ("Group", "Route", "PathPrefix"):
                base = low.dotted(_f(fn, "operand")) or ""
                an = _f(a, "arguments")
                args = an.named_children if an is not None else []
                prefix = low.string(args[0]) if args and args[0].type in ("interpreted_string_literal", "raw_string_literal") else ""
                bp, bm = groups.get(base, ("", []))
                return bp + prefix, bm + [m for m in (mw_name(x) for x in args[1:]) if m]
        return None

    def walk(n):
        if n.type in ("function_declaration", "method_declaration"):
            saved = dict(cur)
            cur["fn"] = _t(_f(n, "name"))
            cur["params"] = [_t(c) for p in (_f(n, "parameters").named_children if _f(n, "parameters") is not None else [])
                             for c in p.named_children if c.type == "identifier"]
            for c in n.named_children:
                walk(c)
            cur.update(saved)
            return
        if n.type == "call_expression":
            # Register(v1.Group("/articles")) after v1.Use(auth): the callee's routes get prefix + middlewares
            callee = low.dotted(_f(n, "function"))
            an = _f(n, "arguments")
            for i, a in enumerate(an.named_children if an is not None else []):
                g = group_of(a)
                if callee and g is not None and (g[0] or g[1]):
                    reg["calls"].append((callee.split(".")[-1], i, g[0], list(g[1])))
        if n.type == "short_var_declaration" or n.type == "assignment_statement":
            left, right = _f(n, "left"), _f(n, "right")
            lv = left.named_children[0] if left is not None and left.named_children else None
            rv = right.named_children[0] if right is not None and right.named_children else None
            if lv is not None and rv is not None and rv.type == "call_expression":
                fn = _f(rv, "function")
                if fn is not None and fn.type == "selector_expression" and _t(_f(fn, "field")) in ("Group", "Route", "PathPrefix", "Subrouter"):
                    base = low.dotted(_f(fn, "operand")) or ""
                    an = _f(rv, "arguments")
                    args = an.named_children if an is not None else []
                    prefix = low.string(args[0]) if args and args[0].type in ("interpreted_string_literal", "raw_string_literal") else ""
                    bp, bm = groups.get(base, ("", []))
                    groups[_t(lv)] = (bp + prefix, bm + [m for m in (mw_name(a) for a in args[1:]) if m])
        if n.type == "call_expression":
            fn = _f(n, "function")
            if fn is not None and fn.type == "selector_expression":
                meth = _t(_f(fn, "field"))
                obj = low.dotted(_f(fn, "operand")) or ""
                an = _f(n, "arguments")
                args = [a for a in (an.named_children if an is not None else []) if a.type != "comment"]
                if meth == "Use":
                    bp, bm = groups.get(obj, ("", []))
                    groups[obj] = (bp, bm + [m for m in (mw_name(a) for a in args) if m])
                elif meth in HTTP_VERBS and len(args) >= 2 and args[0].type in ("interpreted_string_literal", "raw_string_literal"):
                    rp = low.string(args[0])
                    m = re.match(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(.*)$", rp)   # Go 1.22 "GET /x"
                    verb = m.group(1) if m else (meth.upper() if meth.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS") else "ANY")
                    rp = m.group(2) if m else rp
                    mws = [x for x in (mw_name(a) for a in args[1:-1]) if x]
                    h = unwrap(args[-1], mws)
                    bp, bm = groups.get(obj, ("", []))
                    routes.append((verb, bp + rp, h, bm + mws))
                    if obj in cur["params"] and cur["fn"]:
                        hn = low.dotted(h) if h.type != "func_literal" else None
                        reg["param_routes"].setdefault(cur["fn"], []).append(
                            (cur["params"].index(obj), (hn or "").split(".")[-1], f"{verb} {bp + rp}", path))
        for c in n.named_children:
            walk(c)
    walk(tree.root_node)

    route_of = {}               # handler name -> (label, decorators)
    for verb, rp, h, mws in routes:
        label = f"{verb} {rp}"
        decos = [f"route:{verb}"] + mws
        if h.type == "func_literal":
            add_function(low.function(h, label, decos, label, route=False))
            route_of[f"__lit__{h.id}"] = True
        else:
            nm = low.dotted(h)
            if nm:
                route_of[nm.split(".")[-1]] = (label, decos)

    # ---- pass 2: functions and methods
    def lits(n):
        for c in n.named_children:
            if c.type == "func_literal" and f"__lit__{c.id}" not in route_of:
                is_h = _is_handler_sig(c)
                mod.functions[low.literal(c)].decorators = ["route:handler"] if is_h else []
            lits(c)

    for top in tree.root_node.named_children:
        if top.type == "function_declaration":
            name = _t(_f(top, "name"))
            decos, qual = [], None
            if name in route_of:
                qual, decos = route_of[name][0] + f" -> {name}", route_of[name][1]
            elif _is_handler_sig(top):
                decos = ["route:handler"]
            add_function(low.function(top, name, decos, qual))
            lits(top)
        elif top.type == "method_declaration":
            name = _t(_f(top, "name"))
            recv = _f(top, "receiver")
            rtype = re.sub(r"[^A-Za-z0-9_]", "", (_t(recv).split()[-1] if recv is not None and _t(recv).split() else "")) or "T"
            rname = next((c for c in (recv.named_children[0].named_children if recv is not None and recv.named_children else [])
                          if c.type == "identifier"), None)
            decos, qual = [], f"{rtype}.{name}"
            if name in route_of:
                qual, decos = route_of[name][0] + f" -> {rtype}.{name}", route_of[name][1]
            elif _is_handler_sig(top):
                decos = ["route:handler"]
            fn = low.function(top, name, decos, qual, cls=rtype)
            if rname is not None and _t(rname) != "self":
                fn.body = [ir.Assign(fn.line, ir.Name(fn.line, _t(rname)), ir.Name(fn.line, "self"))] + fn.body
            mod.classes.setdefault(rtype, {})[name] = fn
            lits(top)
        elif top.type in ("const_declaration", "var_declaration"):
            consts = mod.constants.setdefault(path, {})
            for spec in top.named_children:
                for s in (spec.named_children if spec.type.endswith("_list") else [spec]):
                    if s.type in ("const_spec", "var_spec"):
                        names = [c for c in s.named_children if c.type == "identifier"]
                        val = _f(s, "value")
                        vals = val.named_children if val is not None and val.type == "expression_list" else ([val] if val is not None else [])
                        for nm, v in zip(names, vals):
                            if v.type in ("interpreted_string_literal", "raw_string_literal"):
                                consts[_t(nm)] = low.string(v)
    if tree.root_node.has_error:
        mod.warnings.append((path, 0, "syntax errors in the file: some parts were skipped"))


def finalize(mod):
    """After all Go files are parsed: routes registered on a router received as a parameter get the prefix and
    middlewares of the group the caller passed (Register(v1.Group("/articles")) after v1.Use(auth))."""
    reg = getattr(mod, "_go_reg", None)
    if not reg:
        return
    fns = {}
    for fn in mod.functions.values():
        fns.setdefault(fn.name, []).append(fn)
    for methods in mod.classes.values():
        for fn in methods.values():
            fns.setdefault(fn.name, []).append(fn)
    for callee, idx, prefix, mws in reg["calls"]:
        for pidx, handler, label, file in reg["param_routes"].get(callee, []):
            if pidx != idx or not handler:
                continue
            for fn in fns.get(handler, []):
                verb, _, rpath = label.partition(" ")
                fn.decorators = list(dict.fromkeys(fn.decorators + mws))
                if fn.qualname and " -> " in fn.qualname and prefix and not fn.qualname.startswith(f"{verb} {prefix}"):
                    fn.qualname = f"{verb} {prefix}{rpath} -> {fn.name}"
