"""
TypeScript / JavaScript -> IR frontend (tree-sitter).

Covers .ts .tsx .js .jsx .mjs .cjs. Built for real-world server code:

- functions, arrow functions, class methods (`this` becomes `self`, the constructor
  becomes `__init__`, field initialisers run in the constructor);
- web entry points: an anonymous handler passed to `router.get("/x", mw, (req, res) => ...)`
  (also app./server./api. and named handlers) becomes a function named "GET /x"
  whose decorators are "route:GET" plus the names of the middlewares (so
  `authorise(...)`, `requireAuth` count as authorization); NestJS-style method
  decorators (@Get, @Post, @UseGuards...) are kept too;
- destructuring (`const { id } = req.params`), template strings, optional
  chaining, await, `as` casts, for..of / for..in, switch, try/finally;
- object literals passed to calls also become keyword arguments, so option
  checks like `{ rejectUnauthorized: false }` work.

Unsupported constructs become opaque (conservative) values and are counted in
module.warnings. Indexing uses Index(semantics="js"): out-of-range reads give
`undefined` in JavaScript, so they are not memory errors.
"""
import os
import re

from . import ir

try:
    from tree_sitter import Language, Parser
    import tree_sitter_typescript as _tst
    _LANGS = {"ts": Language(_tst.language_typescript()), "tsx": Language(_tst.language_tsx())}
    AVAILABLE, IMPORT_ERROR = True, ""
except Exception as _e:                              # pragma: no cover
    AVAILABLE, IMPORT_ERROR = False, f"{type(_e).__name__}: {_e}"
    _LANGS = {}

HTTP_VERBS = {"get", "post", "put", "delete", "patch", "all", "options", "head"}
ROUTER_OBJECTS = ("router", "app", "server", "api", "routes", "route", "r", "v1", "v2", "fastify", "express")
FUNC_NODES = {"function_declaration", "generator_function_declaration", "function_expression",
              "arrow_function", "function", "generator_function", "method_definition"}
NEST_ROUTES = {"Get", "Post", "Put", "Delete", "Patch", "All", "Options", "Head"}


class UnsupportedTs(Exception):
    pass


def _t(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _line(n) -> int:
    return n.start_point[0] + 1


class _Lower:
    def __init__(self, mod: ir.Module, path: str):
        self.mod, self.path, self.tmp = mod, path, 0
        self.pending_routes = []            # (handler name, decorators, route label)
        self.rel = os.path.basename(path)

    def _warn(self, n, what):
        self.mod.warnings.append((self.path, _line(n), what))

    def _fresh(self, p="__t"):
        self.tmp += 1
        return f"{p}{self.tmp}"

    # ------------------------------------------------------------------ names
    def dotted(self, n):
        """Dotted name of an identifier / member chain, or None."""
        t = n.type
        if t == "identifier" or t == "property_identifier" or t == "shorthand_property_identifier":
            return _t(n)
        if t == "this":
            return "self"
        if t == "super":
            return "super"
        if t in ("parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression",
                 "await_expression"):
            inner = n.named_children[0] if n.named_children else None
            return self.dotted(inner) if inner is not None else None
        if t == "member_expression":
            obj, prop = n.child_by_field_name("object"), n.child_by_field_name("property")
            base = self.dotted(obj)
            if base is None or prop is None:
                return None
            return f"{base}.{_t(prop).lstrip('#')}"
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
        try:
            return self._expr(n)
        except UnsupportedTs as e:
            self._warn(n, f"unsupported expression: {e}")
            return ir.Call(_line(n), "__unknown__", self._operands(n))
        except RecursionError:
            return ir.Call(_line(n), "__unknown__", [])

    def _args(self, argnode):
        args, kwargs = [], {}
        if argnode is None:
            return args, kwargs
        if argnode.type == "template_string":            # tagged template: tag`...`
            return [self.expr(argnode)], kwargs
        for a in argnode.named_children:
            if a.type == "comment":
                continue
            if a.type == "spread_element":
                a = a.named_children[0] if a.named_children else a
            if a.type == "object":
                for p in a.named_children:
                    if p.type == "pair":
                        k, v = p.child_by_field_name("key"), p.child_by_field_name("value")
                        if k is not None and v is not None and v.type not in FUNC_NODES:
                            kwargs[_t(k).strip("'\"")] = self.expr(v)
                    elif p.type == "shorthand_property_identifier":
                        kwargs[_t(p)] = ir.Name(_line(p), _t(p))
            args.append(self.expr(a))
        return args, kwargs

    def _expr(self, n):
        L, t = _line(n), n.type
        if t == "identifier":
            return ir.Const(L, None) if _t(n) == "undefined" else ir.Name(L, _t(n))
        if t == "this":
            return ir.Name(L, "self")
        if t == "number":
            s = _t(n).replace("_", "").lower().rstrip("n")
            try:
                return ir.Const(L, int(s, 0))
            except ValueError:
                try:
                    return ir.Const(L, int(float(s)))
                except ValueError:
                    return ir.Const(L, 0)
        if t == "string":
            return ir.Const(L, self._string(n))
        if t == "template_string":
            parts = []
            for ch in n.named_children:
                if ch.type == "string_fragment":
                    parts.append(ir.Const(L, _t(ch)))
                elif ch.type == "escape_sequence":
                    parts.append(ir.Const(L, _unescape(_t(ch))))
                elif ch.type == "template_substitution":
                    inner = ch.named_children[0] if ch.named_children else None
                    if inner is not None:
                        parts.append(self.expr(inner))
            if not parts:
                return ir.Const(L, "")
            if len(parts) == 1 and isinstance(parts[0], ir.Const):
                return parts[0]
            return ir.StrConcat(L, parts)
        if t in ("true", "false"):
            return ir.Const(L, t == "true")
        if t in ("null", "undefined"):
            return ir.Const(L, None)
        if t == "regex":
            return ir.Const(L, _t(n))
        if t in ("parenthesized_expression", "await_expression", "non_null_expression", "as_expression",
                 "satisfies_expression", "type_assertion", "spread_element"):
            kids = [c for c in n.named_children if not c.type.endswith("type") and c.type != "type_arguments"]
            return self.expr(kids[0]) if kids else ir.Const(L, None)
        if t == "member_expression":
            d = self.dotted(n)
            if d is not None:
                return ir.Name(L, d)
            obj, prop = n.child_by_field_name("object"), n.child_by_field_name("property")
            if obj is not None and obj.type == "non_null_expression" and obj.named_children \
                    and obj.named_children[0].type == "binary_expression":
                # tree-sitter quirk: `a !== b!.c` is parsed as `(a !== b)!.c`; rebuild `a !== (b!.c)`
                bx = obj.named_children[0]
                right = bx.child_by_field_name("right")
                rd = self.dotted(right) if right is not None else None
                if rd is not None and prop is not None:
                    fixed = ir.Name(L, f"{rd}.{_t(prop)}")
                    op = _t(bx.child_by_field_name("operator"))
                    left = self.expr(bx.child_by_field_name("left"))
                    cmp = {"===": "==", "==": "==", "!==": "!=", "!=": "!=", "<": "<", "<=": "<=", ">": ">", ">=": ">="}
                    if op in cmp:
                        return ir.Compare(L, cmp[op], left, fixed)
                    if op in ("&&",):
                        return ir.BoolOp(L, "and", [left, fixed])
                    if op in ("||", "??"):
                        return ir.CondExpr(L, left, left, fixed)
                    if op in ("+", "-", "*", "/", "%"):
                        return ir.BinOp(L, op, left, fixed)
            return ir.Call(L, f"__attr__.{_t(prop)}", [self.expr(obj)])
        if t == "subscript_expression":
            obj, idx = n.child_by_field_name("object"), n.child_by_field_name("index")
            return ir.Index(L, self.expr(obj), self.expr(idx), "js")
        if t == "binary_expression":
            op = _t(n.child_by_field_name("operator"))
            a, b = n.child_by_field_name("left"), n.child_by_field_name("right")
            if op in ("+", "-", "*", "/", "%"):
                return ir.BinOp(L, op, self.expr(a), self.expr(b))
            if op in ("==", "==="):
                return ir.Compare(L, "==", self.expr(a), self.expr(b))
            if op in ("!=", "!=="):
                return ir.Compare(L, "!=", self.expr(a), self.expr(b))
            if op in ("<", "<=", ">", ">="):
                return ir.Compare(L, op, self.expr(a), self.expr(b))
            if op in ("||", "??"):
                # JS returns a VALUE: a || b  ==  a ? a : b   (?? approximated the same way)
                ea = self.expr(a)
                return ir.CondExpr(L, ea, ea, self.expr(b))
            if op == "&&":
                return ir.BoolOp(L, "and", [self.expr(a), self.expr(b)])
            return ir.Call(L, f"__op__{op}", [self.expr(a), self.expr(b)])
        if t == "unary_expression":
            op = _t(n.child_by_field_name("operator"))
            arg = n.child_by_field_name("argument")
            if op == "!":
                return ir.UnOp(L, "not", self.expr(arg))
            if op == "-":
                return ir.UnOp(L, "neg", self.expr(arg))
            if op == "+":
                return ir.Call(L, "Number", [self.expr(arg)])
            return ir.Call(L, f"__op__{op}", [self.expr(arg)])
        if t == "update_expression":
            tgt = self._target(n.child_by_field_name("argument"))
            return ir.step_expr(L, tgt, "+" if "++" in _t(n) else "-", _t(n)[:2] in ("++", "--")) if tgt is not None \
                else ir.Call(L, "__opaque__", [])
        if t == "sequence_expression":
            kids = n.named_children
            return ir.Do(L, [s for x in kids[:-1] for s in self._stmt_expr(x, L)], self.expr(kids[-1]))
        if t == "ternary_expression":
            return ir.CondExpr(L, self.expr(n.child_by_field_name("condition")),
                               self.expr(n.child_by_field_name("consequence")),
                               self.expr(n.child_by_field_name("alternative")))
        if t in ("call_expression", "new_expression"):
            fn = n.child_by_field_name("function") or n.child_by_field_name("constructor")
            args, kwargs = self._args(n.child_by_field_name("arguments"))
            if fn is None:
                return ir.Call(L, "__opaque__", args)
            d = self.dotted(fn)
            if d is not None:
                return ir.Call(L, d, args, kwargs)
            if fn.type == "member_expression":
                obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
                return ir.Call(L, f"__method__.{_t(prop)}", [self.expr(obj)] + args, kwargs)
            return ir.Call(L, "__opaque__", [self.expr(fn)] + args)
        if t == "array":
            return ir.ListLit(L, [self.expr(c) for c in n.named_children if c.type != "comment"])
        if t == "object":
            vals, keys = [], []
            for p in n.named_children:
                if p.type == "pair":
                    v, k = p.child_by_field_name("value"), p.child_by_field_name("key")
                    if v is not None and v.type not in FUNC_NODES:
                        vals.append(self.expr(v))
                        keys.append("s:" + (self._string(k) if k.type == "string" else _t(k))
                                    if k is not None and k.type in ("string", "property_identifier", "number") else None)
                elif p.type in ("shorthand_property_identifier", "spread_element"):
                    vals.append(self.expr(p) if p.type == "spread_element" else ir.Name(_line(p), _t(p)))
                    keys.append(None if p.type == "spread_element" else "s:" + _t(p))
            obj = ir.Call(L, "__obj__", vals)
            obj.keys = keys
            return obj
        if t in FUNC_NODES:
            return ir.Name(L, f"__fnref__:<anon>@{self.rel}:{L}.{n.start_point[1]}")      # the function registered by parse_ts_into
        if t in ("class", "class_expression"):
            return ir.Call(L, "__fn__", [])
        if t in ("assignment_expression", "augmented_assignment_expression"):
            return ir.as_expr(L, self._stmt_expr(n, L), self.expr(n.child_by_field_name("right")))
        if t.startswith("jsx_"):
            return ir.Call(L, "__jsx__", [])
        raise UnsupportedTs(t)

    def _string(self, n):
        out = []
        for ch in n.named_children:
            if ch.type == "string_fragment":
                out.append(_t(ch))
            elif ch.type == "escape_sequence":
                out.append(_unescape(_t(ch)))
        return "".join(out)

    # ------------------------------------------------------------------ statements
    def block(self, n):
        if n is None:
            return []
        if n.type == "statement_block":
            out = []
            for c in n.named_children:
                out += self.stmt(c)
            return out
        return self.stmt(n)

    def stmt(self, n):
        try:
            return self._stmt(n)
        except UnsupportedTs as e:
            self._warn(n, f"unsupported statement: {e}")
            return [ir.ExprStmt(_line(n), ir.Call(_line(n), "__unknown_stmt__", self._operands(n)))]
        except RecursionError:
            return []

    def _bind(self, pattern, value, L):
        """Assignments for a declaration / destructuring pattern."""
        if pattern is None:
            return []
        t = pattern.type
        if t in ("identifier", "shorthand_property_identifier_pattern"):
            return [ir.Assign(L, ir.Name(L, _t(pattern)), value)] if value is not None else []
        if value is None:
            return []
        out = []
        if not isinstance(value, ir.Name):
            tmp = self._fresh()
            out.append(ir.Assign(L, ir.Name(L, tmp), value))
            value = ir.Name(L, tmp)
        if t == "object_pattern":
            for p in pattern.named_children:
                if p.type == "shorthand_property_identifier_pattern":
                    out.append(ir.Assign(L, ir.Name(L, _t(p)), ir.Name(L, f"{value.id}.{_t(p)}")))
                elif p.type == "pair_pattern":
                    k, v = p.child_by_field_name("key"), p.child_by_field_name("value")
                    out += self._bind(v, ir.Name(L, f"{value.id}.{_t(k).strip(chr(39) + chr(34))}"), L)
                elif p.type == "object_assignment_pattern":
                    left = p.child_by_field_name("left")
                    if left is not None:
                        out.append(ir.Assign(L, ir.Name(L, _t(left)), ir.Name(L, f"{value.id}.{_t(left)}")))
                elif p.type == "rest_pattern" and p.named_children:
                    out.append(ir.Assign(L, ir.Name(L, _t(p.named_children[0])), value))
        elif t == "array_pattern":
            for i, p in enumerate(c for c in pattern.named_children):
                if p.type == "rest_pattern" and p.named_children:
                    out.append(ir.Assign(L, ir.Name(L, _t(p.named_children[0])), value))
                else:
                    out += self._bind(p, ir.Index(L, value, ir.Const(L, i), "js"), L)
        elif t == "assignment_pattern":
            out += self._bind(pattern.child_by_field_name("left"), value, L)
        return out

    def _target(self, n):
        if n.type == "subscript_expression":
            return ir.Index(_line(n), self.expr(n.child_by_field_name("object")),
                            self.expr(n.child_by_field_name("index")), "js")
        d = self.dotted(n)
        return ir.Name(_line(n), d) if d is not None else None

    def _stmt(self, n):
        L, t = _line(n), n.type
        if t in ("comment", "empty_statement", "import_statement", "type_alias_declaration", "interface_declaration",
                 "enum_declaration", "abstract_class_declaration", "class_declaration", "function_declaration",
                 "generator_function_declaration", "module", "ambient_declaration", "debugger_statement",
                 "internal_module", "declare_statement"):
            return []
        if t == "export_statement":
            out = []
            for c in n.named_children:
                if c.type in ("lexical_declaration", "variable_declaration"):
                    out += self.stmt(c)
            return out
        if t == "statement_block":
            return self.block(n)
        if t in ("lexical_declaration", "variable_declaration"):
            out = []
            for d in n.named_children:
                if d.type != "variable_declarator":
                    continue
                v = d.child_by_field_name("value")
                if v is not None and v.type in FUNC_NODES:
                    continue                                   # registered as a function
                out += self._bind(d.child_by_field_name("name"), self.expr(v) if v is not None else None, L)
            return out
        if t == "expression_statement":
            e = n.named_children[0] if n.named_children else None
            if e is None:
                return []
            if e.type == "assignment_expression":
                left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
                if right is not None and right.type in FUNC_NODES:
                    return []
                if left.type in ("object_pattern", "array_pattern"):
                    return self._bind(left, self.expr(right), L)
                tgt = self._target(left)
                return [ir.Assign(L, tgt, self.expr(right))] if tgt is not None else [ir.ExprStmt(L, self.expr(right))]
            if e.type == "augmented_assignment_expression":
                left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
                op = _t(e.child_by_field_name("operator"))[:-1]
                tgt = self._target(left)
                if tgt is None:
                    return [ir.ExprStmt(L, self.expr(right))]
                if op in ("+", "-", "*", "/", "%"):
                    return [ir.Assign(L, tgt, ir.BinOp(L, op, self.expr(left), self.expr(right)))]
                if op in ("??", "||"):
                    return [ir.Assign(L, tgt, ir.BoolOp(L, "or", [self.expr(left), self.expr(right)]))]
                return [ir.Assign(L, tgt, ir.Call(L, "__opaque__", [self.expr(left), self.expr(right)]))]
            if e.type == "update_expression":
                arg = e.child_by_field_name("argument")
                tgt = self._target(arg) if arg is not None else None
                if tgt is None:
                    return []
                op = "+" if "++" in _t(e) else "-"
                return [ir.Assign(L, tgt, ir.BinOp(L, op, self.expr(arg), ir.Const(L, 1)))]
            if e.type == "sequence_expression":
                out = []
                for c in e.named_children:
                    out += self._stmt_expr(c, L)
                return out
            return [ir.ExprStmt(L, self.expr(e))]
        if t == "if_statement":
            cond = self.expr(n.child_by_field_name("condition"))
            then = self.block(n.child_by_field_name("consequence"))
            alt = n.child_by_field_name("alternative")
            orelse = []
            if alt is not None:
                for c in alt.named_children:
                    orelse += self.block(c)
            return [ir.If(L, cond, then, orelse)]
        if t == "while_statement":
            return [ir.While(L, self.expr(n.child_by_field_name("condition")), self.block(n.child_by_field_name("body")))]
        if t == "do_statement":
            body = self.block(n.child_by_field_name("body"))
            return body + [ir.While(L, self.expr(n.child_by_field_name("condition")), list(body))]
        if t == "for_statement":
            init = n.child_by_field_name("initializer")
            cond = n.child_by_field_name("condition")
            inc = n.child_by_field_name("increment")
            out = self.stmt(init) if init is not None and init.type != ";" else []
            c = ir.Const(L, True)
            if cond is not None and cond.type not in (";",):
                ce = cond.named_children[0] if cond.type == "expression_statement" and cond.named_children else cond
                if ce.type != ";":
                    c = self.expr(ce)
            body = self.block(n.child_by_field_name("body"))
            if inc is not None:
                body = body + self._stmt_expr(inc, L)
            return out + [ir.While(L, c, body)]
        if t == "for_in_statement":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            is_of = any(_t(c) == "of" for c in n.children if not c.is_named)
            seq = self.expr(right)
            sname = self._fresh("__seq")
            idx = self._fresh("__it")
            out = [ir.Assign(L, ir.Name(L, sname), seq), ir.Assign(L, ir.Name(L, idx), ir.Const(L, 0))]
            item = ir.Index(L, ir.Name(L, sname), ir.Name(L, idx), "js") if is_of else ir.Call(L, "__key__", [ir.Name(L, sname)])
            pat = left
            if left is not None and left.type in ("lexical_declaration", "variable_declaration"):
                decl = next((d for d in left.named_children if d.type == "variable_declarator"), None)
                pat = decl.child_by_field_name("name") if decl is not None else None
            body = self._bind(pat, item, L) + self.block(n.child_by_field_name("body"))
            body.append(ir.Assign(L, ir.Name(L, idx), ir.BinOp(L, "+", ir.Name(L, idx), ir.Const(L, 1))))
            return out + [ir.While(L, ir.Compare(L, "<", ir.Name(L, idx), ir.Call(L, "len", [ir.Name(L, sname)])), body)]
        if t == "return_statement":
            kids = [c for c in n.named_children if c.type != "comment"]
            return [ir.Return(L, self.expr(kids[0]) if kids else None)]
        if t == "throw_statement":
            return [ir.Raise(L)]
        if t == "try_statement":
            body = self.block(n.child_by_field_name("body"))
            fin, h = n.child_by_field_name("finalizer"), n.child_by_field_name("handler")
            hs = []
            if h is not None:
                p = h.child_by_field_name("parameter")
                hs = [(_t(p) if p is not None and p.type == "identifier" else None,
                       self.block(h.child_by_field_name("body")))]
            return ir.lower_try(L, body, hs, self.block(fin.named_children[-1]) if fin is not None and
                                fin.named_children else [])
        if t == "switch_statement":
            val = self.expr(n.child_by_field_name("value"))
            groups = []
            body = n.child_by_field_name("body")
            for c in body.named_children if body is not None else []:
                if c.type not in ("switch_case", "switch_default"):
                    continue
                kids = [x for x in c.named_children[1 if c.type == "switch_case" else 0:] if x.type != "comment"]
                stmts = []
                for s in kids:
                    if s.type != "break_statement":
                        stmts += self.stmt(s)
                jumps = bool(kids) and kids[-1].type in ("break_statement", "return_statement", "throw_statement",
                                                         "continue_statement")
                lab = self.expr(c.child_by_field_name("value") or c.named_children[0]) if c.type == "switch_case" else None
                groups.append(([lab], stmts, jumps))
            return ir.lower_switch(L, val, groups)
        if t == "break_statement":
            return [ir.Break(L)]
        if t == "continue_statement":
            return [ir.Continue(L)]
        if t == "labeled_statement":
            b = n.child_by_field_name("body")
            return self.stmt(b) if b is not None else []
        raise UnsupportedTs(t)

    def _stmt_expr(self, e, L):
        """An expression used as a statement (for-loop increments, sequences)."""
        class _Wrap:
            pass
        if e.type == "update_expression":
            arg = e.child_by_field_name("argument")
            tgt = self._target(arg) if arg is not None else None
            if tgt is None:
                return []
            op = "+" if "++" in _t(e) else "-"
            return [ir.Assign(L, tgt, ir.BinOp(L, op, self.expr(arg), ir.Const(L, 1)))]
        if e.type in ("assignment_expression", "augmented_assignment_expression"):
            left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
            tgt = self._target(left)
            if tgt is None:
                return []
            if e.type == "assignment_expression":
                return [ir.Assign(L, tgt, self.expr(right))]
            op = _t(e.child_by_field_name("operator"))[:-1]
            return [ir.Assign(L, tgt, ir.BinOp(L, op if op in "+-*/%" else "+", self.expr(left), self.expr(right)))]
        return [ir.ExprStmt(L, self.expr(e))]

    # ------------------------------------------------------------------ functions
    def params(self, fn_node):
        ps, pre = [], []
        pn = fn_node.child_by_field_name("parameters")
        if pn is None:
            single = fn_node.child_by_field_name("parameter")       # x => ...
            if single is not None:
                ps.append(ir.Param(_t(single), "unknown"))
            return ps, pre
        for i, p in enumerate(pn.named_children):
            if p.type not in ("required_parameter", "optional_parameter", "identifier", "assignment_pattern",
                              "object_pattern", "array_pattern", "rest_pattern"):
                continue
            pat = p.child_by_field_name("pattern") if p.type.endswith("_parameter") else p
            if pat is None:
                continue
            if pat.type == "this":
                continue
            if pat.type == "rest_pattern" and pat.named_children:
                pat, more = pat.named_children[0], True
            else:
                more = False
            if pat.type == "identifier":
                ps.append(ir.Param(_t(pat), "unknown", rest=more))
            else:
                name = f"__arg{i}"
                ps.append(ir.Param(name, "unknown"))
                pre += self._bind(pat, ir.Name(_line(p), name), _line(p))
        return ps, pre

    def function(self, node, name, cls=None, decorators=(), qual=None, param_kind=None):
        ps, pre = self.params(node)
        if param_kind:
            ps = [ir.Param(p.name, param_kind, rest=p.rest) for p in ps]
        body = node.child_by_field_name("body")
        if body is None:
            stmts = []
        elif body.type == "statement_block":
            stmts = self.block(body)
        else:
            stmts = [ir.Return(_line(body), self.expr(body))]
        return ir.Function(name, ps, pre + stmts, _line(node), cls, file=self.path,
                           decorators=list(decorators), qualname=qual or name)


def _unescape(s):
    return {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\'": "'", '\\"': '"', "\\\\": "\\", "\\`": "`"}.get(s, s[1:] if s.startswith("\\") else s)


# ---------------------------------------------------------------------- program
def _tool_info(low, call):
    """(label, handler node) if `call` registers a tool that an AI agent can call: server.tool("x", schema, fn),
    server.registerTool("x", {...}, fn), setRequestHandler(CallToolRequestSchema, fn), tool({execute: fn})."""
    fn, args = call.child_by_field_name("function"), call.child_by_field_name("arguments")
    if fn is None or args is None or not args.named_children:
        return None
    kids = [a for a in args.named_children if a.type != "comment"]
    name = _t(fn.child_by_field_name("property")) if fn.type == "member_expression" else _t(fn)
    if not kids:
        return None
    if name == "setRequestHandler" and len(kids) >= 2 and re.match(r"(CallTool|ReadResource|GetPrompt)", _t(kids[0])):
        return f"TOOL {_t(kids[0]).replace('RequestSchema', '')}", kids[-1]
    if name in ("tool", "registerTool", "registerResource", "registerPrompt", "resource", "prompt") \
            and fn.type == "member_expression" and kids[0].type in ("string", "template_string") and len(kids) >= 2 \
            and (kids[-1].type in FUNC_NODES or kids[-1].type in ("identifier", "member_expression")):
        return f"TOOL {_t(kids[0]).strip(chr(39) + chr(34) + '`')}", kids[-1]
    if name in ("tool", "createTool", "addTool") and kids[-1].type == "object":
        title, h, schema = "", None, False
        for p in kids[-1].named_children:
            key = _t(p.child_by_field_name("key")).strip("'\"") if p.type == "pair" else \
                _t(p.child_by_field_name("name")) if p.type == "method_definition" else ""
            schema = schema or key in ("parameters", "inputSchema", "description", "schema")
            if key == "name":
                title = _t(p.child_by_field_name("value")).strip("'\"")
            if key in ("execute", "handler", "run"):
                h = p.child_by_field_name("value") if p.type == "pair" else p
        if h is not None and schema:
            return f"TOOL {title or name}", h
    return None


def _route_info(low, call):
    """(verb, path, middleware names) if `call` is router.<verb>("/path", ..., handler)."""
    fn = call.child_by_field_name("function")
    if fn is None or fn.type != "member_expression":
        return None
    prop = _t(fn.child_by_field_name("property")).lower()
    if prop not in HTTP_VERBS:
        return None
    args = call.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return None
    first = args.named_children[0]
    if first.type not in ("string", "template_string"):
        return None
    obj = low.dotted(fn.child_by_field_name("object")) or ""
    path = low._string(first) if first.type == "string" else _t(first).strip("`")
    mws = []
    for a in args.named_children[1:]:
        if a.type == "call_expression":
            d = low.dotted(a.child_by_field_name("function"))
            if d:
                inner = _t(a.child_by_field_name("arguments"))[1:-1].strip()
                short = inner[:80] + (" ... .strict()" if len(inner) > 80 and ".strict()" in inner[80:] else "")
                mws.append(f"{d}({short})" if inner and inner not in ("[]", "{}") else d)
        elif a.type in ("identifier", "member_expression"):
            d = low.dotted(a)
            if d:
                mws.append(d)
        elif a.type == "array":
            for x in a.named_children:
                d = low.dotted(x.child_by_field_name("function") if x.type == "call_expression" else x)
                if d:
                    mws.append(d)
    return prop.upper(), path, mws, obj


def _decorator_names(low, decos):
    out = []
    for d in decos:
        inner = d.named_children[0] if d.named_children else None
        if inner is None:
            continue
        target = inner.child_by_field_name("function") if inner.type == "call_expression" else inner
        name = low.dotted(target) if target is not None else None
        if name:
            out.append(name)
    return out


def parse_ts_into(mod: ir.Module, path: str, root: str = "") -> None:
    """Add the functions and classes of a TS/JS file to the program `mod`."""
    if not AVAILABLE:
        raise RuntimeError("tree-sitter is not installed: pip install tree-sitter tree-sitter-typescript")
    src = open(path, "rb").read()
    lang = "tsx" if path.endswith((".tsx", ".jsx")) else "ts"
    tree = Parser(_LANGS[lang]).parse(src)
    mod.files[path] = src.decode("utf-8", "replace").splitlines()
    low = _Lower(mod, path)
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    low.rel = rel
    named_routes, tool_routes = [], []

    def add_function(fn, anon=False, node=None):
        p = node.parent if node is not None else None
        while p is not None and p.type not in FUNC_NODES and p.type not in ("function_declaration", "method_definition"):
            p = p.parent
        fn.nested = anon or p is not None            # it sees the variables of the function around it
        key = fn.name
        if key in mod.functions:
            key = f"{fn.name}@{rel}:{fn.line}"
        mod.functions[key] = fn

    def visit(n, cls=None, pending_decos=()):
        t = n.type
        if t in ("class_declaration", "class", "abstract_class_declaration", "class_expression"):
            name_node = n.child_by_field_name("name")
            cname = _t(name_node) if name_node is not None else f"<class>@{_line(n)}"
            body = n.child_by_field_name("body")
            methods, fields, decos = {}, [], []
            class_decos = _decorator_names(low, [c for c in n.children if c.type == "decorator"])
            if n.parent is not None and n.parent.type == "export_statement":
                class_decos += _decorator_names(low, [c for c in n.parent.children if c.type == "decorator"])
            for c in body.named_children if body is not None else []:
                if c.type == "decorator":
                    decos.append(c)
                    continue
                if c.type == "method_definition":
                    mname = _t(c.child_by_field_name("name")).lstrip("#")
                    if mname == "constructor":
                        mname = "__init__"
                    fn = low.function(c, mname, cname, _decorator_names(low, decos) + class_decos, f"{cname}.{mname}")
                    methods[mname] = fn
                    for inner in c.named_children:
                        visit_children_only(inner, cname)
                elif c.type in ("public_field_definition", "field_definition"):
                    nm, val = c.child_by_field_name("name"), c.child_by_field_name("value")
                    if nm is not None and val is not None:
                        if val.type in FUNC_NODES:
                            fn = low.function(val, _t(nm), cname, _decorator_names(low, decos), f"{cname}.{_t(nm)}")
                            methods[_t(nm)] = fn
                            visit_children_only(val, cname)
                        else:
                            fields.append(ir.Assign(_line(c), ir.Name(_line(c), f"self.{_t(nm).lstrip('#')}"),
                                                    low.expr(val)))
                    elif val is not None:
                        visit(val, cname)
                decos = []
            if fields:
                init = methods.get("__init__")
                if init is None:
                    methods["__init__"] = ir.Function("__init__", [], fields, _line(n), cname, file=path,
                                                      qualname=f"{cname}.__init__")
                else:
                    init.body = fields + init.body
            key = cname if cname not in mod.classes else f"{rel}:{cname}"
            mod.classes[key] = methods
            return
        if t in ("function_declaration", "generator_function_declaration"):
            nm = n.child_by_field_name("name")
            add_function(low.function(n, _t(nm) if nm is not None else f"<anon>@{_line(n)}"), node=n)
            visit_children_only(n, cls)
            return
        if t == "variable_declarator":
            v = n.child_by_field_name("value")
            nm = n.child_by_field_name("name")
            if v is not None and v.type in FUNC_NODES and nm is not None and nm.type == "identifier":
                add_function(low.function(v, _t(nm)), node=n)
                visit_children_only(v, cls)
                return
        if t == "call_expression":
            tool = _tool_info(low, n)
            if tool is not None:
                label, h = tool
                if h.type in FUNC_NODES:
                    add_function(low.function(h, label, None, ["route:TOOL"], label))
                    for a in n.child_by_field_name("arguments").named_children:
                        if a.id == h.id:
                            visit_children_only(a, cls)
                        elif h.parent.id != a.id and not (a.type == "object" and h.start_byte >= a.start_byte
                                                          and h.end_byte <= a.end_byte):
                            visit(a, cls)
                    return
                tool_routes.append((low.dotted(h) or "", label))
            info = _route_info(low, n)
            if info is not None:
                verb, rpath, mws, obj = info
                args = n.child_by_field_name("arguments")
                handlers = [a for a in args.named_children[1:] if a.type in FUNC_NODES]
                label = f"{verb} {rpath}"
                decos = [f"route:{verb}"] + mws + [m for ln, m in router_mws.get(obj, []) if ln < _line(n)]
                if handlers:
                    h = handlers[-1]
                    fn = low.function(h, label, None, decos, label, param_kind="state")
                    add_function(fn)
                    for a in args.named_children:
                        if a.id == h.id:
                            visit_children_only(a, cls)
                        else:
                            visit(a, cls)
                    return
                last = args.named_children[-1]
                if last.type in ("identifier", "member_expression"):
                    named_routes.append((low.dotted(last) or "", decos, label))
        if t in ("arrow_function", "function_expression", "function", "generator_function"):
            add_function(low.function(n, f"<anon>@{rel}:{_line(n)}.{n.start_point[1]}"), True)
        if t == "method_definition":
            nm = n.child_by_field_name("name")
            add_function(low.function(n, _t(nm) if nm is not None else f"<anon>@{_line(n)}"))
            visit_children_only(n, cls)
            return
        if t == "pair":
            v = n.child_by_field_name("value")
            k = n.child_by_field_name("key")
            if v is not None and v.type in FUNC_NODES and k is not None:
                add_function(low.function(v, _t(k).strip("'\"")))
                visit_children_only(v, cls)
                return
        for c in n.named_children:
            visit(c, cls)

    def visit_children_only(n, cls):
        for c in n.named_children:
            visit(c, cls)

    # router-level middlewares: router.use(auth) applies to the routes of `router` defined after it;
    # app.use("/api", auth, apiRouter) applies to every route of apiRouter
    route_objs, uses = set(), []

    def prescan(n):
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "member_expression":
                prop = _t(fn.child_by_field_name("property")).lower()
                obj = low.dotted(fn.child_by_field_name("object")) or ""
                if prop in HTTP_VERBS:
                    route_objs.add(obj)
                elif prop == "use":
                    args = n.child_by_field_name("arguments")
                    names = []
                    for a in args.named_children if args is not None else []:
                        if a.type == "call_expression":
                            d = low.dotted(a.child_by_field_name("function"))
                        elif a.type in ("identifier", "member_expression"):
                            d = low.dotted(a)
                        else:
                            d = None
                        if d:
                            names.append(d)
                    uses.append((obj, _line(n), names))
        for c in n.named_children:
            prescan(c)
    prescan(tree.root_node)
    router_mws = {}            # router object -> [(line, middleware)]
    for obj, line, names in uses:
        mws = [x for x in names if x not in route_objs]
        mounted = [x for x in names if x in route_objs]
        for m in mws:
            router_mws.setdefault(obj, []).append((line, m))
            for r in mounted:
                router_mws.setdefault(r, []).append((0, m))

    # module-level constants: const API = "/api/x"  (strings and numbers only)
    consts = mod.constants.setdefault(path, {})
    for top in tree.root_node.named_children:
        decl = top
        if top.type == "export_statement":
            decl = next((c for c in top.named_children if c.type == "lexical_declaration"), None)
        if decl is None or decl.type != "lexical_declaration" or not _t(decl).startswith("const"):
            continue
        for d in decl.named_children:
            if d.type != "variable_declarator":
                continue
            nm, v = d.child_by_field_name("name"), d.child_by_field_name("value")
            if nm is None or v is None or nm.type != "identifier":
                continue
            while v.type in ("as_expression", "satisfies_expression", "parenthesized_expression") and v.named_children:
                v = v.named_children[0]
            if v.type == "string":
                consts[_t(nm)] = low._string(v)
            elif v.type == "template_string" and not any(c.type == "template_substitution" for c in v.named_children):
                consts[_t(nm)] = "".join(_t(c) for c in v.named_children if c.type == "string_fragment")
            elif v.type == "number":
                try:
                    consts[_t(nm)] = int(_t(v), 0)
                except ValueError:
                    pass
    visit(tree.root_node)
    for hname, label in tool_routes:
        last = hname.split(".")[-1]
        for f in [f for f in mod.functions.values() if f.name == last and f.file == path][:1]:
            f.decorators = list(dict.fromkeys(f.decorators + ["route:TOOL"]))
            f.qualname = f"{label} -> {f.name}"
    for hname, decos, label in named_routes:
        last = hname.split(".")[-1]
        cands = [f for f in mod.functions.values() if f.name == last and f.file == path] or \
                [f for f in mod.functions.values() if f.name == last]
        if cands:
            f = cands[0]
            f.decorators = list(dict.fromkeys(f.decorators + decos))
            f.qualname = f"{label} -> {f.name}"
            f.params = [ir.Param(p.name, "state") for p in f.params]
    if tree.root_node.has_error:
        mod.warnings.append((path, 0, "syntax errors in the file: some parts were skipped"))
