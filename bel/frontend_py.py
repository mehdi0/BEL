"""
Python -> IR frontend.

Tolerant of real-world code: unsupported constructs do not stop the analysis;
they are replaced by opaque (conservative) values and counted in
module.warnings.

Python indexing semantics (negative indexes are valid) is made explicit:
Index(semantics="python").
"""
import ast
import os

from . import ir


class UnsupportedPy(Exception):
    pass


def _dotted(n) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return _dotted(n.value) + "." + n.attr
    raise UnsupportedPy(type(n).__name__)


def _has_call(n) -> bool:
    while isinstance(n, ast.Attribute):
        n = n.value
    return isinstance(n, (ast.Call, ast.Subscript))


_BINOPS = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/",
           ast.FloorDiv: "/", ast.Mod: "%"}
_CMPOPS = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=",
           ast.Gt: ">", ast.GtE: ">=", ast.In: "in", ast.NotIn: "notin",
           ast.Is: "==", ast.IsNot: "!="}


class _Lower:
    def __init__(self, warnings: list, path: str):
        self.tmp = 0
        self.w = warnings
        self.path = path
        self.mod, self.scope, self.outer = None, [], set()
        self.hoist = []            # assignments made inside expressions (walrus), emitted before the statement

    def _warn(self, n, what):
        self.w.append((self.path, getattr(n, "lineno", 0), what))

    def _opaque(self, n, args=()):
        return ir.Call(getattr(n, "lineno", 0), "__opaque__", list(args))

    # ------------------------------------------------------------ expressions
    def _sub_exprs(self, n):
        out = []
        for c in ast.iter_child_nodes(n):
            if isinstance(c, ast.expr):
                try:
                    out.append(self.expr(c))
                except Exception:
                    pass
        return out

    def expr(self, n):
        try:
            return self._expr(n)
        except UnsupportedPy as e:
            self._warn(n, f"unsupported expression: {e}")
            # keep the sub-expressions: their taint and the sinks inside them still reach the engine
            return ir.Call(getattr(n, "lineno", 0), "__unknown__", self._sub_exprs(n))

    def _expr(self, n):
        L = getattr(n, "lineno", 0)
        if isinstance(n, ast.Constant):
            v = n.value
            if isinstance(v, bytes):
                v = v.decode("latin-1")
            if isinstance(v, float):
                v = int(v)
            return ir.Const(L, v)
        if isinstance(n, ast.Attribute) and _has_call(n.value):
            return ir.Call(L, "__attr__." + n.attr, [self.expr(n.value)])
        if isinstance(n, (ast.Name, ast.Attribute)):
            try:
                return ir.Name(L, _dotted(n))
            except UnsupportedPy:
                return ir.Call(L, "__attr__." + getattr(n, "attr", "?"), [self.expr(n.value)])
        if isinstance(n, ast.Subscript):
            if isinstance(n.slice, ast.Slice):
                return ir.Call(L, "__slice__", [self.expr(n.value)])
            return ir.Index(L, self.expr(n.value), self.expr(n.slice), "python")
        if isinstance(n, ast.BinOp):
            if isinstance(n.op, ast.Mult) and isinstance(n.left, ast.List) and len(n.left.elts) == 1:
                return ir.ListRepeat(L, self.expr(n.left.elts[0]), self.expr(n.right))
            op = _BINOPS.get(type(n.op))
            if op is None:
                return self._opaque(n, [self.expr(n.left), self.expr(n.right)])
            return ir.BinOp(L, op, self.expr(n.left), self.expr(n.right))
        if isinstance(n, ast.UnaryOp):
            if isinstance(n.op, ast.Not):
                return ir.UnOp(L, "not", self.expr(n.operand))
            if isinstance(n.op, ast.USub):
                return ir.UnOp(L, "neg", self.expr(n.operand))
            return self.expr(n.operand)
        if isinstance(n, ast.BoolOp):
            return ir.BoolOp(L, "and" if isinstance(n.op, ast.And) else "or",
                             [self.expr(v) for v in n.values])
        if isinstance(n, ast.Compare):
            parts, left = [], n.left
            for op, right in zip(n.ops, n.comparators):
                parts.append(ir.Compare(L, _CMPOPS[type(op)], self.expr(left), self.expr(right)))
                left = right
            return parts[0] if len(parts) == 1 else ir.BoolOp(L, "and", parts)
        if isinstance(n, ast.Call):
            kw = {k.arg: self.expr(k.value) for k in n.keywords if k.arg}
            for k in n.keywords:
                if k.arg is None:                     # f(**obj): keep the unpacked object (mass assignment)
                    kw["**"] = self.expr(k.value)
            args = [self.expr(a.value if isinstance(a, ast.Starred) else a) for a in n.args]
            if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Constant) \
                    and isinstance(n.func.value.value, str) and n.func.attr == "format":
                # "...{}...".format(x): the constant concatenated with the arguments
                return ir.StrConcat(L, [ir.Const(L, n.func.value.value)] +
                                    [ir.Call(L, "str", [a]) for a in args + list(kw.values())])
            if isinstance(n.func, ast.Attribute) and (_has_call(n.func.value) or isinstance(n.func.value, (
                    ast.Dict, ast.List, ast.Tuple, ast.Set, ast.JoinedStr, ast.BinOp, ast.IfExp, ast.BoolOp, ast.Constant,
                    ast.ListComp, ast.DictComp, ast.SetComp, ast.GeneratorExp))):
                return ir.Call(L, "__method__." + n.func.attr, [self.expr(n.func.value)] + args, kw)
            try:
                fname = _dotted(n.func)
            except UnsupportedPy:
                fname = "__opaque__"
            return ir.Call(L, fname, args, kw)
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            return ir.ListLit(L, [self.expr(e.value if isinstance(e, ast.Starred) else e) for e in n.elts])
        if isinstance(n, ast.JoinedStr):
            parts = []
            for v in n.values:
                if isinstance(v, ast.Constant):
                    parts.append(ir.Const(L, str(v.value)))
                elif isinstance(v, ast.FormattedValue):
                    parts.append(ir.Call(L, "str", [self.expr(v.value)]))
            return ir.StrConcat(L, parts or [ir.Const(L, "")])
        if isinstance(n, ast.IfExp):
            return ir.CondExpr(L, self.expr(n.test), self.expr(n.body), self.expr(n.orelse))
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            # comprehensions: opaque value inheriting the taint of the source sequence
            parts = [n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]
            named = [w.target.id for p in parts + [c for g in n.generators for c in g.ifs] for w in ast.walk(p)
                     if isinstance(w, ast.NamedExpr)]
            if named:                                 # [last := x for x in xs]: last holds an element of xs
                src = ir.Call(L, "__opaque__", [self.expr(g.iter) for g in n.generators])
                return ir.Do(L, [ir.Assign(L, ir.Name(L, x), src) for x in named], src)
            return self._opaque(n, [self.expr(g.iter) for g in n.generators] + [self.expr(p) for p in parts])
        if isinstance(n, ast.Dict):
            # dict literal: an object whose values keep their own identity (NoSQL operator injection)
            # an attacker can also choose a key; `keys` lets the engine read constant keys exactly
            c = ir.Call(L, "__obj__", [self.expr(v) for v in n.values] +
                        [self.expr(k) for k in n.keys if k is not None and not isinstance(k, ast.Constant)])
            c.keys = [("s:" + k.value if isinstance(k.value, str) else f"i:{k.value}")
                      if isinstance(k, ast.Constant) and type(k.value) in (str, int) else None for k in n.keys]
            return c
        if isinstance(n, (ast.Await, ast.Yield, ast.YieldFrom)):
            return self.expr(n.value) if n.value is not None else ir.Const(L, None)
        if isinstance(n, ast.NamedExpr):
            # (name := value): the assignment happens before the statement that contains it
            return ir.as_expr(L, [ir.Assign(L, ir.Name(L, n.target.id), self.expr(n.value))])
        if isinstance(n, ast.Lambda):
            return ir.Name(L, "__fnref__:" + self.nested(n)) if self.mod is not None else self._opaque(n)
        raise UnsupportedPy(type(n).__name__)

    # ------------------------------------------------------------ statements
    def stmts(self, body) -> list:
        out = []
        for s in body:
            saved, self.hoist = self.hoist, []
            try:
                lowered = self.stmt(s)
            except UnsupportedPy as e:
                self._warn(s, f"unsupported statement: {e}")
                lowered = self._unsupported_stmt(s)
            pre, self.hoist = self.hoist, saved
            if pre and lowered and isinstance(lowered[-1], ir.While):
                # a walrus in a loop condition runs again before every test
                lowered[-1].body = list(lowered[-1].body) + [ir.Assign(a.line, a.target, a.value) for a in pre]
            out += pre + lowered
        return out

    def _unsupported_stmt(self, s):
        """A statement BEL cannot lower: evaluate its sub-expressions (sinks inside are still checked) and give
        every name it assigns a value of unknown provenance, instead of silently keeping the old value."""
        L = getattr(s, "lineno", 0)
        ops = []
        for c in ast.walk(s):
            if isinstance(c, ast.Call):
                try:
                    ops.append(self.expr(c))
                except Exception:
                    pass
        out = [ir.ExprStmt(L, ir.Call(L, "__unknown_stmt__", ops))]
        for name in sorted({c.id for c in ast.walk(s) if isinstance(c, ast.Name) and isinstance(c.ctx, ast.Store)}):
            out.append(ir.Assign(L, ir.Name(L, name), ir.Call(L, "__unknown__", [])))
        return out

    def _unpack(self, t, val, L):
        """a, (b, c), *d = val"""
        out, star = [], False
        for i, el in enumerate(t.elts):
            if isinstance(el, ast.Starred):
                el, star = el.value, True
            src = ir.Call(L, "__opaque__", [val]) if star else ir.Index(L, val, ir.Const(L, i), "python_unpack")
            if isinstance(el, (ast.Tuple, ast.List)):
                self.tmp += 1
                nm = ir.Name(L, f"__rhs{self.tmp}")
                out += [ir.Assign(L, nm, src)] + self._unpack(el, nm, L)
            else:
                out.append(ir.Assign(L, self.expr(el), src))
        return out

    def _match(self, n):
        """match / case (Python 3.10) -> chain of ifs; patterns other than values, | and captures are unknown
        conditions, so every branch is explored."""
        L = n.lineno
        subj = self.expr(n.subject)

        def cond(p):
            if isinstance(p, ast.MatchValue):
                return ir.Compare(L, "==", subj, self.expr(p.value)), []
            if isinstance(p, ast.MatchSingleton):
                return ir.Compare(L, "==", subj, ir.Const(L, p.value)), []
            if isinstance(p, ast.MatchAs) and p.pattern is None:
                binds = [ir.Assign(L, ir.Name(L, p.name), subj)] if p.name else []
                return ir.Const(L, True), binds
            if isinstance(p, ast.MatchAs):
                c, b = cond(p.pattern)
                return c, b + ([ir.Assign(L, ir.Name(L, p.name), subj)] if p.name else [])
            if isinstance(p, ast.MatchOr):
                parts = [cond(x) for x in p.patterns]
                return ir.BoolOp(L, "or", [c for c, _ in parts]), [a for _, b in parts for a in b]
            names = sorted({c.name for c in ast.walk(p) if isinstance(c, ast.MatchAs) and c.name} |
                           {c.rest for c in ast.walk(p) if isinstance(c, ast.MatchMapping) and c.rest} |
                           {c.name for c in ast.walk(p) if isinstance(c, ast.MatchStar) and c.name})
            # sequence / mapping / class patterns: captured names take parts of the subject (same taint)
            return ir.Call(L, "__opaque__", []), [ir.Assign(L, ir.Name(L, x), ir.Call(L, "__unknown__", [subj]))
                                                  for x in names]

        out = []
        for case in reversed(n.cases):
            c, binds = cond(case.pattern)
            body = binds + self.stmts(case.body)
            if case.guard is not None:
                body = binds + [ir.If(L, self.expr(case.guard), self.stmts(case.body), out)]
            out = [ir.If(L, c, body, out)]
        return out

    def stmt(self, n) -> list:
        L = getattr(n, "lineno", 0)
        if type(n).__name__ == "Match":
            return self._match(n)
        if isinstance(n, ast.Expr):
            if isinstance(n.value, (ast.Yield, ast.YieldFrom)) and n.value.value is not None:
                y = ir.Name(L, "__yielded__")
                return [ir.Assign(L, y, ir.Call(L, "__opaque__", [y, self.expr(n.value.value)]))]
            if isinstance(n.value, ast.Constant):     # docstring
                return []
            return [ir.ExprStmt(L, self.expr(n.value))]
        if isinstance(n, ast.Assign):
            val = self.expr(n.value)
            out = []
            if any(isinstance(t, (ast.Tuple, ast.List)) for t in n.targets) and not isinstance(val, ir.Name):
                self.tmp += 1                          # a, b = b, a: the right side is read before any assignment
                out.append(ir.Assign(L, ir.Name(L, f"__rhs{self.tmp}"), val))
                val = ir.Name(L, f"__rhs{self.tmp}")
            for t in n.targets:
                if isinstance(t, (ast.Tuple, ast.List)):
                    out += self._unpack(t, val, L)
                else:
                    out.append(ir.Assign(L, self.expr(t), val))
            return out
        if isinstance(n, ast.AnnAssign):
            if n.value is None:
                return []
            return [ir.Assign(L, self.expr(n.target), self.expr(n.value))]
        if isinstance(n, ast.AugAssign):
            tgt = self.expr(n.target)
            op = _BINOPS.get(type(n.op), "+")
            return [ir.Assign(L, tgt, ir.BinOp(L, op, tgt, self.expr(n.value)))]
        if isinstance(n, ast.If):
            return [ir.If(L, self.expr(n.test), self.stmts(n.body), self.stmts(n.orelse))]
        if isinstance(n, ast.While):
            return [ir.While(L, self.expr(n.test), self.stmts(n.body))]
        if isinstance(n, (ast.For, ast.AsyncFor)):
            tgt = self.expr(n.target) if isinstance(n.target, (ast.Name, ast.Attribute)) else ir.Name(L, "__fortarget__")
            it = n.iter
            if isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.func.id == "range" and it.args:
                a = [self.expr(x) for x in it.args]
                start, stop = (ir.Const(L, 0), a[0]) if len(a) == 1 else (a[0], a[1])
                return [ir.Assign(L, tgt, start),
                        ir.While(L, ir.Compare(L, "<", tgt, stop),
                                 self.stmts(n.body) +
                                 [ir.Assign(L, tgt, ir.BinOp(L, "+", tgt, ir.Const(L, 1)))])]
            self.tmp += 1
            idx = ir.Name(L, f"__it{self.tmp}")
            seq = self.expr(it)
            return [ir.Assign(L, idx, ir.Const(L, 0)),
                    ir.While(L, ir.Compare(L, "<", idx, ir.Call(L, "len", [seq])),
                             [ir.Assign(L, tgt, ir.Index(L, seq, idx, "python_iter"))] +
                             (self._unpack(n.target, tgt, L) if isinstance(n.target, (ast.Tuple, ast.List)) else []) +
                             self.stmts(n.body) +
                             [ir.Assign(L, idx, ir.BinOp(L, "+", idx, ir.Const(L, 1)))])]
        if isinstance(n, ast.Return):
            return [ir.Return(L, self.expr(n.value) if n.value is not None else None)]
        if isinstance(n, ast.Raise):
            return [ir.Raise(L)]
        if isinstance(n, ast.Assert):
            return [ir.If(L, ir.UnOp(L, "not", self.expr(n.test)), [ir.Raise(L)], [])]
        if isinstance(n, ast.Try) or type(n).__name__ == "TryStar":
            return ir.lower_try(L, self.stmts(n.body) + self.stmts(n.orelse),
                                [(h.name, self.stmts(h.body)) for h in n.handlers], self.stmts(n.finalbody))
        if isinstance(n, (ast.With, ast.AsyncWith)):
            out = []
            for item in n.items:
                ctx = self.expr(item.context_expr)
                ov = item.optional_vars
                if ov is not None and isinstance(ov, (ast.Name, ast.Attribute)):
                    out.append(ir.Assign(L, self.expr(ov), ctx))
                elif ov is not None and isinstance(ov, (ast.Tuple, ast.List)):
                    # with f() as (a, b): each name takes a part of the context value (same taint)
                    out.append(ir.ExprStmt(L, ctx))
                    for i, el in enumerate(ov.elts):
                        if isinstance(el, (ast.Name, ast.Attribute)):
                            out.append(ir.Assign(L, self.expr(el), ir.Index(L, ctx, ir.Const(L, i), "python")))
                else:
                    out.append(ir.ExprStmt(L, ctx))
            return out + self.stmts(n.body)
        if isinstance(n, ast.Break):
            return [ir.Break(L)]
        if isinstance(n, ast.Continue):
            return [ir.Continue(L)]
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and self.mod is not None:
            return [ir.Assign(L, ir.Name(L, n.name), ir.Name(L, "__fnref__:" + self.nested(n)))]
        if isinstance(n, (ast.Pass, ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal,
                          ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Delete)):
            return []
        raise UnsupportedPy(type(n).__name__)

    def nested(self, fd) -> str:
        """A function (or lambda) defined inside another one: a function of its own, that sees the outer variables."""
        self.tmp += 1
        outer = self.scope[-1] if self.scope else ""
        name = getattr(fd, "name", "<lambda>")
        key = f"{outer}.<locals>.{name}@{fd.lineno}.{self.tmp}"
        if isinstance(fd, ast.Lambda):
            a = fd.args
            fn = ir.Function(name, [ir.Param(x.arg, "unknown") for x in a.posonlyargs + a.args + a.kwonlyargs],
                             [ir.Return(fd.lineno, self.expr(fd.body))], fd.lineno, None, file=self.path, qualname=key)
        else:
            fn = self.function(fd, None, outer)
        fn.nested = True
        self.mod.functions[key] = fn
        return key

    def function(self, fd, cls=None, modname="") -> ir.Function:
        params = [ir.Param(a.arg, "unknown") for a in fd.args.posonlyargs + fd.args.args]
        if fd.args.vararg is not None:
            params.append(ir.Param(fd.args.vararg.arg, "unknown", rest=True))
        params += [ir.Param(a.arg, "unknown") for a in fd.args.kwonlyargs]
        if cls and params and params[0].name in ("self", "cls"):
            params = params[1:]
        decos = []
        for d in fd.decorator_list:
            target = d.func if isinstance(d, ast.Call) else d
            try:
                decos.append(_dotted(target))
            except UnsupportedPy:
                pass
        q = ".".join(x for x in (modname, cls, fd.name) if x)
        self.scope.append(q)
        saved, self.outer = self.outer, {x for s in _own_nodes(fd) if isinstance(s, (ast.Global, ast.Nonlocal))
                                         for x in s.names}
        gen = any(isinstance(s, (ast.Yield, ast.YieldFrom)) for s in _own_nodes(fd))
        body = self.stmts(fd.body)
        if gen:                                      # a generator returns the sequence of what it yields
            body = [ir.Assign(fd.lineno, ir.Name(fd.lineno, "__yielded__"), ir.ListLit(fd.lineno, []))] + body + \
                   [ir.Return(fd.lineno, ir.Name(fd.lineno, "__yielded__"))]
        f = ir.Function(fd.name, params, body, fd.lineno, cls,
                        file=self.path, decorators=decos, qualname=q)
        f.http_routes = _http_routes(fd)
        f.outer_writes, self.outer = self.outer, saved
        self.scope.pop()
        return f


def _own_nodes(fd):
    """Nodes of a function body, without the functions defined inside it."""
    todo = list(fd.body)
    while todo:
        x = todo.pop()
        yield x
        if not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            todo.extend(ast.iter_child_nodes(x))


_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH"}


def _http_routes(fd):
    """Method and path from Flask / FastAPI decorators: @app.route("/x", methods=["POST"]), @app.get("/x").
    Used only to build the request template of a finding: the analysis does not depend on it."""
    out = []
    for d in fd.decorator_list:
        if not isinstance(d, ast.Call) or not d.args or not isinstance(d.args[0], ast.Constant) or not isinstance(d.args[0].value, str):
            continue
        attr = d.func.attr if isinstance(d.func, ast.Attribute) else getattr(d.func, "id", "")
        path = d.args[0].value
        if not path.startswith("/"):
            continue
        # <int:id> (Flask) and {id} (FastAPI) become {id}
        path = __import__("re").sub(r"<(?:[^:>]+:)?([^>]+)>", r"{\1}", path)
        if attr in _VERBS:
            out.append((_VERBS[attr], path))
        elif attr in ("route", "api_route"):
            methods = ["GET"]
            for kw in d.keywords:
                if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    methods = [e.value.upper() for e in kw.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)] or ["GET"]
            for m in methods:
                out.append((m, path))
    return out


def _modname(path: str, root: str) -> str:
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    rel = rel[:-3] if rel.endswith(".py") else rel
    parts = [p for p in rel.replace(os.sep, "/").split("/") if p not in ("", ".")]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def parse_py_into(mod: ir.Module, path: str, root: str = "") -> None:
    """Add the functions and classes of a Python file to the program `mod`."""
    src = open(path, encoding="utf-8", errors="replace").read()
    tree = ast.parse(src, filename=path)
    mod.files[path] = src.splitlines()
    low = _Lower(mod.warnings, path)
    low.mod = mod
    written = {x for n in ast.walk(tree) if isinstance(n, ast.Global) for x in n.names}
    mod.global_writes[path] = written
    mname = _modname(path, root)
    consts = mod.constants.setdefault(path, {})
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, int)) \
                and not isinstance(node.value.value, bool) and node.targets[0].id not in written:
            consts[node.targets[0].id] = node.value.value
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn = low.function(node, None, mname)
            key = fn.name if fn.name not in mod.functions else fn.qualname
            mod.functions[key] = fn
        elif isinstance(node, ast.ClassDef):
            methods = {}
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods[item.name] = low.function(item, node.name, mname)
            key = node.name if node.name not in mod.classes else f"{mname}.{node.name}"
            mod.classes[key] = methods


def parse_py(path: str) -> ir.Module:
    mod = ir.Module("python", path)
    parse_py_into(mod, path)
    return mod
