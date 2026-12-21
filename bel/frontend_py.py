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

    def _warn(self, n, what):
        self.w.append((self.path, getattr(n, "lineno", 0), what))

    def _opaque(self, n, args=()):
        return ir.Call(getattr(n, "lineno", 0), "__opaque__", list(args))

    # ------------------------------------------------------------ expressions
    def expr(self, n):
        try:
            return self._expr(n)
        except UnsupportedPy as e:
            self._warn(n, f"unsupported expression: {e}")
            return self._opaque(n)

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
            if isinstance(n.func, ast.Attribute) and _has_call(n.func.value):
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
            return self._opaque(n, [self.expr(g.iter) for g in n.generators])
        if isinstance(n, ast.Dict):
            # dict literal: an object whose values keep their own identity (NoSQL operator injection)
            return ir.Call(L, "__obj__", [self.expr(v) for v in n.values if v is not None])
        if isinstance(n, (ast.Await, ast.Yield, ast.YieldFrom)):
            return self.expr(n.value) if n.value is not None else ir.Const(L, None)
        if isinstance(n, ast.NamedExpr):
            return self.expr(n.value)
        if isinstance(n, ast.Lambda):
            return self._opaque(n)
        raise UnsupportedPy(type(n).__name__)

    # ------------------------------------------------------------ statements
    def stmts(self, body) -> list:
        out = []
        for s in body:
            try:
                out += self.stmt(s)
            except UnsupportedPy as e:
                self._warn(s, f"unsupported statement: {e}")
        return out

    def stmt(self, n) -> list:
        L = getattr(n, "lineno", 0)
        if isinstance(n, ast.Expr):
            if isinstance(n.value, ast.Constant):     # docstring
                return []
            return [ir.ExprStmt(L, self.expr(n.value))]
        if isinstance(n, ast.Assign):
            val = self.expr(n.value)
            out = []
            for t in n.targets:
                if isinstance(t, (ast.Tuple, ast.List)):
                    for i, el in enumerate(t.elts):
                        if isinstance(el, ast.Starred):
                            el = el.value
                        out.append(ir.Assign(L, self.expr(el),
                                             ir.Index(L, val, ir.Const(L, i), "python_unpack")))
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
                             self.stmts(n.body) +
                             [ir.Assign(L, idx, ir.BinOp(L, "+", idx, ir.Const(L, 1)))])]
        if isinstance(n, ast.Return):
            return [ir.Return(L, self.expr(n.value) if n.value is not None else None)]
        if isinstance(n, ast.Raise):
            return [ir.Raise(L)]
        if isinstance(n, ast.Assert):
            return [ir.If(L, ir.UnOp(L, "not", self.expr(n.test)), [ir.Raise(L)], [])]
        if isinstance(n, ast.Try) or type(n).__name__ == "TryStar":
            return self.stmts(n.body) + self.stmts(n.orelse) + self.stmts(n.finalbody)
        if isinstance(n, (ast.With, ast.AsyncWith)):
            out = []
            for item in n.items:
                ctx = self.expr(item.context_expr)
                if item.optional_vars is not None and isinstance(item.optional_vars, (ast.Name, ast.Attribute)):
                    out.append(ir.Assign(L, self.expr(item.optional_vars), ctx))
                else:
                    out.append(ir.ExprStmt(L, ctx))
            return out + self.stmts(n.body)
        if isinstance(n, ast.Break):
            return [ir.Break(L)]
        if isinstance(n, ast.Continue):
            return [ir.Continue(L)]
        if isinstance(n, (ast.Pass, ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal,
                          ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Delete)):
            return []
        raise UnsupportedPy(type(n).__name__)

    def function(self, fd, cls=None, modname="") -> ir.Function:
        params = [ir.Param(a.arg, "unknown") for a in fd.args.posonlyargs + fd.args.args + fd.args.kwonlyargs]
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
        f = ir.Function(fd.name, params, self.stmts(fd.body), fd.lineno, cls,
                        file=self.path, decorators=decos, qualname=q)
        f.http_routes = _http_routes(fd)
        return f


_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "delete": "DELETE", "patch": "PATCH"}


def _http_routes(fd):
    """Metodo e path dai decoratori stile Flask / FastAPI: @app.route("/x", methods=["POST"]), @app.get("/x").
    Servono solo a costruire il template di richiesta del finding, non toccano l'analisi."""
    out = []
    for d in fd.decorator_list:
        if not isinstance(d, ast.Call) or not d.args or not isinstance(d.args[0], ast.Constant) or not isinstance(d.args[0].value, str):
            continue
        attr = d.func.attr if isinstance(d.func, ast.Attribute) else getattr(d.func, "id", "")
        path = d.args[0].value
        if not path.startswith("/"):
            continue
        # <int:id> (Flask) e {id} (FastAPI) diventano {id}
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
    mname = _modname(path, root)
    consts = mod.constants.setdefault(path, {})
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, int)) \
                and not isinstance(node.value.value, bool):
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
