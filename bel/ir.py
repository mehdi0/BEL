"""
Common, language-independent IR (Intermediate Representation).

Every frontend (C, Python, ...) translates its own AST into these nodes.
The engine works ONLY on this IR: it is the standardised "map".

Language-specific semantics that matter for security are made explicit
in the nodes (e.g. Index.semantics = "c" or "python"), so there is a
single engine.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Optional


# ---------------------------------------------------------------- Expressions
@dataclass
class Expr:
    line: int = 0


@dataclass
class Const(Expr):
    value: Any = None            # int, bool, str, None


@dataclass
class Name(Expr):
    id: str = ""                 # dotted names too: "self.items", "os.system"


@dataclass
class Index(Expr):
    base: Expr = None
    index: Expr = None
    semantics: str = "c"         # "c": 0 <= i < len ; "python": -len <= i < len


@dataclass
class BinOp(Expr):
    op: str = "+"                # + - * / %
    left: Expr = None
    right: Expr = None


@dataclass
class UnOp(Expr):
    op: str = "not"              # not, neg
    operand: Expr = None


@dataclass
class Compare(Expr):
    op: str = "=="               # == != < <= > >= in notin
    left: Expr = None
    right: Expr = None


@dataclass
class BoolOp(Expr):
    op: str = "and"              # and, or
    values: list = field(default_factory=list)


@dataclass
class Call(Expr):
    func: str = ""               # dotted name: "strcpy", "self.db.execute"
    args: list = field(default_factory=list)
    kwargs: dict = field(default_factory=dict)


@dataclass
class ListLit(Expr):
    elems: list = field(default_factory=list)


@dataclass
class ListRepeat(Expr):          # [x] * n
    elem: Expr = None
    count: Expr = None


@dataclass
class StrConcat(Expr):           # f-string / explicit concatenation
    parts: list = field(default_factory=list)


@dataclass
class CondExpr(Expr):            # a if c else b  /  c ? a : b
    test: Expr = None
    a: Expr = None
    b: Expr = None


@dataclass
class Do(Expr):                  # statements inside an expression: (x = f()), i++; then the value
    body: list = field(default_factory=list)
    value: Expr = None


_NTMP = [0]


def _tmp(line):
    _NTMP[0] += 1
    return Name(line, f"__val{_NTMP[0]}")


def as_expr(line, stmts, fallback=None):
    """The value of an assignment used inside an expression, given the statements it lowers to."""
    i = next((k for k, s in enumerate(stmts) if isinstance(s, Assign)), None)
    if i is None:
        return Do(line, list(stmts), fallback) if stmts and fallback is not None else fallback or Call(line, "__opaque__", [])
    a = stmts[-1] if isinstance(stmts[-1], Assign) and isinstance(stmts[-1].target, Name) and len(stmts) > 1 \
        and stmts[-1].value is stmts[i].target else stmts[i]
    if isinstance(a.target, Name):
        return Do(line, list(stmts), a.target)
    t = _tmp(line)
    return Do(line, [Assign(line, t, a.value), Assign(line, a.target, t)] + [s for s in stmts if s is not a], t)


def step_expr(line, target, op, prefix):
    """++i / i++ / --i / i-- inside an expression."""
    inc = Assign(line, target, BinOp(line, op, target, Const(line, 1)))
    if prefix and isinstance(target, Name):
        return Do(line, [inc], target)
    t = _tmp(line)
    if prefix:
        return Do(line, [Assign(line, t, inc.value), Assign(line, target, t)], t)
    return Do(line, [Assign(line, t, target), inc], t)


def walk(x):
    """Every IR node below x (a node, a list or a dict)."""
    if isinstance(x, (list, tuple)):
        for y in x:
            yield from walk(y)
    elif isinstance(x, dict):
        for y in x.values():
            yield from walk(y)
    elif hasattr(x, "__dataclass_fields__"):
        yield x
        for k in x.__dataclass_fields__:
            yield from walk(getattr(x, k))


def has_do(x):
    return any(isinstance(n, Do) for n in walk(x))


# --------------------------------------------------------------- Statements
@dataclass
class Stmt:
    line: int = 0


@dataclass
class Decl(Stmt):
    name: str = ""
    kind: str = "int"            # int | str | charbuf | intarray
    size: Optional[int] = None   # capacity for charbuf / intarray
    ctype: str = ""              # C / C++ machine integer type: i8 i16 i32 i64 u8 u16 u32 u64 ("" = unknown)


@dataclass
class Assign(Stmt):
    target: Expr = None          # Name or Index
    value: Expr = None


@dataclass
class If(Stmt):
    cond: Expr = None
    then: list = field(default_factory=list)
    orelse: list = field(default_factory=list)


@dataclass
class While(Stmt):
    cond: Expr = None
    body: list = field(default_factory=list)


@dataclass
class Return(Stmt):
    value: Optional[Expr] = None


@dataclass
class Raise(Stmt):
    pass


@dataclass
class ExprStmt(Stmt):
    expr: Expr = None


@dataclass
class Break(Stmt):
    pass


@dataclass
class Continue(Stmt):
    pass


# ------------------------------------------------------------------ Units
@dataclass
class Param:
    name: str
    kind: str = "unknown"        # int | str | argv | unknown
    ctype: str = ""              # C / C++ machine integer type (see Decl)
    rest: bool = False           # takes all the remaining arguments (...a, *args)
    byref: bool = False          # the function assigns the caller's variable (PHP &$x, C# out, C++ T&, C *p = v)


@dataclass
class Function:
    name: str
    params: list
    body: list
    line: int = 0
    cls: Optional[str] = None    # owning class (Python)
    file: str = ""               # source file
    decorators: list = field(default_factory=list)
    qualname: str = ""           # qualified name (module.Class.method)
    nested: bool = False         # defined inside another function: it sees that function's variables
    outer_writes: set = field(default_factory=set)   # outer or global variables it assigns
    static: bool = False         # Java / C# static method: called through its class, not through any object
    overloads: list = field(default_factory=list)    # methods of the same class with the same name


def add_method(methods, name, fn):
    """Adds a method; an overload keeps its own entry, and the first one lists them all."""
    first = methods.get(name)
    if first is None:
        methods[name] = fn
        return
    first.overloads.append(fn)
    methods[f"{name}~{len(first.overloads) + 1}"] = fn


def pick_overload(fn, kinds):
    """The overload that fits the kinds of the arguments best: same number of parameters, then same kinds."""
    if fn is None or not fn.overloads:
        return fn

    def score(g):
        ps = [p for p in g.params if not p.name.startswith("__")]
        s = 0 if len(ps) == len(kinds) else 2 if ps and ps[-1].rest and len(kinds) >= len(ps) - 1 else 10
        for p, k in zip(ps, kinds):
            if p.kind in ("str", "int") and k in ("str", "int", "bool", "list") and k != p.kind:
                s += 1
        return s
    return min([fn, *fn.overloads], key=score)


@dataclass
class Module:
    """A program: one or more files of the same language, already translated to IR."""
    lang: str
    path: str
    functions: dict = field(default_factory=dict)     # name -> Function
    classes: dict = field(default_factory=dict)       # name -> {name: Function}
    files: dict = field(default_factory=dict)         # file -> source lines
    warnings: list = field(default_factory=list)      # unsupported constructs
    root: str = ""                                    # base folder (for relative paths)
    constants: dict = field(default_factory=dict)     # file -> {name: literal value} (module-level constants)
    global_writes: dict = field(default_factory=dict)  # file -> global variables that functions assign

    @property
    def source_lines(self):
        return self.files.get(self.path, [])

    def line_text(self, file_or_n, n: int = None) -> str:
        if n is None:                                  # compatibility: line_text(n)
            file, n = self.path, file_or_n
        else:
            file = file_or_n
        lines = self.files.get(file, [])
        if 1 <= n <= len(lines):
            return lines[n - 1].strip()
        return ""

    def raw_line(self, file: str, n: int):
        lines = self.files.get(file, [])
        return lines[n - 1].rstrip("\n") if 1 <= n <= len(lines) else None

    def rel(self, file: str) -> str:
        import os
        if self.root and file.startswith(self.root):
            return os.path.relpath(file, self.root)
        return file


# ----------------------------------------------------------- Pretty printer
def fmt(e) -> str:
    """Readable printing of an IR expression (used in reports and --dump-ir)."""
    if e is None:
        return "None"
    if isinstance(e, Const):
        return repr(e.value)
    if isinstance(e, Name):
        return e.id
    if isinstance(e, Index):
        return f"{fmt(e.base)}[{fmt(e.index)}]"
    if isinstance(e, BinOp):
        return f"({fmt(e.left)} {e.op} {fmt(e.right)})"
    if isinstance(e, UnOp):
        return f"{'not ' if e.op == 'not' else '-'}{fmt(e.operand)}"
    if isinstance(e, Compare):
        op = "not in" if e.op == "notin" else e.op
        return f"{fmt(e.left)} {op} {fmt(e.right)}"
    if isinstance(e, BoolOp):
        return "(" + f" {e.op} ".join(fmt(v) for v in e.values) + ")"
    if isinstance(e, Call):
        return f"{e.func}({', '.join(fmt(a) for a in e.args)})"
    if isinstance(e, ListLit):
        return "[" + ", ".join(fmt(x) for x in e.elems) + "]"
    if isinstance(e, ListRepeat):
        return f"[{fmt(e.elem)}] * {fmt(e.count)}"
    if isinstance(e, StrConcat):
        return " ++ ".join(fmt(p) for p in e.parts)
    if isinstance(e, CondExpr):
        return f"({fmt(e.a)} if {fmt(e.test)} else {fmt(e.b)})"
    if isinstance(e, Do):
        if len(e.body) == 1 and isinstance(e.body[0], Assign) and e.value is e.body[0].target:
            return f"({fmt(e.value)} := {fmt(e.body[0].value)})"
        return "{" + "; ".join(x.split("  ", 1)[-1].strip() for x in dump_stmts(e.body)) + f"; {fmt(e.value)}" + "}"
    return type(e).__name__


def dump_stmts(stmts, indent=0) -> list:
    out = []
    pad = "  " * indent
    for s in stmts:
        tag = f"L{s.line:<4}"
        if isinstance(s, Decl):
            sz = f"[{s.size}]" if s.size is not None else ""
            out.append(f"{tag}{pad}DECL {s.kind} {s.name}{sz}")
        elif isinstance(s, Assign):
            out.append(f"{tag}{pad}ASSIGN {fmt(s.target)} := {fmt(s.value)}")
        elif isinstance(s, If):
            out.append(f"{tag}{pad}IF {fmt(s.cond)}")
            out += dump_stmts(s.then, indent + 1)
            if s.orelse:
                out.append(f"{'':5}{pad}ELSE")
                out += dump_stmts(s.orelse, indent + 1)
        elif isinstance(s, While):
            out.append(f"{tag}{pad}WHILE {fmt(s.cond)}")
            out += dump_stmts(s.body, indent + 1)
        elif isinstance(s, Return):
            out.append(f"{tag}{pad}RETURN {fmt(s.value) if s.value else ''}")
        elif isinstance(s, Raise):
            out.append(f"{tag}{pad}RAISE")
        elif isinstance(s, ExprStmt):
            out.append(f"{tag}{pad}EVAL {fmt(s.expr)}")
        elif isinstance(s, Break):
            out.append(f"{tag}{pad}BREAK")
        elif isinstance(s, Continue):
            out.append(f"{tag}{pad}CONTINUE")
    return out


def dump_module(m: Module) -> str:
    lines = [f"MODULE lang={m.lang} path={m.path}"]
    for f in m.functions.values():
        ps = ", ".join(f"{p.name}:{p.kind}" for p in f.params)
        lines.append(f"\nFUNCTION {f.name}({ps})")
        lines += dump_stmts(f.body, 1)
    for cname, methods in m.classes.items():
        lines.append(f"\nCLASS {cname}")
        for f in methods.values():
            ps = ", ".join(f"{p.name}:{p.kind}" for p in f.params)
            lines.append(f"\n  METHOD {f.name}({ps})")
            lines += dump_stmts(f.body, 2)
    return "\n".join(lines)


_C_FIXED = {"size_t": "u64", "ssize_t": "i64", "uintptr_t": "u64", "intptr_t": "i64", "ptrdiff_t": "i64",
            "off_t": "i64", "uint8_t": "u8", "int8_t": "i8", "uint16_t": "u16", "int16_t": "i16", "uint32_t": "u32",
            "int32_t": "i32", "uint64_t": "u64", "int64_t": "i64", "bool": "u8", "_Bool": "u8", "u_int": "u32",
            "uint": "u32", "DWORD": "u32", "BYTE": "u8", "WORD": "u16"}


# C data model: "lp64" (Linux, macOS: long is 64 bits) or "llp64" (Windows: long is 32 bits, long long 64).
# Set from the spec ("data_model", or "path_platform": "windows") before the front ends run.
DATA_MODEL = "lp64"


def c_int_type(text) -> str:
    """Machine integer type of a C / C++ type name under DATA_MODEL: i8 ... u64, or "" if not an integer."""
    if isinstance(text, (list, tuple)):
        text = " ".join(text)
    words = [w for w in str(text).replace("std::", "").split() if w not in ("const", "volatile", "static", "register",
                                                                             "extern", "inline", "constexpr", "&")]
    t = " ".join(words)
    if t in _C_FIXED:
        return _C_FIXED[t]
    unsigned = "unsigned" in words
    rest = [w for w in words if w not in ("signed", "unsigned", "int")]
    if rest == ["char"]:
        width = 8
    elif rest == ["short"]:
        width = 16
    elif rest and all(w == "long" for w in rest):
        width = 32 if DATA_MODEL == "llp64" and len(rest) == 1 else 64
    elif not rest and words:
        width = 32
    else:
        return ""
    return ("u" if unsigned else "i") + str(width)


def lower_switch(L, value, groups):
    """switch -> chain of ifs, with fall-through. `groups` is the list, in source order, of
    (labels, statements, jumps): labels are case values (None for default), jumps is True when the group ends
    with break / return / throw / continue. A group that does not jump runs into the next one, so
    `case 'C': case 'D': body` gives both labels the same code."""
    eff, nxt = [None] * len(groups), []
    for i in range(len(groups) - 1, -1, -1):
        _, stmts, jumps = groups[i]
        eff[i] = list(stmts) if jumps else list(stmts) + nxt
        nxt = eff[i]
    cases, default = [], []
    for (labels, _, _), code in zip(groups, eff):
        for cv in labels:
            if cv is None:
                default = code
            else:
                cases.append((cv, code))
    out = default
    for cv, code in reversed(cases):
        out = [If(L, Compare(L, "==", value, cv), code, out)]
    return out


def names_read(stmts) -> set:
    """Every variable name that appears in a list of statements."""
    out = set()

    def walk(x):
        if isinstance(x, Name):
            out.add(x.id.split(".")[0])
        elif isinstance(x, Call) and "." in x.func and not x.func.startswith("__"):
            out.add(x.func.split(".")[0])
        if isinstance(x, (list, tuple)):
            for y in x:
                walk(y)
        elif isinstance(x, dict):
            for y in x.values():
                walk(y)
        elif hasattr(x, "__dataclass_fields__"):
            for k in x.__dataclass_fields__:
                walk(getattr(x, k))
    walk(stmts)
    return out


def names_assigned(stmts) -> set:
    out = set()
    for x in walk(stmts):
        if isinstance(x, Assign):
            t = x.target
            while isinstance(t, Index):
                t = t.base
            if isinstance(t, Name):
                out.add(t.id.split(".")[0])
    return out


def lower_try(L, body, handlers, fin=()):
    """try / catch / finally. `handlers` is a list of (variable name or None, statements). An exception can start
    anywhere in the body, so a handler is entered from two states: before the body did anything (a sanitizer that
    failed left the raw value in place), and, when the handler uses something the body assigns, after the body's
    assignments."""
    if not handlers:
        return list(body) + list(fin)
    done = names_assigned(body)
    out = list(body)
    for var, h in reversed(handlers):
        code = ([Assign(L, Name(L, var), Call(L, "__exception__", []))] if var else []) + list(h)
        if (names_read(h) & done) and body:
            code = [If(L, Call(L, "__raises__", []), list(body), [])] + code
        out = [If(L, Call(L, "__raises__", []), code, out)]
    return out + list(fin)
