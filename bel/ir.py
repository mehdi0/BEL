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


# --------------------------------------------------------------- Statements
@dataclass
class Stmt:
    line: int = 0


@dataclass
class Decl(Stmt):
    name: str = ""
    kind: str = "int"            # int | str | charbuf | intarray
    size: Optional[int] = None   # capacity for charbuf / intarray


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
