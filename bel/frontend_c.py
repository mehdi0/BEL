"""
C -> IR frontend.

Built for real-world code, where system headers are not available:
  1. strips comments and directives (#include, #if...), expands simple #defines;
  2. adds a prelude with the most common standard types (size_t, uint8_t, FILE...);
  3. REPAIR: if the parser stops on an unknown identifier used as a type
     (e.g. `my_handle_t h;`), it adds `typedef int my_handle_t;` and retries;
  4. PER-FUNCTION FALLBACK: if the whole file still cannot be parsed, it extracts
     the individual functions and parses them one by one.
Whatever is unsupported does not stop the analysis: it becomes an opaque
(conservative) value and is counted in module.warnings.
"""
import re

from pycparser import c_parser, c_ast

from . import ir

PRELUDE_TYPES = """
typedef unsigned long size_t; typedef long ssize_t; typedef long off_t; typedef int pid_t;
typedef unsigned int uid_t; typedef unsigned int gid_t; typedef unsigned int mode_t;
typedef long time_t; typedef long ptrdiff_t; typedef long intptr_t; typedef unsigned long uintptr_t;
typedef signed char int8_t; typedef short int16_t; typedef int int32_t; typedef long long int64_t;
typedef unsigned char uint8_t; typedef unsigned short uint16_t; typedef unsigned int uint32_t;
typedef unsigned long long uint64_t; typedef unsigned int socklen_t; typedef int sig_atomic_t;
typedef struct _FILE FILE; typedef struct _DIR DIR; typedef struct _sqlite3 sqlite3;
typedef int va_list; typedef int wchar_t; typedef int locale_t; typedef long clock_t;
typedef struct _jmp jmp_buf; typedef int pthread_t; typedef int pthread_mutex_t;
"""

_TOKENS = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/|//[^\n]*', re.S)
_GNU = [
    (re.compile(r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)"), ""),
    (re.compile(r"\b(__extension__|__inline__|__inline|inline|__restrict__|__restrict|restrict|"
                r"__volatile__|register|_Noreturn|__thread|_Thread_local|extern\s+\"C\")\b"), ""),
    (re.compile(r"\b__asm__\s*\([^;]*\)"), ""),
    (re.compile(r"\bbool\b"), "int"), (re.compile(r"\btrue\b"), "1"), (re.compile(r"\bfalse\b"), "0"),
    (re.compile(r"\bNULL\b"), "0"), (re.compile(r"\b_Bool\b"), "int"),
    (re.compile(r"\bstatic_assert\s*\([^;]*\)\s*;"), ""),
]


def _strip_comments(src: str) -> str:
    def repl(m):
        t = m.group(0)
        if t.startswith(("/*", "//")):
            return "\n" * t.count("\n")      # keeps line numbers
        return t
    return _TOKENS.sub(repl, src)


def _preprocess(src: str) -> str:
    src = _strip_comments(src)
    # joins lines continued with '\' while keeping the line count
    src = re.sub(r"\\\n", " \n", src)
    out, defines = [], {}
    in_directive = False
    for line in src.splitlines():
        stripped = line.lstrip()
        m = re.match(r"\s*#\s*define\s+([A-Za-z_]\w*)\s+([^\s(][^\n]*?)\s*$", line)
        if m and "(" not in m.group(1):
            val = m.group(2).strip()
            if re.fullmatch(r"[-+]?\w+|\"[^\"]*\"|'.'|\(?[-+]?\d+[uUlL]*\)?", val):
                defines[m.group(1)] = val
        if stripped.startswith("#") or in_directive:
            in_directive = line.rstrip().endswith("\\")
            out.append("")
            continue
        for k, v in defines.items():
            if k in line:
                line = re.sub(rf"\b{k}\b", v, line)
        for rx, rep in _GNU:
            line = rx.sub(rep, line)
        out.append(line)
    return "\n".join(out)


def _unescape(s: str) -> str:
    try:
        return bytes(s, "utf-8").decode("unicode_escape")
    except Exception:
        return s


class _Lower:
    def __init__(self, line_map, path, warnings):
        self.ptrs = set()
        self.addr, self.deref = {}, set()
        self.map = line_map          # line in the parsed text -> line in the original file
        self.path = path
        self.w = warnings

    def ln(self, node) -> int:
        if node is None or node.coord is None:
            return 0
        return self.map(node.coord.line)

    def _warn(self, n, what):
        self.w.append((self.path, self.ln(n), what))

    def _opaque(self, n, args=()):
        return ir.Call(self.ln(n), "__opaque__", list(args))

    def _unknown(self, n):
        """A construct the front end does not support: keep its sub-expressions (their taint, the sinks inside)."""
        ops = []
        for _, c in (n.children() if hasattr(n, "children") else []):
            try:
                ops.append(self.expr(c))
            except Exception:
                pass
        return ir.Call(self.ln(n), "__unknown__", ops)

    # ------------------------------------------------------------ expressions
    def expr(self, n):
        L = self.ln(n)
        if isinstance(n, c_ast.Constant):
            v = n.value
            if n.type == "string":
                return ir.Const(L, _unescape(v[1:-1]))
            if n.type == "char":
                s = _unescape(v[1:-1])
                return ir.Const(L, ord(s[0]) if s else 0)
            try:
                return ir.Const(L, int(v.rstrip("uUlL"), 0))
            except ValueError:
                try:
                    return ir.Const(L, int(float(v.rstrip("fFlL"))))
                except ValueError:
                    return self._opaque(n)
        if isinstance(n, c_ast.ID):
            return ir.Name(L, n.name)
        if isinstance(n, c_ast.ArrayRef):
            return ir.Index(L, self.expr(n.name), self.expr(n.subscript), "c")
        if isinstance(n, c_ast.StructRef):
            base = self._dotted(n)
            if base:
                return ir.Name(L, base)
            return self._opaque(n, [self.expr(n.name)])
        if isinstance(n, c_ast.BinaryOp):
            op = n.op
            if op in ("&&", "||"):
                return ir.BoolOp(L, "and" if op == "&&" else "or",
                                 [self.expr(n.left), self.expr(n.right)])
            if op in ("==", "!=", "<", "<=", ">", ">="):
                return ir.Compare(L, op, self.expr(n.left), self.expr(n.right))
            if op in ("+", "-", "*", "/", "%"):
                return ir.BinOp(L, op, self.expr(n.left), self.expr(n.right))
            bit = {"<<": "__shl__", ">>": "__shr__", "&": "__band__", "|": "__bor__", "^": "__bxor__"}.get(op)
            if bit:                         # shifts and bitwise operators: modelled in engine._bitop
                return ir.Call(L, bit, [self.expr(n.left), self.expr(n.right)])
            return self._opaque(n, [self.expr(n.left), self.expr(n.right)])
        if isinstance(n, c_ast.UnaryOp):
            if n.op == "!":
                return ir.UnOp(L, "not", self.expr(n.expr))
            if n.op == "-":
                return ir.UnOp(L, "neg", self.expr(n.expr))
            if n.op == "sizeof":
                return ir.Call(L, "sizeof", [self.expr(n.expr)] if not isinstance(n.expr, c_ast.Typename) else [])
            if n.op in ("&", "*", "+"):
                return self.expr(n.expr)          # pointers: approximation
            if n.op in ("p++", "++", "p--", "--"):
                tgt = self.expr(n.expr)
                if isinstance(tgt, (ir.Name, ir.Index)) and not self._pointer(n.expr):
                    return ir.step_expr(L, tgt, "+" if "+" in n.op else "-", n.op in ("++", "--"))
                return tgt
            return self._opaque(n, [self.expr(n.expr)])
        if isinstance(n, c_ast.FuncCall):
            name = n.name.name if isinstance(n.name, c_ast.ID) else (self._dotted(n.name) or "__opaque__")
            args = [self.expr(a) for a in (n.args.exprs if n.args else [])]
            return ir.Call(L, name, args)
        if isinstance(n, c_ast.Cast):
            return self.expr(n.expr)
        if isinstance(n, c_ast.TernaryOp):
            return ir.CondExpr(L, self.expr(n.cond), self.expr(n.iftrue), self.expr(n.iffalse))
        if isinstance(n, c_ast.Assignment):
            # assignment used as an expression: (x = f()) != 0
            return ir.as_expr(L, self.stmt(n))
        if isinstance(n, c_ast.ExprList):
            if len(n.exprs or []) > 1:                       # (a, b): a for its effects, then b
                return ir.Do(L, [s for x in n.exprs[:-1] for s in self.block(x)], self.expr(n.exprs[-1]))
            return self.expr(n.exprs[-1]) if n.exprs else self._opaque(n)
        if isinstance(n, c_ast.Typename):
            return ir.Const(L, 8)
        return self._unknown(n)

    def _dotted(self, n):
        if isinstance(n, c_ast.ID):
            return n.name
        if isinstance(n, c_ast.StructRef):
            b = self._dotted(n.name)
            return f"{b}.{n.field.name}" if b else None
        if isinstance(n, c_ast.UnaryOp) and n.op == "*":
            return self._dotted(n.expr)
        if isinstance(n, c_ast.ArrayRef):
            b = self._dotted(n.name)
            return f"{b}[]" if b else None
        return None

    # ------------------------------------------------------------ statements
    def _decl(self, d):
        out = []
        L = self.ln(d)
        t = d.type
        if d.name is None or isinstance(t, c_ast.FuncDecl):
            return out
        if isinstance(t, c_ast.ArrayDecl):
            size = None
            if isinstance(t.dim, c_ast.Constant):
                try:
                    size = int(t.dim.value.rstrip("uUlL"), 0)
                except ValueError:
                    size = None
            inner = t.type
            base = inner.type.names if isinstance(inner, c_ast.TypeDecl) and hasattr(inner.type, "names") else []
            kind = "charbuf" if "char" in base else "intarray"
            if size is None:
                out.append(ir.Decl(L, d.name, "str"))
            else:
                out.append(ir.Decl(L, d.name, kind, size))
            return out
        if isinstance(t, c_ast.PtrDecl):
            self.ptrs.add(d.name)
            out.append(ir.Decl(L, d.name, "str"))
        else:
            names = t.type.names if isinstance(t, c_ast.TypeDecl) and hasattr(t.type, "names") else []
            out.append(ir.Decl(L, d.name, "int", None, ir.c_int_type(names)))
        if d.init is not None and not isinstance(d.init, c_ast.InitList):
            out.append(ir.Assign(L, ir.Name(L, d.name), self.expr(d.init)))
            if isinstance(d.init, c_ast.UnaryOp) and d.init.op == "&":
                self.point(d.name, d.init.expr)
        return out

    def _pointer(self, n):
        return isinstance(n, c_ast.ID) and n.name in self.ptrs or isinstance(n, c_ast.UnaryOp)

    # pointers to variables of the function: p = &x, then *p = v (or p->a = v) also changes x
    def point(self, name, target):
        x = self._dotted(target)
        if x and x != name:
            self.addr[name] = x

    def pointee(self, lvalue, tgt, val, L):
        if not isinstance(tgt, ir.Name):
            return []
        if isinstance(lvalue, c_ast.UnaryOp) and lvalue.op == "*":
            self.deref.add(tgt.id)
            if tgt.id in self.addr:
                return [ir.Assign(L, ir.Name(L, self.addr[tgt.id]), val)]
        root, _, rest = tgt.id.partition(".")
        if rest and root in self.addr:
            return [ir.Assign(L, ir.Name(L, f"{self.addr[root]}.{rest}"), val)]
        return []

    def block(self, n) -> list:
        try:
            return self.stmt(n)
        except Exception as e:                      # an odd construct does not stop everything
            self._warn(n, f"unsupported statement: {type(e).__name__}")
            return [ir.ExprStmt(self.ln(n), ir.Call(self.ln(n), "__unknown_stmt__", []))]

    def stmt(self, n) -> list:
        L = self.ln(n)
        if n is None:
            return []
        if isinstance(n, c_ast.Compound):
            out = []
            for item in (n.block_items or []):
                out += self.block(item)
            return out
        if isinstance(n, c_ast.Decl):
            return self._decl(n)
        if isinstance(n, c_ast.DeclList):
            out = []
            for d in n.decls:
                out += self._decl(d)
            return out
        if isinstance(n, c_ast.Assignment):
            tgt = self.expr(n.lvalue)
            val = self.expr(n.rvalue)
            if n.op != "=":
                op = n.op[:-1]
                val = ir.BinOp(L, op, tgt, val) if op in ("+", "-", "*", "/", "%") \
                    else ir.Call(L, "__opaque__", [tgt, val])
            if n.op == "=" and isinstance(tgt, ir.Name) and isinstance(n.rvalue, c_ast.UnaryOp) and n.rvalue.op == "&":
                self.point(tgt.id, n.rvalue.expr)
            if isinstance(tgt, (ir.Name, ir.Index)):
                return [ir.Assign(L, tgt, val)] + self.pointee(n.lvalue, tgt, val, L)
            return [ir.ExprStmt(L, val)]
        if isinstance(n, c_ast.UnaryOp) and n.op in ("p++", "++", "p--", "--"):
            tgt = self.expr(n.expr)
            op = "+" if "+" in n.op else "-"
            if isinstance(tgt, (ir.Name, ir.Index)):
                return [ir.Assign(L, tgt, ir.BinOp(L, op, tgt, ir.Const(L, 1)))]
            return []
        if isinstance(n, c_ast.If):
            return [ir.If(L, self.expr(n.cond), self.block(n.iftrue), self.block(n.iffalse))]
        if isinstance(n, c_ast.While):
            return [ir.While(L, self.expr(n.cond), self.block(n.stmt))]
        if isinstance(n, c_ast.DoWhile):
            body = self.block(n.stmt)
            # do { B } while (c)  ==  B; while (c) { B }
            return body + [ir.While(L, self.expr(n.cond), list(body))]
        if isinstance(n, c_ast.For):
            init = []
            if n.init is not None:
                init = self.block(n.init) if not isinstance(n.init, c_ast.DeclList) else self.stmt(n.init)
            cond = self.expr(n.cond) if n.cond is not None else ir.Const(L, 1)
            nxt = self.block(n.next) if n.next is not None else []
            body = self._continue_to(self.block(n.stmt), nxt)
            return init + [ir.While(L, cond, body + nxt)]
        if isinstance(n, c_ast.Switch):
            return self._switch(n)
        if isinstance(n, c_ast.Return):
            return [ir.Return(L, self.expr(n.expr) if n.expr is not None else None)]
        if isinstance(n, c_ast.Break):
            return [ir.Break(L)]
        if isinstance(n, c_ast.Continue):
            return [ir.Continue(L)]
        if isinstance(n, c_ast.FuncCall):
            return [ir.ExprStmt(L, self.expr(n))]
        if isinstance(n, c_ast.Label):
            return self.block(n.stmt)
        if isinstance(n, (c_ast.EmptyStatement, c_ast.Goto, c_ast.Pragma, c_ast.Typedef)):
            if isinstance(n, c_ast.Goto):
                self._warn(n, "goto not supported (ignored)")
            return []
        if isinstance(n, (c_ast.Cast, c_ast.ExprList, c_ast.BinaryOp, c_ast.TernaryOp, c_ast.ID,
                          c_ast.Constant, c_ast.StructRef, c_ast.ArrayRef)):
            return [ir.ExprStmt(L, self.expr(n))]
        self._warn(n, f"unsupported statement: {type(n).__name__}")
        u = self._unknown(n)
        return [ir.ExprStmt(L, ir.Call(L, "__unknown_stmt__", u.args))]

    def _continue_to(self, body, nxt):
        """In a for loop, 'continue' must also run the increment."""
        if not nxt:
            return body
        out = []
        for s in body:
            if isinstance(s, ir.Continue):
                out += list(nxt) + [s]
            elif isinstance(s, ir.If):
                out.append(ir.If(s.line, s.cond, self._continue_to(s.then, nxt),
                                 self._continue_to(s.orelse, nxt)))
            else:
                out.append(s)
        return out

    def _switch(self, n):
        """switch -> chain of ifs with C fall-through (see ir.lower_switch); a final 'break' ends a group."""
        L = self.ln(n)
        cond = self.expr(n.cond)
        groups = []
        items = n.stmt.block_items if isinstance(n.stmt, c_ast.Compound) else [n.stmt]

        def add(label, stmts):
            body = []
            for st_ in stmts or []:
                if isinstance(st_, (c_ast.Case, c_ast.Default)):      # case 1: case 2: ... (nested labels)
                    add(st_.expr if isinstance(st_, c_ast.Case) else None, st_.stmts)
                    return
                body += self.block(st_)
            last = (stmts or [None])[-1]
            jumps = isinstance(last, (c_ast.Break, c_ast.Return, c_ast.Continue, c_ast.Goto))
            groups.append(([self.expr(label) if label is not None else None],
                           [x for x in body if not isinstance(x, ir.Break)], jumps))

        for it in items or []:
            if isinstance(it, c_ast.Case):
                add(it.expr, it.stmts)
            elif isinstance(it, c_ast.Default):
                add(None, it.stmts)
        return ir.lower_switch(L, cond, groups)

    def function(self, fd: c_ast.FuncDef) -> ir.Function:
        decl = fd.decl
        params = []
        fargs = decl.type.args.params if getattr(decl.type, "args", None) else []
        for p in fargs:
            if isinstance(p, (c_ast.Typename, c_ast.EllipsisParam)) or getattr(p, "name", None) is None:
                continue
            t = p.type
            if isinstance(t, c_ast.PtrDecl) and isinstance(t.type, c_ast.PtrDecl):
                kind = "argv"
            elif isinstance(t, (c_ast.PtrDecl, c_ast.ArrayDecl)):
                kind = "str"
            else:
                kind = "int"
            names = t.type.names if isinstance(t, c_ast.TypeDecl) and hasattr(t.type, "names") else []
            params.append(ir.Param(p.name, kind, ir.c_int_type(names) if kind == "int" else ""))
        self.addr, self.deref = {}, set()
        self.ptrs = {p.name for p in params if p.kind in ("str", "argv")}
        body = self.block(fd.body)
        for p in params:
            p.byref = p.name in self.deref               # *p = v on a parameter: the caller's &x changes
        return ir.Function(decl.name, params, body, self.ln(fd), file=self.path, qualname=decl.name)


# ----------------------------------------------------------------- parsing
_ERR_IDENT = re.compile(r":(\d+):\d+: before: (\w+)")


def _try_parse(text: str, max_repairs: int = 40):
    """Parse; if it fails on an unknown identifier, declare it as a type and retry."""
    extra = []
    for _ in range(max_repairs):
        try:
            return c_parser.CParser().parse("".join(extra) + text, filename="<src>"), len(extra)
        except c_parser.ParseError as e:
            m = _ERR_IDENT.search(str(e))
            if not m:
                raise
            ident = m.group(2)
            line = f"typedef int {ident};\n"
            if line in extra or ident in ("if", "for", "while", "return", "else", "do", "switch"):
                raise
            extra.append(line)
    raise c_parser.ParseError("too many repairs")


def _split_functions(src: str):
    """Extract top-level function definitions (start line, text)."""
    out, depth, start, i, n = [], 0, None, 0, len(src)
    sig_start = 0
    while i < n:
        c = src[i]
        if c in "\"'":
            q = c
            i += 1
            while i < n and src[i] != q:
                i += 2 if src[i] == "\\" else 1
        elif c == "{":
            if depth == 0:
                start = i
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0 and start is not None:
                head = src[sig_start:start]
                if re.search(r"\)\s*$", head.strip() + "") or re.search(r"\)\s*$", head):
                    text = src[sig_start:i + 1]
                    line0 = src.count("\n", 0, sig_start)
                    out.append((line0, text))
                sig_start = i + 1
                start = None
            if depth < 0:
                depth = 0
        elif c == ";" and depth == 0:
            sig_start = i + 1
        i += 1
    return out


def parse_c_into(mod: ir.Module, path: str) -> None:
    raw = open(path, encoding="utf-8", errors="replace").read()
    mod.files[path] = raw.splitlines()
    src = _preprocess(raw)
    prelude_lines = PRELUDE_TYPES.count("\n")

    def add_funcs(ast, offset_fn):
        low = _Lower(offset_fn, path, mod.warnings)
        for ext in ast.ext:
            if isinstance(ext, c_ast.FuncDef):
                try:
                    fn = low.function(ext)
                except Exception as e:
                    mod.warnings.append((path, low.ln(ext), f"function skipped: {e}"))
                    continue
                if fn.name in mod.functions and mod.functions[fn.name].file != path:
                    mod.warnings.append((path, fn.line, f"duplicate function {fn.name} (kept the first one)"))
                    continue
                mod.functions[fn.name] = fn

    before = len(mod.functions)
    candidates = len(_split_functions(src))
    whole_ok = False
    try:
        ast, n_extra = _try_parse(PRELUDE_TYPES + src)
        add_funcs(ast, lambda l, k=prelude_lines + n_extra: max(0, l - k))
        whole_ok = True
    except Exception as e:
        first_error = str(e)[:120]

    if not whole_ok:
        # fallback: function by function
        ok = 0
        funcs = _split_functions(src)
        for line0, text in funcs:
            try:
                ast, n_extra = _try_parse(PRELUDE_TYPES + "\n" * 0 + text)
            except Exception:
                continue
            k = prelude_lines + n_extra
            add_funcs(ast, lambda l, k=k, base=line0: max(0, l - k + base))
            ok += 1
        if ok:
            mod.warnings.append((path, 0, f"file could not be parsed as a whole ({first_error}); "
                                          f"parsed {ok}/{len(funcs)} functions individually"))

    got = len(mod.functions) - before
    # macro-heavy code (autoconf projects like httpd/openssh) defeats pycparser: when it covered
    # little of the file, supplement with the tree-sitter C/C++ frontend, which tolerates unknown
    # macros and types without headers. Keep pycparser's functions (better C semantics); add the rest.
    if candidates and got < 0.75 * candidates:
        added = _supplement_with_treesitter(mod, path)
        if added:
            mod.warnings.append((path, 0, f"pycparser covered {got}/{candidates} functions; "
                                          f"tree-sitter added {added} it could not parse"))
    elif got == 0 and candidates:
        raise SyntaxError(first_error if not whole_ok else "no functions parsed")


def _supplement_with_treesitter(mod: ir.Module, path: str) -> int:
    """Parse `path` with the macro-tolerant tree-sitter C/C++ frontend and merge the functions
    pycparser missed into `mod` (which stays language 'c'). Returns how many were added."""
    try:
        from . import frontend_cpp, ir as _ir
    except Exception:
        return 0
    if not frontend_cpp.available():
        return 0
    tmp = _ir.Module("c", path, root=mod.root)
    try:
        frontend_cpp.parse_cpp_into(tmp, path, root=mod.root or "")
    except Exception:
        return 0
    added = 0
    for fn in tmp.functions.values():
        if fn.name.startswith("<") or fn.name in mod.functions:
            continue
        mod.functions[fn.name] = fn
        added += 1
    for cname, methods in tmp.classes.items():        # structs with function pointers, rare in C
        mod.classes.setdefault(cname, {}).update({k: v for k, v in methods.items() if k not in mod.classes.get(cname, {})})
    return added


def parse_c(path: str) -> ir.Module:
    mod = ir.Module("c", path)
    parse_c_into(mod, path)
    return mod
