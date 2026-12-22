"""
C++ frontend (tree-sitter-cpp) -> common IR, with the same memory model as the C frontend.

Covered:
  * functions, classes / structs (inline methods, methods defined outside as Cls::m, member buffers,
    constructors), namespaces, templates (the generic body is analysed once), lambdas, range-for, try/catch,
    switch, operator overloads as ordinary methods
  * C arrays and buffers (char buf[16], int a[8], new char[16], member arrays) -> checked buffers, so
    strcpy / memcpy / sprintf / gets / scanf / indexing out of bounds are found like in C
  * std::string: '+' is a concatenation, c_str() / data() / substr / length / size, std::to_string
  * std::vector / std::array: v[i] is unchecked (undefined behaviour, like a C array), v.at(i) throws
    (out_of_range: crash / DoS), std::vector<T> v(n) and std::array<T, N> have known sizes
  * input: argv, std::cin >> x (into a char array it is unbounded, like gets), std::getline, getenv, recv/read
Not modelled: pointer arithmetic and aliasing, use-after-free / double free, iterator invalidation,
integer overflow on the heap size, virtual dispatch (calls resolve by name), template instantiation.
"""
import os
import re

from . import ir

try:
    from tree_sitter import Language, Parser
    import tree_sitter_cpp as _tscpp
    _CPP = Language(_tscpp.language())
except ImportError:                      # pragma: no cover
    _CPP = None

PIP = "tree-sitter-cpp"


def available():
    return _CPP is not None


def _t(n):
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _line(n):
    return n.start_point[0] + 1


def _f(n, name):
    return n.child_by_field_name(name) if n is not None else None


class Unsupported(Exception):
    pass


INT_TYPES = re.compile(r"^(unsigned\s+|signed\s+|const\s+)*(int|long|short|char|size_t|ssize_t|uint\d+_t|int\d+_t|"
                       r"unsigned|long long|unsigned long|unsigned int|bool|off_t|uintptr_t|ptrdiff_t|std::size_t)$")
STR_TYPES = re.compile(r"(std::)?(string|wstring|string_view|u8string)\b")
VEC_TYPES = re.compile(r"(std::)?(vector|array|deque)\s*<")


def _unescape(s):
    return s.replace("\\n", "\n").replace("\\t", "\t").replace("\\\"", "\"").replace("\\\\", "\\").replace("\\0", "\0")


def _norm(name):
    """std::strcpy -> strcpy, ::system -> system, std::cout -> cout; keeps other namespaces as a.b"""
    if name is None:
        return None
    name = re.sub(r"<[^<>]*>", "", name)
    name = name.lstrip(":")
    if name.startswith("std::"):
        name = name[5:]
    return name.replace("::", ".").replace("->", ".")


class Lower:
    def __init__(self, mod, path, rel):
        self.ptrvars = set()
        self.refs, self.addr, self.deref = {}, {}, set()
        self.mod, self.path, self.rel, self.tmp = mod, path, rel, 0
        self.strvars, self.vecvars = set(), set()
        self.class_methods = set()

    def warn(self, n, what):
        self.mod.warnings.append((self.path, _line(n), what))

    def fresh(self, p="__t"):
        self.tmp += 1
        return f"{p}{self.tmp}"

    # ------------------------------------------------------------------ names
    def dotted(self, n):
        if n is None:
            return None
        t = n.type
        if t in ("identifier", "field_identifier", "namespace_identifier", "type_identifier"):
            return _t(n)
        if t == "this":
            return "self"
        if t == "qualified_identifier":
            return _norm(_t(n))
        if t == "field_expression":
            b = self.dotted(_f(n, "argument"))
            f = _f(n, "field")
            return f"{b}.{_t(f)}" if b and f is not None else None
        if t in ("parenthesized_expression",) and n.named_children:
            return self.dotted(n.named_children[0])
        if t == "pointer_expression":
            return self.dotted(_f(n, "argument"))
        if t == "template_function":
            return _norm(_t(_f(n, "name")))
        return None

    def is_str(self, e, node=None):
        if isinstance(e, ir.Const) and isinstance(e.value, str):
            return True
        if isinstance(e, ir.StrConcat):
            return True
        if isinstance(e, ir.Name) and e.id in self.strvars:
            return True
        if isinstance(e, ir.Call) and e.func in ("string", "to_string", "__cin__", "getenv", "__strop__"):
            return True
        return False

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
        return [self.expr(a) for a in an.named_children if a.type not in ("comment",)]

    def _string(self, n):
        t = n.type
        if t == "concatenated_string":
            return "".join(self._string(c) for c in n.named_children if c.type in ("string_literal", "raw_string_literal"))
        if t == "raw_string_literal":
            c = next((x for x in n.named_children if x.type == "raw_string_content"), None)
            return _t(c) if c is not None else ""
        return "".join(_t(c) if c.type == "string_content" else _unescape(_t(c))
                       for c in n.named_children if c.type in ("string_content", "escape_sequence"))

    def _expr(self, n):
        L, t = _line(n), n.type
        if t == "number_literal":
            s = _t(n).replace("'", "").lower().rstrip("ulf")
            try:
                return ir.Const(L, int(s, 0))
            except ValueError:
                try:
                    return ir.Const(L, int(float(s)))
                except ValueError:
                    return ir.Const(L, 0)
        if t in ("string_literal", "raw_string_literal", "concatenated_string"):
            return ir.Const(L, self._string(n))
        if t == "char_literal":
            s = _unescape(_t(n)[1:-1])
            return ir.Const(L, ord(s[0]) if s else 0)
        if t in ("true", "false"):
            return ir.Const(L, 1 if t == "true" else 0)
        if t in ("null", "nullptr"):
            return ir.Const(L, 0)
        if t in ("identifier", "field_identifier"):
            return ir.Name(L, _t(n))
        if t in ("primitive_type", "type_descriptor", "sized_type_specifier", "type_identifier"):
            return ir.Const(L, 8)                               # a type used as a value: sizeof(int), templates
        if t == "this":
            return ir.Name(L, "self")
        if t in ("qualified_identifier", "field_expression"):
            d = self.dotted(n)
            if d is not None:
                return ir.Name(L, d)
            return ir.Call(L, "__opaque__", [self.expr(_f(n, "argument"))])
        if t in ("parenthesized_expression", "comma_expression") and n.named_children:
            return self.expr(n.named_children[-1])
        if t in ("pointer_expression",):
            return self.expr(_f(n, "argument"))
        if t in ("cast_expression",):
            ty = _t(_f(n, "type"))
            v = self.expr(_f(n, "value"))
            return v
        if t == "sizeof_expression":
            v = _f(n, "value")
            return ir.Call(L, "sizeof", [self.expr(v)] if v is not None else [])
        if t == "alignof_expression":
            return ir.Const(L, 8)
        if t == "binary_expression" and _t(_f(n, "operator")) == ">>" and re.match(r"\s*(std::)?cin\b", _t(n)):
            return ir.Do(L, self._expr_stmt(n, L), ir.Call(L, "__choice__", []))       # while (std::cin >> x)
        if t == "call_expression" and _t(_f(n, "function")) in ("std::getline", "getline"):
            kids = _f(n, "arguments").named_children
            tgt = self.target(kids[1]) if len(kids) >= 2 else None
            if isinstance(tgt, ir.Name) and tgt.id not in self.ptrvars:                 # while (std::getline(s, x))
                self.strvars.add(tgt.id)
                return ir.Do(L, [ir.Assign(L, tgt, ir.Call(L, "__cin__", []))], ir.Call(L, "__choice__", []))
        if t == "binary_expression":
            op = _t(_f(n, "operator"))
            a, b = _f(n, "left"), _f(n, "right")
            ea, eb = self.expr(a), self.expr(b)
            if op == "+" and (self.is_str(ea) or self.is_str(eb)):
                return ir.StrConcat(L, [ea, eb])
            if op in ("+", "-", "*", "/", "%"):
                return ir.BinOp(L, op, ea, eb)
            if op in ("==", "!=", "<", "<=", ">", ">="):
                return ir.Compare(L, op, ea, eb)
            if op in ("&&", "and"):
                return ir.BoolOp(L, "and", [ea, eb])
            if op in ("||", "or"):
                return ir.BoolOp(L, "or", [ea, eb])
            bit = {"<<": "__shl__", ">>": "__shr__", "&": "__band__", "|": "__bor__", "^": "__bxor__",
                   "bitand": "__band__", "bitor": "__bor__", "xor": "__bxor__"}.get(op)
            if bit:                         # integers: engine._bitop; streams (cout << x) stay opaque there
                return ir.Call(L, bit, [ea, eb])
            return ir.Call(L, "__opaque__", [ea, eb])
        if t == "unary_expression":
            op = _t(_f(n, "operator"))
            arg = self.expr(_f(n, "argument"))
            if op in ("!", "not"):
                return ir.UnOp(L, "not", arg)
            if op == "-":
                return ir.UnOp(L, "neg", arg)
            if op == "+":
                return arg
            return ir.Call(L, "__opaque__", [arg])
        if t == "update_expression":
            arg = _f(n, "argument")
            tgt = self.target(arg)
            if tgt is None or isinstance(tgt, ir.Name) and tgt.id in self.ptrvars:
                return self.expr(arg)
            return ir.step_expr(L, tgt, "+" if "++" in _t(n) else "-", _t(n)[:2] in ("++", "--"))
        if t == "comma_expression":
            kids = n.named_children
            return ir.Do(L, [s for x in kids[:-1] for s in self._expr_stmt(x, L)], self.expr(kids[-1]))
        if t == "conditional_expression":
            return ir.CondExpr(L, self.expr(_f(n, "condition")), self.expr(_f(n, "consequence")),
                              self.expr(_f(n, "alternative")))
        if t in ("assignment_expression",):
            return ir.as_expr(L, self._expr_stmt(n, L))
        if t == "subscript_expression":
            idx = _f(n, "indices") or _f(n, "index")
            if idx is not None and idx.type == "subscript_argument_list":
                idx = idx.named_children[0] if idx.named_children else None
            return ir.Index(L, self.expr(_f(n, "argument")), self.expr(idx), "c")
        if t == "new_expression":
            nd = _f(n, "declarator")
            ln = _f(nd, "length") if nd is not None else None
            if ln is not None:
                return ir.Call(L, "__new_array__", [self.expr(ln)])
            return ir.Call(L, "__new__", self.args(_f(n, "arguments")))
        if t in ("delete_expression", "throw_expression", "co_await_expression", "requires_expression",
                 "fold_expression", "offsetof_expression", "generic_expression", "gnu_asm_expression",
                 "initializer_list", "compound_literal_expression", "user_defined_literal"):
            if t == "initializer_list":
                return ir.ListLit(L, [self.expr(c) for c in n.named_children])
            return ir.Call(L, "__opaque__", [])
        if t == "lambda_expression":
            return ir.Name(L, f"__fnref__:<anon>@{self.rel}:{L}")
        if t == "call_expression":
            return self.call(n, L)
        raise Unsupported(t)

    def call(self, n, L):
        fn = _f(n, "function")
        an = _f(n, "arguments")
        args = self.args(an)
        if fn is not None and fn.type == "field_expression":
            obj, meth = _f(fn, "argument"), _t(_f(fn, "field"))
            recv = self.dotted(obj)
            if meth in ("c_str", "data", "get", "str") and recv is not None:
                return ir.Name(L, recv) if meth != "get" or not args else ir.Call(L, f"{recv}.get", args)
            if meth in ("c_str", "data", "str") and recv is None:
                return self.expr(obj)
            if meth in ("length", "size") and recv is not None:
                return ir.Call(L, "len", [ir.Name(L, recv)])
            if meth in ("assign", "resize") and recv is not None and args and recv in self.vecvars | {recv}:
                return ir.Call(L, "__resize__", [ir.Name(L, recv), args[0]])
            if meth == "at" and recv is not None and len(args) == 1:
                return ir.Index(L, ir.Name(L, recv), args[0], "managed")     # throws std::out_of_range
            if meth in ("substr", "append", "insert", "replace") and recv is not None and recv in self.strvars:
                return ir.Call(L, "__strop__", [ir.Name(L, recv)] + args)
            if recv is not None:
                if recv == "self" and meth in self.class_methods:
                    return ir.Call(L, f"self.{meth}", args)
                return ir.Call(L, f"{recv}.{meth}", args)
            return ir.Call(L, f"__method__.{meth}", [self.expr(obj)] + args)
        if fn is not None and fn.type in ("primitive_type", "sized_type_specifier"):
            return args[0] if args else ir.Const(L, 0)          # functional cast: int(x), size_t(n)
        name = self.dotted(fn)
        if name is None and fn is not None and fn.type == "template_function":
            name = _norm(_t(_f(fn, "name")))
        if name is None:
            return ir.Call(L, "__opaque__", [self.expr(fn)] + args)
        if name in ("string", "wstring", "string_view") and args:
            return args[0] if len(args) == 1 else ir.Call(L, "__strop__", args)
        if name in ("to_string",):
            return ir.Call(L, "str", args[:1])
        if name in ("stoi", "stol", "stoll", "stoul", "stoull", "atoi", "atol", "strtol", "strtoul"):
            return ir.Call(L, "atoi", args[:1])
        if name in ("static_cast", "reinterpret_cast", "const_cast", "dynamic_cast", "move", "forward",
                    "ref", "cref") and args:
            return args[0]
        if name == "getline" and len(args) >= 2:
            return ir.Call(L, "__getline__", args)
        if name in self.class_methods:
            return ir.Call(L, f"self.{name}", args)
        return ir.Call(L, name, args)

    # ------------------------------------------------------------------ statements
    def block(self, n):
        if n is None:
            return []
        if n.type in ("compound_statement", "declaration_list", "field_declaration_list"):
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
        if n.type in ("identifier",):
            return ir.Name(_line(n), _t(n))
        d = self.dotted(n)
        if d is not None:
            return ir.Name(_line(n), d)
        if n.type == "subscript_expression":
            e = self.expr(n)
            return e if isinstance(e, ir.Index) else None
        if n.type == "pointer_expression":
            return self.target(_f(n, "argument"))
        if n.type == "parenthesized_expression" and n.named_children:
            return self.target(n.named_children[0])
        return None

    def _declarator_name(self, d):
        """(name, array size or None, is_pointer, is_reference)"""
        size, ptr, ref = None, False, False
        while d is not None:
            t = d.type
            if t in ("identifier", "field_identifier"):
                return _t(d), size, ptr, ref
            if t == "qualified_identifier":
                return _norm(_t(d)), size, ptr, ref
            if t == "array_declarator":
                sz = _f(d, "size")
                if sz is not None and sz.type == "number_literal":
                    try:
                        size = int(_t(sz).rstrip("uUlL"), 0)
                    except ValueError:
                        size = None
                elif sz is not None:
                    size = -1
                d = _f(d, "declarator")
                continue
            if t == "pointer_declarator":
                ptr = True
                d = _f(d, "declarator")
                continue
            if t == "reference_declarator":
                ref = True
                d = d.named_children[0] if d.named_children else None
                continue
            if t in ("init_declarator",):
                d = _f(d, "declarator")
                continue
            if t in ("parenthesized_declarator", "attributed_declarator") and d.named_children:
                d = d.named_children[0]
                continue
            return None, size, ptr, ref
        return None, size, ptr, ref

    # references and pointers to variables of the function: T& r = x; p = &x; then r = v or *p = v also changes x
    def point(self, name, node, ref=False):
        x = self.dotted(_f(node, "argument") if node.type == "pointer_expression" else node)
        if x and x != name:
            (self.refs if ref else self.addr)[name] = x

    def pointee(self, left, tgt, val, L):
        if not isinstance(tgt, ir.Name):
            return []
        root, _, rest = tgt.id.partition(".")
        if tgt.id in self.refs:
            return [ir.Assign(L, ir.Name(L, self.refs[tgt.id]), val)]
        if left is not None and left.type == "pointer_expression":
            self.deref.add(tgt.id)
            if tgt.id in self.addr:
                return [ir.Assign(L, ir.Name(L, self.addr[tgt.id]), val)]
        x = self.refs.get(root) or self.addr.get(root)
        return [ir.Assign(L, ir.Name(L, f"{x}.{rest}"), val)] if rest and x else []

    def declare(self, ty_node, d, L, prefix=""):
        if d.type == "init_declarator" and _f(d, "declarator") is not None \
                and _f(d, "declarator").type == "structured_binding_declarator":        # auto [a, b] = f();
            tmp = ir.Name(L, self.fresh("__rhs"))
            out = [ir.Assign(L, tmp, self.expr(_f(d, "value")))]
            for i, c in enumerate(x for x in _f(d, "declarator").named_children if x.type == "identifier"):
                self.strvars.add(_t(c))
                out.append(ir.Assign(L, ir.Name(L, _t(c)), ir.Index(L, tmp, ir.Const(L, i), "js")))
            return out
        if d.type == "init_declarator" and _f(d, "value") is not None:
            nm, _, ptr_, ref_ = self._declarator_name(d)
            v = _f(d, "value")
            if nm and ref_:
                self.point(prefix + nm, v, True)
            elif nm and ptr_ and v.type == "pointer_expression" and _t(v)[:1] == "&":
                self.point(prefix + nm, v)
        return self._declare(ty_node, d, L, prefix)

    def _declare(self, ty_node, d, L, prefix=""):
        """One declarator of a declaration -> Decl / Assign."""
        out = []
        ty = _t(ty_node) if ty_node is not None else ""
        init = None
        args_init = None
        if d.type == "init_declarator":
            v = _f(d, "value")
            if v is not None and v.type == "argument_list":
                args_init = v                                      # T x(args)
            elif v is not None and v.type == "initializer_list":
                args_init = v                                      # T x{args}
            else:
                init = v
        name, size, ptr, ref = self._declarator_name(d)
        if name is None:
            return out
        full = prefix + name
        if size is not None and size >= 0:
            kind = "charbuf" if re.search(r"\bchar\b|uint8_t|int8_t|\bbyte\b", ty) else "intarray"
            out.append(ir.Decl(L, full, kind, size))
            return out
        if VEC_TYPES.search(ty):
            self.vecvars.add(full)
            m = re.search(r"array\s*<[^,>]+,\s*(\d+)\s*>", ty)
            if m:
                out.append(ir.Assign(L, ir.Name(L, full), ir.ListRepeat(L, ir.Const(L, 0), ir.Const(L, int(m.group(1))))))
            elif args_init is not None and args_init.type == "argument_list" and args_init.named_children:
                out.append(ir.Assign(L, ir.Name(L, full), ir.ListRepeat(L, ir.Const(L, 0),
                                                                         self.expr(args_init.named_children[0]))))
            elif args_init is not None and args_init.type == "initializer_list":
                out.append(ir.Assign(L, ir.Name(L, full), ir.ListLit(L, [self.expr(c) for c in args_init.named_children])))
            elif init is not None:
                out.append(ir.Assign(L, ir.Name(L, full), self.expr(init)))
            else:
                out.append(ir.Assign(L, ir.Name(L, full), ir.ListLit(L, [])))
            return out
        if STR_TYPES.search(ty) and not ptr:
            self.strvars.add(full)
            out.append(ir.Decl(L, full, "str"))
            if init is not None:
                out.append(ir.Assign(L, ir.Name(L, full), self.expr(init)))
            elif args_init is not None and args_init.named_children:
                out.append(ir.Assign(L, ir.Name(L, full), self.expr(args_init.named_children[0])))
            else:
                out.append(ir.Assign(L, ir.Name(L, full), ir.Const(L, "")))
            return out
        if init is not None and init.type == "new_expression":
            nd = _f(init, "declarator")
            ln = _f(nd, "length") if nd is not None else None
            if ln is not None and ln.type == "number_literal":
                kind = "charbuf" if re.search(r"\bchar\b", _t(_f(init, "type"))) else "intarray"
                try:
                    out.append(ir.Decl(L, full, kind, int(_t(ln).rstrip("uUlL"), 0)))
                    return out
                except ValueError:
                    pass
        if init is not None and init.type == "call_expression" and _t(_f(init, "function")) in ("malloc", "std::malloc") \
                and ptr and re.search(r"\bchar\b", ty):
            an = _f(init, "arguments")
            a0 = an.named_children[0] if an is not None and an.named_children else None
            if a0 is not None and a0.type == "number_literal":
                out.append(ir.Decl(L, full, "charbuf", int(_t(a0).rstrip("uUlL"), 0)))
                return out
        if ptr:
            self.ptrvars.add(full)
        if ptr or ty in ("auto",) or "char" in ty and ptr:
            out.append(ir.Decl(L, full, "str"))
        elif INT_TYPES.match(ty.strip()):
            out.append(ir.Decl(L, full, "int", None, ir.c_int_type(ty)))
        if init is not None:
            val = self.expr(init)
            if ty.strip() in ("auto", "const auto") and self.is_str(val):
                self.strvars.add(full)
            out.append(ir.Assign(L, ir.Name(L, full), val))
        elif args_init is not None and args_init.named_children and not ptr:
            out.append(ir.Assign(L, ir.Name(L, full), ir.Call(L, _norm(ty.split("<")[0]) or "__new__",
                                                             [self.expr(c) for c in args_init.named_children])))
        return out

    def _stmt(self, n):
        L, t = _line(n), n.type
        if t in ("comment", "preproc_include", "preproc_def", "preproc_function_def", "preproc_call",
                 "using_declaration", "alias_declaration", "type_definition", "namespace_alias_definition",
                 "static_assert_declaration", "friend_declaration", "access_specifier", "function_definition",
                 "class_specifier", "struct_specifier", "enum_specifier", "union_specifier", "template_declaration",
                 "empty_statement", "goto_statement", "concept_definition", "attributed_statement", "co_return_statement"):
            if t == "attributed_statement" and n.named_children:
                return self.stmt(n.named_children[-1])
            return []
        if t in ("preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif"):
            out = []
            for c in n.named_children:
                if c.type not in ("identifier", "preproc_defined", "binary_expression", "number_literal",
                                  "preproc_argument", "call_expression"):
                    out += self.stmt(c)
            return out
        if t in ("compound_statement",):
            return self.block(n)
        if t == "declaration":
            out = []
            ty = _f(n, "type")
            for d in n.named_children:
                if d.type in ("init_declarator", "identifier", "array_declarator", "pointer_declarator",
                              "reference_declarator"):
                    out += self.declare(ty, d, L)
                elif d.type == "function_declarator" and _f(d, "declarator") is not None \
                        and _f(d, "declarator").type == "identifier":
                    # Obj o(t); inside a function reads as a declaration of a function: it is a constructor call
                    ps = _f(d, "parameters")
                    kids = [p for p in (ps.named_children if ps is not None else []) if p.type == "parameter_declaration"]
                    if kids and all(len(p.named_children) == 1 and p.named_children[0].type == "type_identifier" for p in kids):
                        nm = ir.Name(L, _t(_f(d, "declarator")))
                        vals = [ir.Name(L, _t(p)) for p in kids]
                        tn = re.sub(r"<.*", "", _t(ty)).split("::")[-1]
                        if STR_TYPES.search(_t(ty)) or "stream" in tn:
                            self.strvars.add(nm.id)
                            out.append(ir.Assign(L, nm, vals[0]))
                        else:
                            out.append(ir.Assign(L, nm, ir.Call(L, tn, vals)))
            return out
        if t == "expression_statement":
            e = n.named_children[0] if n.named_children else None
            return self._expr_stmt(e, L) if e is not None else []
        if t == "if_statement":
            cond = _f(n, "condition")
            init = []
            if cond is not None and cond.type == "condition_clause":
                kids = cond.named_children
                for k in kids[:-1]:
                    k = k.named_children[0] if k.type == "init_statement" and k.named_children else k
                    init += self.stmt(k) if k.type == "declaration" else self._expr_stmt(k, L)
                cond = _f(cond, "value") or (kids[-1] if kids else None)
                if cond is not None and cond.type == "declaration":
                    nm = self._declarator_name(_f(cond, "declarator") or cond.named_children[-1])[0]
                    init += [ir.Assign(L, ir.Name(L, nm), self.expr(_f(cond, "value")))] \
                        if nm and _f(cond, "value") is not None else self.stmt(cond)
                    cond = None
                    ce = ir.Name(L, nm) if nm else ir.Const(L, 1)
                else:
                    ce = self.expr(cond)
            else:
                ce = self.expr(cond)
            alt = _f(n, "alternative")
            orelse = []
            if alt is not None:
                orelse = self.block(alt.named_children[-1] if alt.type == "else_clause" and alt.named_children else alt)
            return init + [ir.If(L, ce, self.block(_f(n, "consequence")), orelse)]
        if t == "while_statement":
            cond = _f(n, "condition")
            if cond is not None and cond.type == "condition_clause":
                cond = _f(cond, "value") or (cond.named_children[-1] if cond.named_children else None)
            return [ir.While(L, self.expr(cond), self.block(_f(n, "body")))]
        if t == "do_statement":
            body = self.block(_f(n, "body"))
            return body + [ir.While(L, self.expr(_f(n, "condition")), list(body))]
        if t == "for_statement":
            out = []
            init = _f(n, "initializer")
            if init is not None:
                out += self.stmt(init) if init.type == "declaration" else self._expr_stmt(init, L)
            cond = _f(n, "condition")
            upd = _f(n, "update")
            body = self.block(_f(n, "body"))
            if upd is not None:
                body = body + self._expr_stmt(upd, L)
            return out + [ir.While(L, self.expr(cond) if cond is not None else ir.Const(L, 1), body)]
        if t == "for_range_loop":
            seq = self.expr(_f(n, "right"))
            decl = _f(n, "declarator")
            name = self._declarator_name(decl)[0] if decl is not None else None
            sname, idx = self.fresh("__seq"), self.fresh("__it")
            out = [ir.Assign(L, ir.Name(L, sname), seq), ir.Assign(L, ir.Name(L, idx), ir.Const(L, 0))]
            body = ([ir.Assign(L, ir.Name(L, name), ir.Index(L, ir.Name(L, sname), ir.Name(L, idx), "js"))] if name else [])
            body += self.block(_f(n, "body"))
            body.append(ir.Assign(L, ir.Name(L, idx), ir.BinOp(L, "+", ir.Name(L, idx), ir.Const(L, 1))))
            return out + [ir.While(L, ir.Compare(L, "<", ir.Name(L, idx), ir.Call(L, "len", [ir.Name(L, sname)])), body)]
        if t == "return_statement":
            kids = [c for c in n.named_children if c.type != "comment"]
            return [ir.Return(L, self.expr(kids[0]) if kids else None)]
        if t == "throw_statement":
            return [ir.Raise(L)]
        if t == "try_statement":
            return ir.lower_try(L, self.block(_f(n, "body")), [
                (None, self.block(_f(c, "body"))) for c in n.named_children if c.type == "catch_clause"])
        if t == "switch_statement":
            cond = _f(n, "condition")
            if cond is not None and cond.type == "condition_clause":
                cond = _f(cond, "value") or (cond.named_children[-1] if cond.named_children else None)
            v = self.expr(cond)
            body = _f(n, "body")
            groups = []
            for c in body.named_children if body is not None else []:
                if c.type != "case_statement":
                    continue
                val = _f(c, "value")
                stmts, jumps = [], False
                kids = [s for s in c.named_children if not (val is not None and s.id == val.id)]
                for s in kids:
                    if s.type == "break_statement":
                        jumps = True
                        break
                    stmts += self.stmt(s)
                if kids and kids[-1].type in ("return_statement", "throw_statement", "continue_statement"):
                    jumps = True
                groups.append(([self.expr(val) if val is not None else None], stmts, jumps))
            return ir.lower_switch(L, v, groups)
        if t == "break_statement":
            return [ir.Break(L)]
        if t == "continue_statement":
            return [ir.Continue(L)]
        if t == "labeled_statement":
            return self.stmt(n.named_children[-1]) if n.named_children else []
        if t == "field_declaration":
            return []
        if t == "namespace_definition":
            return []
        return self._expr_stmt(n, L)

    def _expr_stmt(self, e, L):
        t = e.type
        if t == "comma_expression":
            out = []
            for c in e.named_children:
                out += self._expr_stmt(c, L)
            return out
        if t == "assignment_expression":
            left, right = _f(e, "left"), _f(e, "right")
            op = _t(_f(e, "operator"))
            tgt = self.target(left)
            val = self.expr(right)
            if op != "=":
                cur = self.expr(left)
                if op == "+=" and (self.is_str(cur) or self.is_str(val)):
                    val = ir.StrConcat(L, [cur, val])
                elif op[:-1] in ("+", "-", "*", "/", "%"):
                    val = ir.BinOp(L, op[:-1], cur, val)
                else:
                    val = ir.Call(L, "__opaque__", [cur, val])
            if tgt is None:
                return [ir.ExprStmt(L, val)]
            if op == "=" and isinstance(tgt, ir.Name) and right is not None and right.type == "pointer_expression" \
                    and _t(right)[:1] == "&":
                self.point(tgt.id, right)
            return [ir.Assign(L, tgt, val)] + self.pointee(left, tgt, val, L)
        if t == "update_expression":
            arg = _f(e, "argument")
            tgt = self.target(arg)
            if tgt is None:
                return []
            op = "+" if "++" in _t(e) else "-"
            return [ir.Assign(L, tgt, ir.BinOp(L, op, self.expr(arg), ir.Const(L, 1)))]
        if t == "binary_expression" and _t(_f(e, "operator")) == ">>":
            # std::cin >> a >> b : every target receives attacker input
            chain, x = [], e
            while x is not None and x.type == "binary_expression" and _t(_f(x, "operator")) == ">>":
                chain.append(_f(x, "right"))
                x = _f(x, "left")
            if x is not None and re.search(r"(^|::)(cin|wcin|is|in|stream|ifs|iss)$|stdin", _t(x)):
                out = []
                for tnode in reversed(chain):
                    tgt = self.target(tnode)
                    if tgt is None:
                        continue
                    if isinstance(tgt, ir.Name) and (tgt.id in self.strvars or tgt.id in self.vecvars):
                        out.append(ir.Assign(L, tgt, ir.Call(L, "__cin__", [])))
                    else:
                        # operator>> into a char array / char*: no length limit, exactly like gets()
                        out.append(ir.ExprStmt(L, ir.Call(L, "gets", [self.expr(tnode)])))
                return out
        if t == "binary_expression" and _t(_f(e, "operator")) == "<<":
            # std::cout << x : output, keep the calls inside for their effects
            parts, x = [], e
            while x is not None and x.type == "binary_expression" and _t(_f(x, "operator")) == "<<":
                parts.append(_f(x, "right"))
                x = _f(x, "left")
            vals = [self.expr(p) for p in reversed(parts)]
            tgt = self.target(x) if x is not None and x.type in ("identifier", "field_expression") else None
            if isinstance(tgt, ir.Name) and tgt.id.split(".")[-1] not in ("cout", "cerr", "clog"):
                self.strvars.add(tgt.id)                       # std::stringstream s; s << x: s holds x
                return [ir.ExprStmt(L, ir.Call(L, "__out__", vals)), ir.Assign(L, tgt, ir.StrConcat(L, [tgt] + vals))]
            return [ir.ExprStmt(L, ir.Call(L, "__out__", vals))]
        if t == "binary_expression" and _t(_f(e, "operator")) == ">>":       # s >> a >> b
            chain, x = [], e
            while x is not None and x.type == "binary_expression" and _t(_f(x, "operator")) == ">>":
                chain.append(_f(x, "right"))
                x = _f(x, "left")
            src = self.expr(x)
            out = [ir.Assign(L, tg, ir.Call(L, "__opaque__", [src])) for tg in (self.target(c) for c in reversed(chain))
                   if tg is not None]
            return out or [ir.ExprStmt(L, self.expr(e))]
        if t == "call_expression":
            fnode = _f(e, "function")
            an = _f(e, "arguments")
            kids = [k for k in (an.named_children if an is not None else []) if k.type != "comment"]
            if fnode is not None and _t(fnode) in ("std::swap", "swap") and len(kids) == 2:
                a_, b_ = self.target(kids[0]), self.target(kids[1])
                if a_ is not None and b_ is not None:
                    tmp = ir.Name(L, self.fresh("__rhs"))
                    return [ir.Assign(L, tmp, self.expr(kids[0])), ir.Assign(L, a_, self.expr(kids[1])), ir.Assign(L, b_, tmp)]
            c = self.expr(e)
            if isinstance(c, ir.Call) and c.func == "__strop__" and fnode is not None and fnode.type == "field_expression" \
                    and _t(_f(fnode, "field")) in ("append", "insert", "replace") and isinstance(c.args[0], ir.Name):
                keep = [a for a in c.args if not isinstance(a, ir.Const) or isinstance(a.value, str)]
                return [ir.Assign(L, c.args[0], ir.Call(L, "__opaque__", keep) if _t(_f(fnode, "field")) != "append"
                                  else ir.StrConcat(L, keep))]
            if isinstance(c, ir.Call) and c.func == "__resize__" and len(c.args) == 2:
                # v.assign(n, x) / v.resize(n): the vector now has n elements
                return [ir.Assign(L, c.args[0], ir.ListRepeat(L, ir.Const(L, 0), c.args[1]))]
            if isinstance(c, ir.Call) and c.func == "__getline__" and len(c.args) >= 2 and isinstance(c.args[1], ir.Name):
                self.strvars.add(c.args[1].id)
                return [ir.Assign(L, c.args[1], ir.Call(L, "__cin__", []))]
            return [ir.ExprStmt(L, c)]
        return [ir.ExprStmt(L, self.expr(e))]

    # ------------------------------------------------------------------ functions
    def params(self, fdecl):
        ps = []
        pl = _f(fdecl, "parameters")
        for p in pl.named_children if pl is not None else []:
            if p.type not in ("parameter_declaration", "optional_parameter_declaration"):
                continue
            ty = _t(_f(p, "type"))
            d = _f(p, "declarator")
            name, size, ptr, ref = self._declarator_name(d) if d is not None else (None, None, False, False)
            if name is None:
                continue
            nptr = _t(d).count("*") if d is not None else 0
            if (nptr >= 2 or (nptr == 1 and size is not None)) and "char" in ty:
                kind = "argv"
            elif STR_TYPES.search(ty):
                kind = "str"
                self.strvars.add(name)
            elif VEC_TYPES.search(ty):
                kind = "unknown"
                self.vecvars.add(name)
            elif ptr or size is not None:
                kind = "str"
                self.ptrvars.add(name)
            elif INT_TYPES.match(re.sub(r"\bconst\b", "", ty).strip()):
                kind = "int"
            else:
                kind = "unknown"
            ps.append(ir.Param(name, kind, ir.c_int_type(ty) if kind == "int" else ""))
            ps[-1].byref = bool(ref)
        return ps

    def function(self, fd, name, cls=None, qual=None):
        self.strvars, self.vecvars = set(), set()
        self.refs, self.addr, self.deref = {}, {}, set()
        self.ptrvars = set()
        decl = fd
        while decl is not None and decl.type != "function_declarator":
            decl = _f(decl, "declarator")
        ps = self.params(decl) if decl is not None else []
        body = self.block(_f(fd, "body"))
        for p in ps:
            p.byref = p.byref or p.name in self.deref
        init = []
        ini = next((c for c in fd.named_children if c.type == "field_initializer_list"), None)
        if ini is not None:
            for fi in ini.named_children:
                kids = fi.named_children
                if len(kids) >= 2:
                    val = kids[1].named_children[0] if kids[1].type in ("argument_list", "initializer_list") and kids[1].named_children else None
                    if val is not None:
                        init.append(ir.Assign(_line(fi), ir.Name(_line(fi), f"self.{_t(kids[0])}"), self.expr(val)))
        return ir.Function(name, ps, init + body, _line(fd), cls, file=self.path, qualname=qual or name)


def _func_name(fd):
    d = _f(fd, "declarator")
    while d is not None and d.type in ("pointer_declarator", "reference_declarator", "attributed_declarator"):
        d = _f(d, "declarator") or (d.named_children[0] if d.named_children else None)
    if d is None or d.type != "function_declarator":
        return None, None
    nm = _f(d, "declarator")
    if nm is None:
        return None, None
    if nm.type == "qualified_identifier":
        parts = re.sub(r"<[^<>]*>", "", _t(nm)).split("::")
        return parts[-1], (parts[-2] if len(parts) >= 2 else None)
    if nm.type in ("destructor_name", "operator_name"):
        return re.sub(r"\W", "_", _t(nm)), None
    return _t(nm), None


def parse_cpp_into(mod, path, root=""):
    if _CPP is None:
        raise RuntimeError("C++ support needs tree-sitter-cpp: pip install -r requirements.txt")
    src = open(path, "rb").read()
    tree = Parser(_CPP).parse(src)
    mod.files[path] = src.decode("utf-8", "replace").splitlines()
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    low = Lower(mod, path, rel)

    def add_function(fn):
        key = fn.name
        if key in mod.functions:
            key = f"{fn.name}@{rel}:{fn.line}"
        mod.functions[key] = fn

    def add_method(cls, fn):
        mod.classes.setdefault(cls, {})[fn.name] = fn

    def lambdas(n):
        for c in n.named_children:
            if c.type == "lambda_expression":
                fn = low.function(c, f"<anon>@{rel}:{_line(c)}")
                fn.params = low.params(_f(c, "declarator")) if _f(c, "declarator") is not None else []
                fn.nested = True
                add_function(fn)
            lambdas(c)

    def visit_class(n, outer=""):
        nm = _f(n, "name")
        cname = re.sub(r"<[^<>]*>", "", _t(nm)).split("::")[-1] if nm is not None else f"<anon>@{_line(n)}"
        body = _f(n, "body")
        members = body.named_children if body is not None else []
        low.class_methods = set()
        for m in members:
            if m.type in ("function_definition", "declaration", "field_declaration", "template_declaration"):
                target = m.named_children[-1] if m.type == "template_declaration" else m
                fname, _ = _func_name(target) if target.type == "function_definition" else (None, None)
                if fname:
                    low.class_methods.add(fname)
                elif target.type in ("field_declaration", "declaration"):
                    d = _f(target, "declarator")
                    while d is not None and d.type != "function_declarator" and d.type not in ("field_identifier", "identifier"):
                        d = _f(d, "declarator")
                    if d is not None and d.type == "function_declarator":
                        fid = _f(d, "declarator")
                        if fid is not None:
                            low.class_methods.add(re.sub(r"\W", "_", _t(fid)))
        known_methods = set(low.class_methods)
        fields = []
        for m in members:
            if m.type == "template_declaration":
                m = next((c for c in m.named_children if c.type in ("function_definition", "class_specifier",
                                                                    "struct_specifier")), m)
            if m.type in ("class_specifier", "struct_specifier"):
                visit_class(m)
                low.class_methods = known_methods
                continue
            if m.type == "function_definition":
                fname, _ = _func_name(m)
                if fname is None:
                    continue
                if fname == cname:
                    fname = "__init__"
                low.class_methods = known_methods
                fn = low.function(m, fname, cname, f"{cname}.{fname}")
                add_method(cname, fn)
                lambdas(m)
            elif m.type == "field_declaration":
                ty = _f(m, "type")
                for d in m.named_children:
                    if d.type in ("field_identifier", "array_declarator", "pointer_declarator", "init_declarator"):
                        if d.type == "init_declarator" or (d.type != "field_identifier" or _f(m, "default_value") is not None):
                            pass
                        fields += low.declare(ty, d, _line(m), prefix="self.")
                dv = _f(m, "default_value")
                if dv is not None:
                    nmf = next((c for c in m.named_children if c.type == "field_identifier"), None)
                    if nmf is not None:
                        fields.append(ir.Assign(_line(m), ir.Name(_line(m), f"self.{_t(nmf)}"), low.expr(dv)))
        if fields:
            methods = mod.classes.setdefault(cname, {})
            init = methods.get("__init__")
            if init is None:
                methods["__init__"] = ir.Function("__init__", [], fields, _line(n), cname, file=path,
                                                  qualname=f"{cname}.__init__")
            else:
                init.body = fields + init.body
        low.class_methods = set()
        mod.__dict__.setdefault("_cpp_class_methods", {}).setdefault(cname, set()).update(known_methods)

    def visit(n):
        for c in n.named_children:
            t = c.type
            if t in ("namespace_definition", "linkage_specification"):
                body = _f(c, "body")
                if body is not None:
                    visit(body)
            elif t == "declaration_list":
                visit(c)
            elif t == "template_declaration":
                visit(c)
            elif t in ("class_specifier", "struct_specifier"):
                if _f(c, "body") is not None:
                    visit_class(c)
            elif t in ("declaration", "type_definition") and any(x.type in ("class_specifier", "struct_specifier")
                                                                 for x in c.named_children):
                for x in c.named_children:
                    if x.type in ("class_specifier", "struct_specifier") and _f(x, "body") is not None:
                        visit_class(x)
            elif t == "function_definition":
                fname, cls = _func_name(c)
                if fname is None:
                    continue
                if cls is not None:
                    low.class_methods = set(mod.__dict__.get("_cpp_class_methods", {}).get(cls, set()))
                    if fname == cls:
                        fname = "__init__"
                    fn = low.function(c, fname, cls, f"{cls}.{fname}")
                    add_method(cls, fn)
                    low.class_methods = set()
                else:
                    add_function(low.function(c, fname))
                lambdas(c)
            elif t in ("preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif"):
                visit(c)
    visit(tree.root_node)
    if tree.root_node.has_error:
        mod.warnings.append((path, 0, "syntax errors in the file (macros or unusual syntax): some parts were skipped"))
