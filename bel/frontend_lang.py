"""
Java, C# and PHP frontends (tree-sitter) -> common IR.

The three languages share one lowering class; the differences (node names, entry points, how
request data reaches the code) are handled per language. Conventions shared with the TS frontend:
  * a call on a receiver that is itself a call becomes  __method__.<name>(receiver, args...)
  * getter chains with no arguments are collapsed:  Runtime.getRuntime().exec(x) -> Runtime.getRuntime.exec(x)
  * `this` is `self`; a bare call to a method of the same class is `self.<name>`
  * parameters bound from the request (Spring @RequestParam, ASP.NET [FromQuery], plain action parameters)
    belong to the attacker; framework objects (HttpServletRequest, HttpContext, Request $request) are "state"
    and only the parts listed as sources in the spec are the attacker's
  * PHP top-level code becomes a synthetic entry point "<script> file.php"
"""
import os
import re

from . import ir

try:
    from tree_sitter import Language, Parser
    _GRAMMARS = {}
    try:
        import tree_sitter_java as _tsj
        _GRAMMARS["java"] = Language(_tsj.language())
    except ImportError:
        pass
    try:
        import tree_sitter_c_sharp as _tscs
        _GRAMMARS["csharp"] = Language(_tscs.language())
    except ImportError:
        pass
    try:
        import tree_sitter_php as _tsphp
        _GRAMMARS["php"] = Language(_tsphp.language_php())
    except ImportError:
        pass
except ImportError:                       # pragma: no cover
    _GRAMMARS = {}

PIP = {"java": "tree-sitter-java", "csharp": "tree-sitter-c-sharp", "php": "tree-sitter-php"}


def available(lang):
    return lang in _GRAMMARS


def _t(n):
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _line(n):
    return n.start_point[0] + 1


def _f(n, name):
    return n.child_by_field_name(name) if n is not None else None


class Unsupported(Exception):
    pass


# Java / C# framework objects injected into handlers: not the attacker's (only their sources are)
STATE_TYPES = re.compile(
    r"^(HttpServletRequest|HttpServletResponse|ServletRequest|ServletResponse|HttpSession|Model|ModelMap|"
    r"Principal|Authentication|BindingResult|Errors|RedirectAttributes|Locale|WebRequest|ServerHttpRequest|"
    r"ServerHttpResponse|ServerWebExchange|HttpHeaders|UriComponentsBuilder|Pageable|Sort|"
    r"HttpContext|HttpRequest|HttpResponse|CancellationToken|ClaimsPrincipal|ILogger\w*|IFormCollection|"
    r"Request|Response|ServerRequestInterface|ResponseInterface)$")
INT_TYPES = re.compile(r"^(int|long|short|byte|Integer|Long|Short|Byte|uint|ulong|ushort|sbyte|Int32|Int64|Int16|"
                       r"BigInteger|nint|nuint)\??$")
STR_TYPES = re.compile(r"^(String|string|CharSequence|char\[\])\??$")
# Java/C# types whose methods are the dangerous call (the receiver's type decides the sink)
TYPED = {"BinaryFormatter", "SoapFormatter", "NetDataContractSerializer", "LosFormatter", "ObjectStateFormatter",
         "JavaScriptSerializer", "XmlSerializer", "ObjectInputStream", "XMLDecoder", "XStream", "Yaml", "ScriptEngine",
         "ExpressionParser", "SpelExpressionParser", "DocumentBuilder", "SAXParser", "XmlDocument", "XmlReader",
         "XPath", "ProcessBuilder", "Runtime", "DirContext", "InitialDirContext", "LdapContext", "LdapTemplate", "InitialContext",
         "JndiTemplate", "HttpSession", "ZipEntry", "ZipArchiveEntry", "TarArchiveEntry", "JarEntry", "ArchiveEntry"}
JAVA_ROUTE = re.compile(r"^(Get|Post|Put|Delete|Patch|Request)Mapping$")
CS_ROUTE = re.compile(r"^Http(Get|Post|Put|Delete|Patch|Head|Options)$")
REQ_BOUND = re.compile(r"^(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|"
                       r"RequestPart|MatrixVariable|FromQuery|FromRoute|FromBody|FromForm|FromHeader|QueryParam|"
                       r"PathParam|FormParam|HeaderParam|CookieParam)$")
NOT_BOUND = re.compile(r"^(FromServices|AuthenticationPrincipal|CurrentUser|Value)$")


class Lower:
    def __init__(self, mod, path, lang, rel):
        self.refs, self.n_rhs = {}, 0        # PHP references: name -> names of the same variable
        self.mod, self.path, self.lang, self.rel = mod, path, lang, rel
        self.tmp = 0
        self.class_methods = set()       # methods of the class being lowered (bare call -> self.m)
        self.types = {}                  # local variable -> declared / constructed type (per function)

    # ------------------------------------------------------------------ helpers
    def warn(self, n, what):
        self.mod.warnings.append((self.path, _line(n), what))

    def fresh(self, p="__t"):
        self.tmp += 1
        return f"{p}{self.tmp}"

    def var(self, n):
        """PHP $x -> x"""
        s = _t(n)
        return s[1:] if s.startswith("$") else s

    def string(self, n):
        """Literal text of a string node (no interpolation)."""
        t = n.type
        if self.lang == "java":
            return "".join(_t(c) for c in n.named_children if c.type in ("string_fragment", "escape_sequence"))
        if self.lang == "csharp":
            if t == "verbatim_string_literal":
                return _t(n)[2:-1]
            return "".join(_t(c) for c in n.named_children if c.type in ("string_literal_content", "escape_sequence"))
        if t == "string":                 # PHP single quotes
            return "".join(_t(c) for c in n.named_children if c.type in ("string_content", "string_value", "escape_sequence")) \
                or _t(n)[1:-1]
        return "".join(_t(c) for c in n.named_children if c.type in ("string_content", "string_value", "escape_sequence"))

    # ------------------------------------------------------------------ names
    def dotted(self, n):
        if n is None:
            return None
        t = n.type
        if t in ("identifier", "name", "type_identifier", "predefined_type", "qualified_name"):
            return _t(n).replace("\\", ".").lstrip(".")
        if t == "variable_name":
            v = self.var(n)
            return "self" if v == "this" else v
        if t in ("this", "this_expression"):
            return "self"
        if t in ("base", "super"):
            return "super"
        if t == "field_access":                                     # Java a.b
            o, f = _f(n, "object"), _f(n, "field")
            b = self.dotted(o)
            return f"{b}.{_t(f)}" if b and f is not None else None
        if t == "member_access_expression" and self.lang == "csharp":      # C# a.b
            o, f = _f(n, "expression"), _f(n, "name")
            b = self.dotted(o)
            return f"{b}.{_t(f)}" if b and f is not None else None
        if t in ("member_access_expression", "nullsafe_member_access_expression"):   # PHP $a->b
            o, f = _f(n, "object"), _f(n, "name")
            b = self.dotted(o)
            return f"{b}.{_t(f)}" if b and f is not None else None
        if t == "class_constant_access_expression":                 # PHP A::B
            parts = [c for c in n.named_children]
            if len(parts) == 2:
                b = self.dotted(parts[0])
                return f"{b}.{_t(parts[1])}" if b else None
        if t in ("parenthesized_expression",) and n.named_children:
            return self.dotted(n.named_children[0])
        if t == "scoped_identifier":                                # Java a.b.C
            return _t(n)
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
        out = []
        if an is None:
            return out
        for a in an.named_children:
            if a.type in ("comment",):
                continue
            if a.type == "argument":                  # C#, PHP
                kids = [c for c in a.named_children if c.type not in ("name", "identifier") or len(a.named_children) == 1]
                if self.lang == "csharp" and len(a.named_children) == 2 and a.named_children[0].type == "identifier":
                    kids = [a.named_children[1]]      # named argument  x: value
                elif self.lang == "php" and len(a.named_children) == 2 and a.named_children[0].type == "name":
                    kids = [a.named_children[1]]
                a = kids[-1] if kids else a
            if a.type == "variadic_unpacking" and a.named_children:
                a = a.named_children[0]
            out.append(self.expr(a))
        return out

    def _num(self, n, L):
        s = _t(n).replace("_", "").lower().rstrip("lumfd")
        try:
            return ir.Const(L, int(s, 0))
        except ValueError:
            try:
                return ir.Const(L, int(float(s)))
            except ValueError:
                return ir.Const(L, 0)

    def _binop(self, n, L):
        op = _t(_f(n, "operator"))
        a, b = _f(n, "left"), _f(n, "right")
        if op in ("+", "-", "*", "/", "%"):
            return ir.BinOp(L, op, self.expr(a), self.expr(b))
        if op == ".":                                                 # PHP concatenation
            return ir.StrConcat(L, [self.expr(a), self.expr(b)])
        if op in ("==", "==="):
            return ir.Compare(L, "==", self.expr(a), self.expr(b))
        if op in ("!=", "!==", "<>"):
            return ir.Compare(L, "!=", self.expr(a), self.expr(b))
        if op in ("<", "<=", ">", ">="):
            return ir.Compare(L, op, self.expr(a), self.expr(b))
        if op in ("&&", "and"):
            return ir.BoolOp(L, "and", [self.expr(a), self.expr(b)])
        if op in ("||", "or"):
            return ir.BoolOp(L, "or", [self.expr(a), self.expr(b)])
        if op in ("??", "?:"):
            ea = self.expr(a)
            return ir.CondExpr(L, ea, ea, self.expr(b))
        if op == "instanceof":
            return ir.Call(L, "__opaque__", [self.expr(a)])
        return ir.Call(L, f"__op__{op}", [self.expr(a), self.expr(b)])

    def call(self, L, obj_node, name, arg_nodes, static=False):
        """obj.name(args) with the conventions described in the module docstring."""
        args = self.args(arg_nodes)
        if obj_node is None:
            if self.lang in ("java", "csharp") and name in self.class_methods:
                return ir.Call(L, f"self.{name}", args)
            return ir.Call(L, name, args)
        d = self.dotted(obj_node)
        if d is not None:
            base = d.split(".")[0]
            if base in self.types and d == base:
                return ir.Call(L, f"{self.types[base]}.{name}", args)   # typed receiver: sink chosen by the type
            return ir.Call(L, f"{d}.{name}", args)
        inner = self._callee(obj_node)
        if inner is not None:
            inner_name, inner_args = inner
            if inner_name is not None and not inner_args and inner_name.split(".")[-1][:3] in ("get", "Get"):
                return ir.Call(L, f"{inner_name}.{name}", args)          # getter chain
        if obj_node.type in ("object_creation_expression",):
            ty = self.dotted(_f(obj_node, "type"))
            if ty and ty.split(".")[-1] in TYPED:
                an = _f(obj_node, "arguments")
                plain = args and not (an is not None and an.named_children)       # new Yaml().load(x): x is the argument
                return ir.Call(L, f"{ty.split('.')[-1]}.{name}", args if plain else [self.expr(obj_node)] + args)
        return ir.Call(L, f"__method__.{name}", [self.expr(obj_node)] + args)

    def _callee(self, n):
        """(dotted callee, argument nodes) when n is a call, else None."""
        t = n.type
        if t == "method_invocation":
            o, nm = _f(n, "object"), _t(_f(n, "name"))
            d = self.dotted(o) if o is not None else None
            if o is not None and d is None:
                inner = self._callee(o)
                if inner and inner[0] and not inner[1] and inner[0].split(".")[-1][:3] == "get":
                    d = inner[0]
            nm_full = f"{d}.{nm}" if d else (nm if o is None else None)
            an = _f(n, "arguments")
            return nm_full, [c for c in an.named_children] if an is not None else []
        if t == "invocation_expression":
            fn = _f(n, "function")
            an = _f(n, "arguments")
            return self.dotted(fn), [c for c in an.named_children] if an is not None else []
        if t in ("member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression",
                 "function_call_expression"):
            an = _f(n, "arguments")
            if t == "function_call_expression":
                d = self.dotted(_f(n, "function"))
            else:
                o = _f(n, "object") or _f(n, "scope")
                d0 = self.dotted(o)
                d = f"{d0}.{_t(_f(n, 'name'))}" if d0 else None
            return d, [c for c in an.named_children] if an is not None else []
        return None

    def _expr(self, n):
        L, t, lang = _line(n), n.type, self.lang
        # ----- literals
        if t in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal", "binary_integer_literal",
                 "integer_literal", "integer", "decimal_floating_point_literal", "real_literal", "float"):
            return self._num(n, L)
        if t in ("true", "false", "boolean_literal", "boolean"):
            return ir.Const(L, _t(n).lower() == "true")
        if t in ("null_literal", "null"):
            return ir.Const(L, None)
        if t in ("character_literal", "character_literal_content"):
            return ir.Const(L, _t(n).strip("'"))
        if t in ("string_literal", "verbatim_string_literal", "raw_string_literal", "string", "text_block",
                 "nowdoc"):
            return ir.Const(L, self.string(n))
        if t in ("encapsed_string", "heredoc"):                        # PHP "... $x ..."
            parts = []
            for c in n.named_children:
                if c.type in ("string_content", "string_value", "escape_sequence"):
                    parts.append(ir.Const(L, _t(c)))
                elif c.type in ("heredoc_body",):
                    parts += [ir.Const(L, _t(x)) if x.type in ("string_content", "string_value") else self.expr(x)
                              for x in c.named_children]
                elif c.type not in ("heredoc_start", "heredoc_end"):
                    parts.append(self.expr(c))
            if not parts:
                return ir.Const(L, "")
            if len(parts) == 1 and isinstance(parts[0], ir.Const):
                return parts[0]
            return ir.StrConcat(L, parts)
        if t in ("interpolated_string_expression",):                  # C# $"..."
            parts = []
            for c in n.named_children:
                if c.type in ("string_content", "escape_sequence", "interpolated_verbatim_string_text"):
                    parts.append(ir.Const(L, _t(c)))
                elif c.type == "interpolation":
                    inner = [x for x in c.named_children if x.type not in ("interpolation_brace", "interpolation_format_clause",
                                                                           "interpolation_alignment_clause")]
                    if inner:
                        parts.append(self.expr(inner[0]))
            return ir.StrConcat(L, parts) if parts else ir.Const(L, "")
        # ----- names
        if t in ("identifier", "name"):
            s = _t(n)
            if lang == "php" and s.lower() in ("true", "false"):
                return ir.Const(L, s.lower() == "true")
            if lang == "php" and s.lower() == "null":
                return ir.Const(L, None)
            return ir.Name(L, s)
        if t == "variable_name":
            v = self.var(n)
            return ir.Name(L, "self" if v == "this" else v)
        if t in ("this", "this_expression"):
            return ir.Name(L, "self")
        if t in ("field_access", "member_access_expression", "nullsafe_member_access_expression",
                 "class_constant_access_expression", "scoped_identifier"):
            d = self.dotted(n)
            if d is not None:
                return ir.Name(L, d)
            obj = _f(n, "object") or _f(n, "expression")
            fld = _f(n, "field") or _f(n, "name")
            return ir.Call(L, f"__attr__.{_t(fld)}", [self.expr(obj)])
        if t == "scoped_property_access_expression":
            return ir.Name(L, _t(n).replace("::", ".").replace("$", ""))
        # ----- wrappers
        if t in ("parenthesized_expression", "checked_expression", "await_expression", "non_null_expression",
                 "postfix_unary_expression") and n.named_children:
            if t == "postfix_unary_expression" and _t(n).endswith(("++", "--")):
                return self._step(n, L)
            return self.expr(n.named_children[0])
        if t in ("cast_expression",):
            ty = _t(_f(n, "type")).strip().lower() if _f(n, "type") is not None else ""
            val = _f(n, "value") or (n.named_children[-1] if n.named_children else None)
            if lang == "php":
                kids = [c for c in n.named_children if c.type != "cast_type"]
                val = kids[-1] if kids else val
                ty = next((_t(c).lower() for c in n.named_children if c.type == "cast_type"), ty)
            if ty in ("int", "integer", "long", "short", "byte"):
                return ir.Call(L, "int", [self.expr(val)])
            return self.expr(val)
        if t == "error_suppression_expression" and n.named_children:
            return self.expr(n.named_children[0])
        # ----- operators
        if t == "binary_expression":
            return self._binop(n, L)
        if t in ("unary_expression", "prefix_unary_expression", "unary_op_expression"):
            op = _f(n, "operator")
            ops = _t(op) if op is not None else _t(n)[:1]
            if _t(n)[:2] in ("++", "--"):
                return self._step(n, L)
            arg = _f(n, "operand") or _f(n, "argument") or (n.named_children[-1] if n.named_children else None)
            if ops == "!":
                return ir.UnOp(L, "not", self.expr(arg))
            if ops == "-":
                return ir.UnOp(L, "neg", self.expr(arg))
            if ops == "+":
                return self.expr(arg)
            return ir.Call(L, f"__op__{ops}", [self.expr(arg)])
        if t in ("update_expression",):
            return self._step(n, L)
        if t in ("ternary_expression", "conditional_expression"):
            c = _f(n, "condition")
            a = _f(n, "consequence") or _f(n, "body")
            b = _f(n, "alternative")
            if a is None:                                        # PHP  x ?: y
                ea = self.expr(c)
                return ir.CondExpr(L, ea, ea, self.expr(b))
            return ir.CondExpr(L, self.expr(c), self.expr(a), self.expr(b))
        if t in ("assignment_expression", "augmented_assignment_expression", "reference_assignment_expression"):
            return ir.as_expr(L, self._stmt_expr(n, L), self.expr(_f(n, "right")))
        if t in ("instanceof_expression", "is_expression", "is_pattern_expression", "as_expression"):
            kids = n.named_children
            return self.expr(kids[0]) if t == "as_expression" and kids else ir.Call(L, "__choice__", [])
        # ----- calls
        if t == "method_invocation":                                       # Java
            return self.call(L, _f(n, "object"), _t(_f(n, "name")), _f(n, "arguments"))
        if t == "invocation_expression":                                   # C#
            fn = _f(n, "function")
            an = _f(n, "arguments")
            if fn is not None and fn.type == "member_access_expression":
                nm = _t(_f(fn, "name"))
                if nm == "Content" or nm.startswith("Content<"):
                    pass
                return self.call(L, _f(fn, "expression"), nm.split("<")[0], an)
            if fn is not None and fn.type in ("identifier", "generic_name"):
                nm = _t(fn).split("<")[0]
                r = self.call(L, None, nm, an)
                if nm == "Content" and len(r.args) >= 2 and isinstance(r.args[1], ir.Const) \
                        and "html" in str(r.args[1].value or "").lower():
                    return ir.Call(L, "Content.html", r.args[:1])
                return r
            return ir.Call(L, "__opaque__", [self.expr(fn)] + self.args(an))
        if t in ("object_creation_expression", "implicit_object_creation_expression"):
            tn = _f(n, "type")
            ty = self.dotted(tn) or (_t(tn).strip() if tn is not None else "") or "__new__"
            ty = ty.split("<")[0].split("(")[0].strip() or "__new__"
            an = _f(n, "arguments")
            if lang == "php":
                an = next((c for c in n.named_children if c.type == "arguments"), None)
                nm = next((c for c in n.named_children if c.type in ("name", "qualified_name")), None)
                ty = self.dotted(nm) if nm is not None else ty
            ini = _f(n, "initializer") if lang == "csharp" else None
            if ini is not None and not (an is not None and an.named_children):       # new List<T>{ a, b }, new Bean{ A = x }
                vals, keys, plain = [], [], True
                for c in ini.named_children:
                    if c.type == "assignment_expression":
                        lf = _f(c, "left")
                        k = lf.named_children[0].named_children[0] if lf.type == "element_binding_expression" \
                            and lf.named_children and lf.named_children[0].named_children else None
                        keys.append("s:" + (self.string(k) if k is not None and "string" in k.type else _t(lf)))
                        vals.append(self.expr(_f(c, "right")))
                        plain = False
                    elif c.type == "initializer_expression" and len(c.named_children) == 2:
                        k, v = c.named_children
                        keys.append("s:" + self.string(k) if "string" in k.type else None)
                        vals.append(self.expr(v))
                        plain = False
                    else:
                        keys.append(None)
                        vals.append(self.expr(c))
                if plain:
                    return ir.ListLit(L, vals)
                obj = ir.Call(L, "__obj__", vals)
                obj.keys = keys
                return obj
            return ir.Call(L, ty.split(".")[-1], self.args(an))
        if t == "array_creation_expression" and lang == "php":                     # [ 'a' => $x, ... ]
            vals = []
            for el in n.named_children:
                if el.type == "array_element_initializer" and el.named_children:
                    vals.append(self.expr(el.named_children[-1]))
            return ir.Call(L, "__obj__", vals)
        if t == "array_creation_expression":
            dims = _f(n, "dimensions")
            if lang == "java":
                de = next((c for c in n.named_children if c.type == "dimensions_expr"), None)
                if de is not None and de.named_children:
                    return ir.ListRepeat(L, ir.Const(L, 0), self.expr(de.named_children[0]))
                init = next((c for c in n.named_children if c.type == "array_initializer"), None)
                if init is not None:
                    return ir.ListLit(L, [self.expr(c) for c in init.named_children])
            if lang == "csharp":
                ty = _f(n, "type")
                rank = next((c for c in ty.named_children if c.type == "array_rank_specifier"), None) if ty is not None else None
                if rank is not None and rank.named_children:
                    return ir.ListRepeat(L, ir.Const(L, 0), self.expr(rank.named_children[0]))
                init = next((c for c in n.named_children if c.type == "initializer_expression"), None)
                if init is not None:
                    return ir.ListLit(L, [self.expr(c) for c in init.named_children])
            return ir.ListLit(L, [])
        if t in ("array_initializer", "initializer_expression", "collection_expression",
                 "implicit_array_creation_expression"):
            kids = n.named_children
            if t == "implicit_array_creation_expression":
                init = next((c for c in kids if c.type == "initializer_expression"), None)
                kids = init.named_children if init is not None else []
            return ir.ListLit(L, [self.expr(c) for c in kids])
        if t == "array_creation_expression" or t == "array_element_initializer":
            return self.expr(n.named_children[-1]) if n.named_children else ir.Const(L, None)
        if t in ("member_call_expression", "nullsafe_member_call_expression"):     # PHP $o->m()
            return self.call(L, _f(n, "object"), _t(_f(n, "name")), _f(n, "arguments"))
        if t == "scoped_call_expression":                                          # PHP A::m()
            sc = self.dotted(_f(n, "scope")) or "__static__"
            return ir.Call(L, f"{sc}.{_t(_f(n, 'name'))}", self.args(_f(n, "arguments")))
        if t == "function_call_expression":                                        # PHP f()
            fn = _f(n, "function")
            name = self.dotted(fn)
            a = self.args(_f(n, "arguments"))
            if name is None:
                return ir.Call(L, "__opaque__", [self.expr(fn)] + a)
            low = name.lower()
            if low in ("intval", "floatval", "abs", "count", "sizeof"):
                return ir.Call(L, "int" if low not in ("count", "sizeof") else "len", a[:1])
            if low in ("strlen", "mb_strlen"):
                return ir.Call(L, "len", a[:1])
            if low in ("md5", "sha1", "hash", "crc32", "hash_hmac", "uniqid", "random_bytes", "bin2hex", "password_hash",
                       "md5_file", "sha1_file", "spl_object_hash", "time", "microtime", "rand", "mt_rand", "random_int"):
                return ir.Call(L, "__opaque__", [])          # output not chosen by the attacker (no '../', no quotes)
            if low in ("strtolower", "mb_strtolower", "strtoupper", "mb_strtoupper", "trim", "ltrim", "rtrim") \
                    and len(a) == 1 and isinstance(a[0], ir.Name):
                meth = {"strtolower": "toLowerCase", "mb_strtolower": "toLowerCase", "strtoupper": "toUpperCase",
                        "mb_strtoupper": "toUpperCase", "trim": "trim", "ltrim": "trimStart", "rtrim": "trimEnd"}[low]
                return ir.Call(L, f"{a[0].id}.{meth}", [])
            if low == "header" and a:
                first = a[0]
                head = first.parts[0] if isinstance(first, ir.StrConcat) and first.parts else first
                if isinstance(head, ir.Const) and str(head.value or "").lower().replace(" ", "").startswith("location:"):
                    rest = first.parts[1:] if isinstance(first, ir.StrConcat) else []
                    pre = str(head.value)[len("location:"):].lstrip()
                    tgt = ir.StrConcat(L, ([ir.Const(L, pre)] if pre else []) + rest) if rest else ir.Const(L, pre)
                    if len(rest) == 1 and not pre:
                        tgt = rest[0]
                    return ir.Call(L, "header.location", [tgt])
            if name in ("mysqli_query", "pg_query", "mysqli_real_query", "mysqli_multi_query", "sqlsrv_query",
                        "oci_parse", "pg_send_query") and len(a) >= 2:
                return ir.Call(L, name, a[1:2] + a[:1])         # the query first, like $db->query($sql)
            return ir.Call(L, name, a)
        if t in ("include_expression", "include_once_expression", "require_expression", "require_once_expression"):
            inner = n.named_children[0] if n.named_children else None
            return ir.Call(L, "include", [self.expr(inner)])
        if t == "print_intrinsic":
            return ir.Call(L, "echo", [self.expr(n.named_children[0])] if n.named_children else [])
        if t == "shell_command_expression":                                       # PHP `cmd`
            parts = [ir.Const(L, _t(c)) if c.type == "string_content" else self.expr(c) for c in n.named_children]
            return ir.Call(L, "shell_exec", [ir.StrConcat(L, parts) if parts else ir.Const(L, "")])
        if t in ("array_creation_expression", "array_element_initializer"):
            return ir.ListLit(L, [])
        if t == "array_creation_expression":
            return ir.ListLit(L, [])
        if t in ("subscript_expression", "array_access", "element_access_expression"):
            if t == "array_access":
                return ir.Index(L, self.expr(_f(n, "array")), self.expr(_f(n, "index")), "managed")
            if t == "element_access_expression":
                base = _f(n, "expression")
                sub = _f(n, "subscript")
                idx = sub.named_children[0] if sub is not None and sub.named_children else None
                if idx is not None and idx.type == "argument" and idx.named_children:
                    idx = idx.named_children[-1]
                return ir.Index(L, self.expr(base), self.expr(idx), "managed")
            kids = n.named_children
            base = kids[0] if kids else None
            idx = kids[1] if len(kids) > 1 else None
            if lang == "php" and idx is not None and base is not None and base.type == "subscript_expression" \
                    and _t(base.named_children[0] if base.named_children else base) == "$_FILES" \
                    and idx.type in ("string", "encapsed_string") and self.string(idx) in ("tmp_name", "error", "size"):
                return ir.Call(L, "__opaque__", [])          # set by PHP, not by the client
            return ir.Index(L, self.expr(base), self.expr(idx) if idx is not None else ir.Const(L, 0), "js")
        if t in ("lambda_expression", "anonymous_function", "arrow_function", "anonymous_function_creation_expression",
                 "anonymous_method_expression"):
            return ir.Name(L, f"__fnref__:<anon>@{self.rel}:{L}")
        if t in ("array_creation_expression",):
            return ir.ListLit(L, [])
        if t == "array_creation_expression":
            return ir.ListLit(L, [])
        if t in ("array_creation_expression", "array_expression") or (lang == "php" and t == "array_creation_expression"):
            return ir.ListLit(L, [])
        if lang == "php" and t in ("array_creation_expression",):
            return ir.ListLit(L, [])
        if t in ("switch_expression", "match_expression"):          # a switch used as a value: one of its results
            vals = []

            def arms(x):
                for c in x.named_children:
                    if c.type == "switch_rule":                                  # Java: case 1 -> value;
                        r = c.named_children[-1]
                        if r.type == "expression_statement" and r.named_children:
                            vals.append(self.expr(r.named_children[0]))
                        elif r.type == "block":
                            arms(r)
                    elif c.type == "yield_statement" and c.named_children:
                        vals.append(self.expr(c.named_children[-1]))
                    elif c.type in ("match_conditional_expression", "match_default_expression"):   # PHP
                        r = _f(c, "return_expression")
                        if r is not None and r.type != "throw_expression":
                            vals.append(self.expr(r))
                    elif c.type == "switch_expression_arm" and c.named_children:  # C#
                        if c.named_children[-1].type != "throw_expression":
                            vals.append(self.expr(c.named_children[-1]))
                    elif c.type not in LAMBDA_NODES:
                        arms(c)
            arms(n)
            out = vals[-1] if vals else ir.Call(L, "__opaque__", [])
            for v in reversed(vals[:-1]):
                out = ir.CondExpr(L, ir.Call(L, "__choice__", []), v, out)
            return out
        if t == "tuple_expression":
            return ir.ListLit(L, [self.expr(c.named_children[-1] if c.type == "argument" and c.named_children else c)
                                  for c in n.named_children])
        if t in ("class_literal", "typeof_expression", "nameof_expression", "sizeof_expression", "default_expression",
                 "method_reference", "throw_expression", "with_expression", "query_expression",
                 "anonymous_object_creation_expression", "tuple_expression", "range_expression", "ref_expression",
                 "clone_expression", "list_literal", "dynamic_variable_name",
                 "object_creation_expression", "template_expression", "string_interpolation", "relational_pattern"):
            return ir.Call(L, "__opaque__", [])
        raise Unsupported(t)

    # ------------------------------------------------------------------ statements
    def block(self, n):
        if n is None:
            return []
        if n.type in ("block", "compound_statement", "constructor_body", "switch_block_statement_group",
                      "statement_list", "colon_block"):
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

    def assign_target(self, n):
        if n is None:
            return None
        t = n.type
        if t in ("identifier", "variable_name"):
            v = self.var(n) if t == "variable_name" else _t(n)
            return ir.Name(_line(n), "self" if v == "this" else v)
        d = self.dotted(n)
        if d is not None:
            return ir.Name(_line(n), d)
        if t in ("array_access", "element_access_expression", "subscript_expression"):
            e = self.expr(n)
            return e if isinstance(e, ir.Index) else None
        return None

    def _decl(self, ty_node, declarators, L):
        out = []
        ty = _t(ty_node).split("<")[0].strip() if ty_node is not None else ""
        for d in declarators:
            if d.type != "variable_declarator":
                continue
            nm = _f(d, "name")
            if nm is None:
                nm = next((c for c in d.named_children if c.type == "identifier"), None)
            if nm is None:
                continue
            val = _f(d, "value")
            if val is None and self.lang == "csharp":
                kids = [c for c in d.named_children if c.id != nm.id and c.type not in ("bracketed_argument_list",)]
                val = kids[-1] if kids else None
                if val is not None and val.type == "equals_value_clause":
                    val = val.named_children[0] if val.named_children else None
            name = _t(nm)
            vt = ty
            if val is not None and val.type == "object_creation_expression":
                vt = (self.dotted(_f(val, "type")) or vt).split("<")[0]
            if vt.split(".")[-1] in TYPED:
                self.types[name] = vt.split(".")[-1]
            if val is not None:
                if val.type in ("lambda_expression", "anonymous_method_expression"):
                    continue
                out.append(ir.Assign(L, ir.Name(L, name), self.expr(val)))
        return out

    def _stmt(self, n):
        L, t, lang = _line(n), n.type, self.lang
        if t in ("comment", "line_comment", "block_comment", "empty_statement", "import_declaration",
                 "package_declaration", "using_directive", "namespace_use_declaration", "php_tag", "text_interpolation",
                 "text", "class_declaration", "interface_declaration", "enum_declaration", "record_declaration",
                 "function_definition", "method_declaration", "local_function_statement", "namespace_definition",
                 "trait_declaration", "const_declaration", "annotation_type_declaration", "assert_statement",
                 "declare_statement", "global_declaration", "static_variable_declaration", "unset_statement",
                 "goto_statement", "labeled_statement", "yield_statement", "local_class_declaration",
                 "explicit_constructor_invocation", "struct_declaration", "delegate_declaration",
                 "namespace_declaration", "file_scoped_namespace_declaration", "extern_alias_directive",
                 "lock_statement", "fixed_statement", "unsafe_statement", "inline_html", "named_label_statement"):
            if t in ("lock_statement", "fixed_statement", "unsafe_statement", "labeled_statement"):
                body = _f(n, "body") or (n.named_children[-1] if n.named_children else None)
                return self.block(body)
            if t == "yield_statement" and n.named_children:
                return [ir.ExprStmt(L, self.expr(n.named_children[-1]))]
            return []
        if t in ("block", "compound_statement", "statement_list"):
            return self.block(n)
        if t == "local_variable_declaration":                          # Java
            return self._decl(_f(n, "type"), n.named_children, L)
        if t == "local_declaration_statement":                         # C#
            vd = next((c for c in n.named_children if c.type == "variable_declaration"), None)
            if vd is None:
                return []
            return self._decl(_f(vd, "type"), vd.named_children, L)
        if t == "expression_statement":
            e = n.named_children[0] if n.named_children else None
            return self._stmt_expr(e, L) if e is not None else []
        if t == "echo_statement":
            kids = n.named_children
            vals = []
            for k in kids:
                if k.type == "sequence_expression":
                    vals += [self.expr(x) for x in k.named_children]
                else:
                    vals.append(self.expr(k))
            return [ir.ExprStmt(L, ir.Call(L, "echo", [v])) for v in vals]
        if t == "if_statement":
            cond = _f(n, "condition")
            if cond is not None and cond.type == "parenthesized_expression" and cond.named_children:
                cond = cond.named_children[0]
            then = _f(n, "consequence") or _f(n, "body")
            alt = _f(n, "alternative")
            orelse = []
            if lang == "php":
                alts = [c for c in n.named_children if c.type in ("else_if_clause", "else_clause")]
                orelse = self._php_else(alts)
            elif alt is not None:
                orelse = self.block(alt.named_children[-1] if alt.type == "else_clause" and alt.named_children else alt)
            pre = []
            todo = [cond] if cond is not None else []
            while todo:                                          # if (o instanceof String s): s is o
                c = todo.pop()
                nm = _f(c, "name") if c.type == "instanceof_expression" else None
                if nm is not None and _f(c, "left") is not None:
                    pre.append(ir.Assign(L, ir.Name(L, _t(nm)), self.expr(_f(c, "left"))))
                if c.type == "is_pattern_expression" and len(c.named_children) == 2 \
                        and c.named_children[1].type == "declaration_pattern":
                    pre.append(ir.Assign(L, ir.Name(L, _t(_f(c.named_children[1], "name"))), self.expr(c.named_children[0])))
                todo += c.named_children
            return pre + [ir.If(L, self.expr(cond), self.block(then), orelse)]
        if t == "while_statement":
            cond = _f(n, "condition")
            if cond is not None and cond.type == "parenthesized_expression" and cond.named_children:
                cond = cond.named_children[0]
            return [ir.While(L, self.expr(cond), self.block(_f(n, "body")))]
        if t == "do_statement":
            body = self.block(_f(n, "body"))
            cond = _f(n, "condition")
            if cond is not None and cond.type == "parenthesized_expression" and cond.named_children:
                cond = cond.named_children[0]
            return body + [ir.While(L, self.expr(cond), list(body))]
        if t == "for_statement":
            out = []
            init = _f(n, "init") or _f(n, "initializer") or _f(n, "initialize")
            if lang == "php":
                kids = [c for c in n.named_children if c.type != "compound_statement" and c.id != (_f(n, "body").id if _f(n, "body") is not None else -1)]
                init = kids[0] if kids else None
            if init is not None:
                out += self.stmt(init) if init.type.endswith(("declaration", "statement")) else self._stmt_expr(init, L)
            cond = _f(n, "condition")
            if lang == "php":
                kids = [c for c in n.named_children if c.type != "compound_statement"]
                cond = kids[1] if len(kids) > 2 else None
            upd = _f(n, "update") or _f(n, "increment") or _f(n, "updates")
            body = self.block(_f(n, "body"))
            if upd is not None:
                body = body + self._stmt_expr(upd, L)
            c = self.expr(cond) if cond is not None else ir.Const(L, True)
            return out + [ir.While(L, c, body)]
        if t in ("enhanced_for_statement", "foreach_statement"):
            if lang == "java":
                seq, var = _f(n, "value"), _f(n, "name")
                pat = [var]
            elif lang == "csharp":
                seq, var = _f(n, "right"), _f(n, "left")
                pat = [var]
            else:
                kids = [c for c in n.named_children if c.type != "compound_statement"]
                seq = kids[0] if kids else None
                rest = kids[1] if len(kids) > 1 else None
                if rest is not None and rest.type == "pair":
                    pat = [rest.named_children[-1]]
                else:
                    pat = [rest]
            sname, idx = self.fresh("__seq"), self.fresh("__it")
            out = [ir.Assign(L, ir.Name(L, sname), self.expr(seq)), ir.Assign(L, ir.Name(L, idx), ir.Const(L, 0))]
            item = ir.Index(L, ir.Name(L, sname), ir.Name(L, idx), "js")
            body = []
            if pat and pat[0] is not None:
                tgt = self.assign_target(pat[0])
                if tgt is not None:
                    body.append(ir.Assign(L, tgt, item))
            body += self.block(_f(n, "body") or next((c for c in n.named_children if c.type == "compound_statement"), None))
            body.append(ir.Assign(L, ir.Name(L, idx), ir.BinOp(L, "+", ir.Name(L, idx), ir.Const(L, 1))))
            return out + [ir.While(L, ir.Compare(L, "<", ir.Name(L, idx), ir.Call(L, "len", [ir.Name(L, sname)])), body)]
        if t == "return_statement":
            kids = [c for c in n.named_children if c.type not in ("comment",)]
            return [ir.Return(L, self.expr(kids[0]) if kids else None)]
        if t in ("throw_statement", "throw_expression"):
            return [ir.Raise(L)]
        if t in ("try_statement", "try_with_resources_statement"):
            out = []
            res = _f(n, "resources")
            if res is not None:
                for r in res.named_children:
                    if r.type == "resource":
                        nm, val = _f(r, "name"), _f(r, "value")
                        if nm is not None and val is not None:
                            out.append(ir.Assign(L, ir.Name(L, _t(nm)), self.expr(val)))
            body = self.block(_f(n, "body") or next((c for c in n.named_children if c.type in ("block", "compound_statement")), None))
            hs = []
            for c in n.named_children:
                if c.type != "catch_clause":
                    continue
                blk = _f(c, "body") or next((x for x in reversed(c.named_children) if x.type in ("block", "compound_statement")), None)
                par = next((x for x in c.named_children if x.type in ("catch_formal_parameter", "catch_declaration", "variable_name")), None)
                var = _f(c, "name") or (_f(par, "name") if par is not None else None) or (par if par is not None and par.type == "variable_name" else None)
                hs.append((_t(var).lstrip("$") if var is not None else None, self.block(blk)))
            fin = next((c for c in n.named_children if c.type in ("finally_clause",)), None)
            return out + ir.lower_try(L, body, hs, self.block(fin.named_children[-1]) if fin is not None and
                                      fin.named_children else [])
        if t in ("switch_expression", "switch_statement"):
            val = _f(n, "condition") or _f(n, "value")
            if val is not None and val.type == "parenthesized_expression" and val.named_children:
                val = val.named_children[0]
            v = self.expr(val)
            body = _f(n, "body") or next((c for c in n.named_children if c.type in ("switch_block", "switch_body")), None)
            # groups of labels with their statements, in order; a group that does not end with break / return /
            # throw / continue FALLS THROUGH into the next one (case 'C': case 'D': ... shares the code)
            groups = []                                    # (labels: [value expr | None for default], stmts, jumps)
            JUMPS = ("break_statement", "return_statement", "throw_statement", "continue_statement",
                     "throw_expression", "yield_statement")
            for c in body.named_children if body is not None else []:
                if c.type in ("case_statement", "default_statement"):          # PHP
                    kids = c.named_children
                    labs = [self.expr(kids[0])] if c.type == "case_statement" and kids else [None]
                    body_kids = kids[1 if c.type == "case_statement" else 0:]
                else:
                    labels = [x for x in c.named_children if x.type in ("switch_label", "case_switch_label",
                                                                          "default_switch_label")]
                    if not labels and c.type == "switch_section":            # C#: patterns are direct children
                        pats = [x for x in c.named_children if x.type.endswith("_pattern")]
                        kids = [x for x in c.named_children if x not in pats and x.type != "when_clause"]
                        stmts = []
                        for s in kids:
                            if s.type != "break_statement":
                                stmts += self.stmt(s)
                        labs = [self.expr(p.named_children[0]) if p.type == "constant_pattern" and p.named_children else
                                ir.Call(L, "__opaque__", []) for p in pats] or [None]
                        groups.append((labs, stmts, True))
                        continue
                    if not labels:
                        continue
                    labs = [None if "default" in _t(lab)[:8] else
                            (self.expr(lab.named_children[0]) if lab.named_children else None) for lab in labels]
                    body_kids = [x for x in c.named_children if x.type not in ("switch_label", "case_switch_label",
                                                                               "default_switch_label")]
                stmts = []
                for s in body_kids:
                    if s.type != "break_statement":
                        stmts += self.stmt(s)
                arrow = any(x.type in ("expression_statement", "block", "throw_statement") for x in body_kids) and \
                    "->" in _t(c)[:120] and ":" not in _t(c).split("->")[0][-3:]
                jumps = arrow or (bool(body_kids) and body_kids[-1].type in JUMPS)
                groups.append((labs, stmts, jumps))
            return ir.lower_switch(L, v, groups)
        if t == "break_statement":
            return [ir.Break(L)]
        if t == "continue_statement":
            return [ir.Continue(L)]
        if t in ("using_statement",):
            out = []
            for c in n.named_children:
                if c.type == "variable_declaration":
                    out += self._decl(_f(c, "type"), c.named_children, L)
            return out + self.block(_f(n, "body"))
        if t in ("synchronized_statement", "checked_statement"):
            return self.block(_f(n, "body") or n.named_children[-1])
        if t == "exit_statement":
            return [ir.Return(L, None)]
        return self._stmt_expr(n, L)

    def _php_else(self, alts):
        if not alts:
            return []
        first = alts[0]
        if first.type == "else_clause":
            body = _f(first, "body") or (first.named_children[-1] if first.named_children else None)
            return self.block(body)
        cond = _f(first, "condition")
        if cond is not None and cond.type == "parenthesized_expression" and cond.named_children:
            cond = cond.named_children[0]
        body = _f(first, "body") or (first.named_children[-1] if first.named_children else None)
        return [ir.If(_line(first), self.expr(cond), self.block(body), self._php_else(alts[1:]))]

    def _destructure(self, left, val, L):
        out, i = [], 0
        for c in left.named_children:
            if c.type == "comment":
                continue
            key, tgt = ir.Const(L, i), c
            if c.type in ("array_element_initializer", "argument") and c.named_children:
                tgt = c.named_children[-1]
                if len(c.named_children) == 2:
                    key = self.expr(c.named_children[0])
            i += 1
            if tgt.type in ("list_literal", "array_creation_expression", "tuple_expression"):
                self.n_rhs += 1
                nm = ir.Name(L, f"__rhs{self.n_rhs}")
                out += [ir.Assign(L, nm, ir.Index(L, val, key, "js"))] + self._destructure(tgt, nm, L)
                continue
            x = self.assign_target(tgt)
            if x is not None:
                out.append(ir.Assign(L, x, ir.Index(L, val, key, "js")))
        return out

    def _step(self, n, L):
        """i++ / ++i inside an expression"""
        tgt = self.assign_target(n.named_children[0]) if n.named_children else None
        if tgt is None:
            return ir.Call(L, "__opaque__", [])
        return ir.step_expr(L, tgt, "+" if "++" in _t(n) else "-", _t(n)[:2] in ("++", "--"))

    def _stmt_expr(self, e, L):
        t = e.type
        if t in ("assignment_expression", "reference_assignment_expression"):
            left, right = _f(e, "left"), _f(e, "right")
            if left is not None and left.type == "declaration_expression":           # var (a, b) = v;
                left = next((c for c in left.named_children if c.type == "parenthesized_variable_designation"), left)
            if left is not None and left.type in ("list_literal", "array_creation_expression", "tuple_expression",
                                                  "parenthesized_variable_designation"):
                self.n_rhs = getattr(self, "n_rhs", 0) + 1       # [$a, "k" => $b] = v;  (a, b) = v;
                tmp = ir.Name(L, f"__rhs{self.n_rhs}")
                return [ir.Assign(L, tmp, self.expr(right))] + self._destructure(left, tmp, L)
            if right is not None and right.type in ("lambda_expression", "anonymous_function", "arrow_function"):
                tgt = self.assign_target(left)
                return [ir.Assign(L, tgt, self.expr(right))] if isinstance(tgt, ir.Name) else []
            if t == "reference_assignment_expression":           # $r = &$x: two names of one variable
                a_, b_ = self.assign_target(left), self.assign_target(right)
                if isinstance(a_, ir.Name) and isinstance(b_, ir.Name):
                    self.refs.setdefault(a_.id, set()).add(b_.id)
                    self.refs.setdefault(b_.id, set()).add(a_.id)
            if left is not None and left.type == "dynamic_variable_name":
                return [ir.ExprStmt(L, ir.Call(L, "extract", [self.expr(right)]))]   # $$name = v: any variable
            op = _f(e, "operator")
            ops = _t(op) if op is not None else "="
            tgt = self.assign_target(left)
            if tgt is None:
                return [ir.ExprStmt(L, self.expr(right))]
            if right is not None and right.type == "object_creation_expression" and isinstance(tgt, ir.Name):
                ty = (self.dotted(_f(right, "type")) or "").split("<")[0].split(".")[-1]
                if ty in TYPED:
                    self.types[tgt.id] = ty
            if ops in ("+=", "-=", "*=", "/=", "%="):
                return [ir.Assign(L, tgt, ir.BinOp(L, ops[0], self.expr(left), self.expr(right)))]
            if ops == ".=":
                return [ir.Assign(L, tgt, ir.StrConcat(L, [self.expr(left), self.expr(right)]))]
            if ops in ("??=",):
                el = self.expr(left)
                return [ir.Assign(L, tgt, ir.CondExpr(L, el, el, self.expr(right)))]
            if ops != "=":
                return [ir.Assign(L, tgt, ir.Call(L, "__opaque__", [self.expr(left), self.expr(right)]))]
            out = [ir.Assign(L, tgt, self.expr(right))]
            if isinstance(tgt, ir.Name):
                out += [ir.Assign(L, ir.Name(L, r), tgt) for r in sorted(self.refs.get(tgt.id, ()))]
            elif self.lang == "php" and isinstance(tgt.base, ir.Name) and tgt.base.id == "GLOBALS" \
                    and isinstance(tgt.index, ir.Const):
                out.append(ir.Assign(L, ir.Name(L, str(tgt.index.value)), self.expr(right)))
            return out
        if t == "augmented_assignment_expression":
            left, right = _f(e, "left"), _f(e, "right")
            ops = _t(_f(e, "operator"))
            tgt = self.assign_target(left)
            if tgt is None:
                return [ir.ExprStmt(L, self.expr(right))]
            if ops == ".=":
                return [ir.Assign(L, tgt, ir.StrConcat(L, [self.expr(left), self.expr(right)]))]
            if ops[:1] in "+-*/%":
                return [ir.Assign(L, tgt, ir.BinOp(L, ops[0], self.expr(left), self.expr(right)))]
            if ops == "??=":
                el = self.expr(left)
                return [ir.Assign(L, tgt, ir.CondExpr(L, el, el, self.expr(right)))]
            return [ir.Assign(L, tgt, ir.Call(L, "__opaque__", [self.expr(left), self.expr(right)]))]
        if t in ("update_expression", "postfix_unary_expression", "prefix_unary_expression"):
            txt = _t(e)
            if "++" in txt or "--" in txt:
                arg = e.named_children[0] if e.named_children else None
                tgt = self.assign_target(arg)
                if tgt is None:
                    return []
                return [ir.Assign(L, tgt, ir.BinOp(L, "+" if "++" in txt else "-", self.expr(arg), ir.Const(L, 1)))]
        if t in ("sequence_expression",):
            out = []
            for c in e.named_children:
                out += self._stmt_expr(c, L)
            return out
        if t == "expression_statement" and e.named_children:
            return self._stmt_expr(e.named_children[0], L)
        if t in ("local_variable_declaration",):
            return self._stmt(e)
        if t == "variable_declaration":
            return self._decl(_f(e, "type"), e.named_children, L)
        return [ir.ExprStmt(L, self.expr(e))]

    # ------------------------------------------------------------------ functions
    def annotations(self, n):
        """Annotations / attributes of a declaration as decorator strings, e.g. GetMapping(/x), Authorize(Roles = "Admin")"""
        out = []
        holders = []
        if self.lang == "java":
            holders = [c for c in n.named_children if c.type == "modifiers"]
            items = [a for h in holders for a in h.named_children if a.type in ("annotation", "marker_annotation")]
            for a in items:
                nm = _t(_f(a, "name")).split(".")[-1]
                args = _f(a, "arguments")
                out.append(f"{nm}({_t(args)[1:-1][:120]})" if args is not None and _t(args) != "()" else nm)
        elif self.lang == "csharp":
            for al in [c for c in n.named_children if c.type == "attribute_list"]:
                for a in al.named_children:
                    if a.type != "attribute":
                        continue
                    nm = _t(_f(a, "name")).split(".")[-1]
                    if nm.endswith("Attribute"):
                        nm = nm[:-9]
                    args = next((c for c in a.named_children if c.type == "attribute_argument_list"), None)
                    out.append(f"{nm}({_t(args)[1:-1][:120]})" if args is not None and _t(args) != "()" else nm)
        elif self.lang == "php":
            for al in [c for c in n.named_children if c.type == "attribute_list"]:
                for g in al.named_children:
                    for a in g.named_children:
                        if a.type == "attribute":
                            out.append(_t(a)[:120])
        return out

    def params(self, fn_node, entry_kind):
        """entry_kind: 'route' (request-bound params are the attacker's), 'plain' (all params attacker-controlled
        when the function is analysed as a root)."""
        ps = []
        pn = _f(fn_node, "parameters")
        if pn is None:
            return ps
        for p in pn.named_children:
            if p.type not in ("formal_parameter", "parameter", "simple_parameter", "variadic_parameter",
                              "spread_parameter", "property_promotion_parameter", "receiver_parameter"):
                continue
            nm = _f(p, "name")
            if nm is None:
                nm = next((c for c in p.named_children if c.type in ("identifier", "variable_name")), None)
            if nm is None:
                continue
            name = self.var(nm) if nm.type == "variable_name" else _t(nm)
            ty_node = _f(p, "type")
            ty = _t(ty_node).split("<")[0].split(".")[-1].strip() if ty_node is not None else ""
            annos = self.annotations(p)
            anames = [a.split("(")[0] for a in annos]
            kind = "unknown"
            if STATE_TYPES.match(ty) or any(NOT_BOUND.match(a) for a in anames):
                kind = "state"
            elif entry_kind == "route" and self.lang in ("java", "csharp") and not any(REQ_BOUND.match(a) for a in anames) \
                    and ty and not INT_TYPES.match(ty) and not STR_TYPES.match(ty) and ty[:1].isupper() \
                    and ty.startswith("I") and ty[1:2].isupper():
                kind = "state"                         # C# injected service interface (IOrderService)
            elif INT_TYPES.match(ty):
                kind = "int"
            elif STR_TYPES.match(ty):
                kind = "str"
            ps.append(ir.Param(name, kind, rest=p.type in ("spread_parameter", "variadic_parameter")))
            if self.lang == "php" and any(c.type in ("reference_modifier", "&") for c in p.children) or \
                    self.lang == "csharp" and any(c.type == "modifier" and _t(c) in ("out", "ref") for c in p.children):
                ps[-1].byref = True
        return ps

    def function(self, node, name, cls=None, decorators=(), qual=None, entry_kind="plain", body=None):
        saved = self.types
        self.types = {}
        ps = self.params(node, entry_kind) if node is not None else []
        if body is None:
            body = _f(node, "body")
        if body is not None and (body.type in ("arrow_expression_clause", "expression_body") or
                                 node.type == "arrow_function" and body.type != "compound_statement") or \
                (body is not None and self.lang == "java" and node.type == "lambda_expression" and body.type != "block"):
            inner = body.named_children[0] if body.type in ("arrow_expression_clause",) and body.named_children else body
            stmts = [ir.Return(_line(body), self.expr(inner))]
        else:
            stmts = self.block(body) if body is not None else []
        self.types = saved
        return ir.Function(name, ps, stmts, _line(node) if node is not None else 1, cls, file=self.path,
                           decorators=list(decorators), qualname=qual or name)


# ====================================================================== drivers
CLASS_NODES = {"class_declaration", "record_declaration", "struct_declaration", "interface_declaration",
               "enum_declaration", "trait_declaration"}
METHOD_NODES = {"method_declaration", "constructor_declaration", "local_function_statement", "function_definition"}
LAMBDA_NODES = {"lambda_expression", "anonymous_function", "arrow_function", "anonymous_method_expression",
                "anonymous_function_creation_expression"}


def _route_path(decos):
    for d in decos:
        m = re.match(r"^(\w+)\((.*)\)$", d)
        if m and (JAVA_ROUTE.match(m.group(1)) or CS_ROUTE.match(m.group(1)) or m.group(1) == "Route"):
            p = re.search(r"\"([^\"]*)\"", m.group(2))
            return m.group(1), p.group(1) if p else ""
        if JAVA_ROUTE.match(d) or CS_ROUTE.match(d):
            return d, ""
    return None


_DATA_TYPE = re.compile(r"^(String|string|char|Object|object|byte|\w*(Map|List|Set|Queue|Deque|Collection|Dictionary|"
                        r"Builder|Buffer|Stack|Vector|Properties|Optional))\b|\[\]")


def _qualify_fields(members, methods):
    """Java and C# name a field without `this.`: in the methods of the class, `name` becomes `self.name` when it is a
    field and not a local variable or a parameter. Calls on a field (repo.find(x)) are renamed only for plain data."""
    fields = {}
    for m in members:
        if m.type not in ("field_declaration", "property_declaration"):
            continue
        ty = _f(m, "type")
        holder = next((c for c in m.named_children if c.type == "variable_declaration"), None)
        if holder is not None:
            ty = _f(holder, "type") or ty
        for d in (holder or m).named_children:
            if d.type == "variable_declarator":
                nm = _f(d, "name") or next((c for c in d.named_children if c.type == "identifier"), None)
                if nm is not None:
                    fields[_t(nm)] = _t(ty) if ty is not None else ""
        if m.type == "property_declaration" and _f(m, "name") is not None:
            fields[_t(_f(m, "name"))] = _t(ty) if ty is not None else ""
    if not fields:
        return
    for m in members:
        nm = _f(m, "name")
        if m.type not in ("method_declaration", "constructor_declaration") or nm is None:
            continue
        fn = methods.get("__init__" if m.type == "constructor_declaration" else _t(nm))
        if fn is None:
            continue
        local, todo = {p.name for p in fn.params}, [m]
        while todo:
            x = todo.pop()
            if x.type in ("variable_declarator", "catch_formal_parameter", "enhanced_for_statement", "resource",
                          "instanceof_expression", "foreach_statement", "catch_declaration", "lambda_expression"):
                for f in ("name", "left", "parameters"):
                    if _f(x, f) is not None:
                        local |= set(re.findall(r"\w+", _t(_f(x, f))))
                if x.type == "variable_declarator" and _f(x, "name") is None and x.named_children:
                    local.add(_t(x.named_children[0]))
            todo += x.named_children
        names = set(fields) - local

        def walk(y):
            if isinstance(y, (list, tuple)):
                for z in y:
                    walk(z)
            elif isinstance(y, dict):
                for z in y.values():
                    walk(z)
            elif hasattr(y, "__dataclass_fields__"):
                if isinstance(y, ir.Name) and y.id.split(".")[0] in names:
                    y.id = "self." + y.id
                elif isinstance(y, ir.Call) and "." in y.func and y.func.split(".")[0] in names \
                        and _DATA_TYPE.search(fields[y.func.split(".")[0]]):
                    y.func = "self." + y.func
                for k in y.__dataclass_fields__:
                    walk(getattr(y, k))
        walk(fn.body)


def parse_lang_into(mod, path, lang, root=""):
    if lang not in _GRAMMARS:
        raise RuntimeError(f"{lang} support needs {PIP[lang]}: pip install -r requirements.txt")
    src = open(path, "rb").read()
    tree = Parser(_GRAMMARS[lang]).parse(src)
    mod.files[path] = src.decode("utf-8", "replace").splitlines()
    rel = os.path.relpath(path, root) if root else os.path.basename(path)
    low = Lower(mod, path, lang, rel)

    def add_function(fn):
        key = fn.name
        if key in mod.functions:
            key = f"{fn.name}@{rel}:{fn.line}"
        mod.functions[key] = fn

    def class_name(n):
        nm = _f(n, "name")
        return _t(nm) if nm is not None else f"<class>@{_line(n)}"

    def visit_class(n, outer_decos=()):
        cname = class_name(n)
        cdecos = low.annotations(n) + list(outer_decos)
        base = ""
        bl = next((c for c in n.named_children if c.type in ("base_list", "base_clause", "superclass")), None)
        if bl is not None:
            base = _t(bl)
        body = _f(n, "body") or next((c for c in n.named_children if c.type in ("class_body", "declaration_list")), None)
        methods, fields = {}, []
        members = body.named_children if body is not None else []
        low.class_methods = {_t(_f(m, "name")) for m in members if m.type in METHOD_NODES and _f(m, "name") is not None}
        is_controller = bool(re.search(r"Controller|RestController|ApiController", " ".join(cdecos) + " " + base)) \
            or cname.endswith("Controller")
        is_servlet = "HttpServlet" in base
        class_route = _route_path(cdecos)
        for m in members:
            if m.type in CLASS_NODES:
                visit_class(m)
                low.class_methods = {_t(_f(x, "name")) for x in members if x.type in METHOD_NODES and _f(x, "name") is not None}
                continue
            if m.type in ("field_declaration", "property_declaration", "property_declaration_list"):
                if lang == "java":
                    for d in m.named_children:
                        if d.type == "variable_declarator" and _f(d, "value") is not None:
                            fields.append(ir.Assign(_line(d), ir.Name(_line(d), f"self.{_t(_f(d, 'name'))}"),
                                                    low.expr(_f(d, "value"))))
                elif lang == "csharp":
                    vd = next((c for c in m.named_children if c.type == "variable_declaration"), None)
                    for d in vd.named_children if vd is not None else []:
                        if d.type == "variable_declarator":
                            nm = _f(d, "name") or next((c for c in d.named_children if c.type == "identifier"), None)
                            val = [c for c in d.named_children if nm is None or c.id != nm.id]
                            if nm is not None and val:
                                v = val[-1].named_children[0] if val[-1].type == "equals_value_clause" else val[-1]
                                fields.append(ir.Assign(_line(d), ir.Name(_line(d), f"self.{_t(nm)}"), low.expr(v)))
                continue
            if m.type not in METHOD_NODES and m.type != "method_declaration":
                continue
            nm_node = _f(m, "name")
            mname = _t(nm_node) if nm_node is not None else "<anon>"
            if m.type == "constructor_declaration" or mname == "__construct":
                mname = "__init__"
            mdecos = low.annotations(m)
            route = _route_path(mdecos)
            entry_kind = "plain"
            decos = list(mdecos)
            if route is not None or (is_servlet and mname in ("doGet", "doPost", "doPut", "doDelete", "service")):
                entry_kind = "route"
                verb, rp = route if route is not None else (mname, "")
                cp = class_route[1] if class_route else ""
                cp = cp.replace("[controller]", cname[:-10].lower() if cname.endswith("Controller") else cname.lower())
                rp = rp.replace("[action]", mname)
                decos = [f"route:{verb}"] + decos
                label = f"{verb.replace('Mapping', '').replace('Http', '').upper()} {('/' + cp.strip('/') if cp else '')}{('/' + rp.lstrip('/')) if rp else ''}".strip()
            elif lang == "csharp" and is_controller and "public" in _t(next((c for c in m.children if c.type == "modifier"), m))[:6] \
                    and mname != "__init__" and not any(d.startswith("NonAction") for d in mdecos):
                entry_kind = "route"                    # public action of an ASP.NET controller (conventional routing)
                decos = ["route:ACTION"] + decos
                label = f"ACTION {cname}.{mname}"
            elif lang == "php" and is_controller and mname != "__init__":
                vis = next((c for c in m.named_children if c.type == "visibility_modifier"), None)
                if vis is None or _t(vis) == "public":
                    entry_kind = "route"
                    decos = ["route:ACTION"] + decos
                    label = f"ACTION {cname}.{mname}"
            decos += [d for d in cdecos if d not in decos]
            qual = f"{label} -> {cname}.{mname}" if entry_kind == "route" else f"{cname}.{mname}"
            fn = low.function(m, mname, cname, decos, qual, entry_kind)
            fn.static = lang in ("java", "csharp") and any(
                "static" in _t(c).split() for c in m.children if c.type in ("modifiers", "modifier"))
            ir.add_method(methods, mname, fn)
            visit_inner(m, cname)
        if fields:
            init = methods.get("__init__")
            if init is None:
                methods["__init__"] = ir.Function("__init__", [], fields, _line(n), cname, file=path,
                                                  qualname=f"{cname}.__init__")
            else:
                init.body = fields + init.body
        if lang in ("java", "csharp"):
            _qualify_fields(members, methods)
        key = cname if cname not in mod.classes else f"{rel}:{cname}"
        mod.classes[key] = methods
        low.class_methods = set()

    def visit_inner(n, cls):
        """lambdas / closures inside a body become functions (callbacks resolved by __fnref__)."""
        for c in n.named_children:
            if c.type in LAMBDA_NODES:
                fn = low.function(c, f"<anon>@{rel}:{_line(c)}", None, (), None, "plain")
                fn.nested = True
                add_function(fn)
            if c.type in CLASS_NODES:
                visit_class(c)
                continue
            visit_inner(c, cls)

    def laravel_routes(n):
        """Route::get('/x', function (...) {...})->middleware('auth')  and  Route::middleware('auth')->group(...)"""
        found = []

        def walk(x, mws):
            if x.type == "scoped_call_expression" and _t(_f(x, "scope")) == "Route":
                verb = _t(_f(x, "name")).lower()
                args = [a.named_children[0] for a in (_f(x, "arguments").named_children if _f(x, "arguments") is not None else [])
                        if a.type == "argument" and a.named_children]
                if verb in ("get", "post", "put", "patch", "delete", "any", "match") and len(args) >= 2:
                    chain = []
                    p = x.parent
                    while p is not None and p.type == "member_call_expression":
                        if _t(_f(p, "name")) == "middleware":
                            chain.append(f"middleware({_t(_f(p, 'arguments'))[1:-1]})")
                        p = p.parent
                    found.append((verb.upper(), low.string(args[0]) if args[0].type in ("string", "encapsed_string") else "",
                                  args[-1], mws + chain))
            if x.type == "member_call_expression" and _t(_f(x, "name")) == "group":
                o = _f(x, "object")
                extra = []
                y = o
                while y is not None and y.type in ("member_call_expression", "scoped_call_expression"):
                    if _t(_f(y, "name")) == "middleware":
                        extra.append(f"middleware({_t(_f(y, 'arguments'))[1:-1]})")
                    y = _f(y, "object") if y.type == "member_call_expression" else None
                for c in x.named_children:
                    walk(c, mws + extra)
                return
            for c in x.named_children:
                walk(c, mws)
        walk(n, [])
        return found

    rootn = tree.root_node
    if lang == "php":
        consts = mod.constants.setdefault(path, {})
        top = []
        handled = set()
        for verb, rp, handler, mws in laravel_routes(rootn):
            if handler.type in LAMBDA_NODES:
                label = f"{verb} {rp}"
                fn = low.function(handler, label, None, [f"route:{verb}"] + mws, label, "route")
                fn.params = [ir.Param(p.name, "state" if p.kind == "state" else p.kind) for p in fn.params]
                add_function(fn)
                handled.add(handler.id)
        for c in rootn.named_children:
            if c.type in CLASS_NODES:
                visit_class(c)
            elif c.type == "function_definition":
                add_function(low.function(c, _t(_f(c, "name")), None, (), None, "plain"))
                visit_inner(c, None)
            elif c.type in ("namespace_definition",):
                body = _f(c, "body")
                for d in body.named_children if body is not None else []:
                    if d.type in CLASS_NODES:
                        visit_class(d)
                    elif d.type == "function_definition":
                        add_function(low.function(d, _t(_f(d, "name")), None, (), None, "plain"))
                    else:
                        top.append(d)
            elif c.type in ("const_declaration",):
                for el in c.named_children:
                    kids = el.named_children
                    if len(kids) == 2 and kids[1].type in ("string", "encapsed_string"):
                        consts[_t(kids[0])] = low.string(kids[1])
            else:
                top.append(c)
        stmts = []
        for c in top:
            if c.type == "expression_statement" and c.named_children and c.named_children[0].type == "scoped_call_expression" \
                    and _t(_f(c.named_children[0], "scope")) == "Route":
                continue
            if c.type == "expression_statement" and c.named_children and c.named_children[0].type == "member_call_expression" \
                    and "Route::" in _t(c)[:80]:
                continue
            stmts += low.stmt(c)
        if any(not isinstance(s, (ir.Assign,)) or True for s in stmts) and stmts:
            label = f"<script> {rel}"
            add_function(ir.Function(label, [], stmts, 1, None, file=path, decorators=["route:script"], qualname=label))
        visit_inner_top = [c for c in top]
        for c in visit_inner_top:
            visit_inner(c, None)
    else:
        def walk(n, outer=()):
            for c in n.named_children:
                if c.type in CLASS_NODES:
                    visit_class(c, outer)
                elif c.type in ("namespace_declaration", "file_scoped_namespace_declaration", "declaration_list",
                                "program", "compilation_unit"):
                    walk(c, outer)
                elif c.type == "global_statement":
                    for s in c.named_children:
                        if s.type == "local_function_statement":
                            add_function(low.function(s, _t(_f(s, "name")), None, (), None, "plain"))
                elif c.type == "method_declaration":
                    add_function(low.function(c, _t(_f(c, "name")), None, low.annotations(c), None, "plain"))
        walk(rootn)
        if lang == "csharp":
            # top-level statements (Program.cs) and minimal APIs: app.MapGet("/x", (string q) => ...)
            top = [c for c in rootn.named_children if c.type == "global_statement"]
            stmts = []
            for g in top:
                for s in g.named_children:
                    if s.type != "local_function_statement":
                        stmts += low.stmt(s)

            def minimal(x):
                if x.type == "invocation_expression":
                    fn = _f(x, "function")
                    if fn is not None and fn.type == "member_access_expression":
                        verb = _t(_f(fn, "name"))
                        m = re.match(r"^Map(Get|Post|Put|Delete|Patch)$", verb)
                        an = _f(x, "arguments")
                        args = [a.named_children[-1] for a in (an.named_children if an is not None else []) if a.named_children]
                        if m and len(args) >= 2 and args[-1].type in LAMBDA_NODES:
                            rp = low.string(args[0]) if args[0].type == "string_literal" else ""
                            label = f"{m.group(1).upper()} {rp}"
                            mws = []
                            p = x.parent
                            while p is not None and p.type in ("member_access_expression", "invocation_expression"):
                                if p.type == "member_access_expression" and _t(_f(p, "name")) == "RequireAuthorization":
                                    mws.append("RequireAuthorization")
                                p = p.parent
                            add_function(low.function(args[-1], label, None, [f"route:{m.group(1).upper()}"] + mws,
                                                      label, "route"))
                for c in x.named_children:
                    minimal(c)
            for g in top:
                minimal(g)
            if stmts:
                label = f"<program> {rel}"
                add_function(ir.Function("Main", [], stmts, 1, None, file=path, decorators=[], qualname=label))
    if rootn.has_error:
        mod.warnings.append((path, 0, "syntax errors in the file: some parts were skipped"))
