"""
Loading a single file or a whole folder (e.g. a git repository).

All files of the same language are merged into one IR program, so the engine
follows calls across files and the exploitation path reports file:line for
every step.
"""
import os
import time

from . import ir
from .frontend_c import parse_c_into
from .frontend_py import parse_py_into
from .frontend_ts import parse_ts_into, AVAILABLE as TS_AVAILABLE, IMPORT_ERROR as TS_IMPORT_ERROR
from . import frontend_lang
from . import frontend_go
from . import frontend_cpp
from . import frontend_kotlin
from . import frontend_ruby
from . import frontend_rust

LANGS = {".c": "c", ".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "typescript",
         ".jsx": "typescript", ".mjs": "typescript", ".cjs": "typescript", ".mts": "typescript", ".cts": "typescript",
         ".java": "java", ".cs": "csharp", ".php": "php", ".phtml": "php", ".inc": "php", ".go": "go",
         ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".c++": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp",
         ".ipp": "cpp", ".h": "c_header", ".kt": "kotlin", ".rb": "ruby", ".rs": "rust"}
# languages parsed by a dedicated tree-sitter frontend module: language -> (module, parse function)
EXTRA = {"kotlin": (frontend_kotlin, "parse_kotlin_into"), "ruby": (frontend_ruby, "parse_ruby_into"),
         "rust": (frontend_rust, "parse_rust_into")}
SKIP_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "__pycache__",
             "site-packages", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".idea", ".vscode"}
# folders that hold dependencies or build output: analysed only with include_deps
DEPS_DIRS = {"node_modules", "site-packages", "dist", "build", "vendor", "public", "static", "out", "lib", "bower_components",
             "target", "bin", "obj", ".gradle"}
ALWAYS_SKIP = {".git", ".hg", ".svn", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", ".idea", ".vscode",
               "coverage", ".next", ".nuxt"}


class Project:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.programs = {}            # language -> ir.Module
        self.files = {}               # language -> [file]
        self.errors = []              # (file, reason)
        self.skipped = 0
        self.missing = {}             # language -> how to enable it
        self.skipped_generated = []   # minified / bundled files left out (see include_deps)
        self.load_time = 0.0

    def summary(self):
        n_fun = sum(len(p.functions) + sum(len(m) for m in p.classes.values()) for p in self.programs.values())
        return {
            "root": self.root,
            "files_by_language": {k: len(v) for k, v in self.files.items()},
            "parse_errors": len(self.errors),
            "functions": n_fun,
            "unsupported_constructs": sum(len(p.warnings) for p in self.programs.values()),
        }


def discover(root, exclude=(), include_tests=False, include_deps=False):
    root = os.path.abspath(root)
    if os.path.isfile(root):
        yield root
        return
    for d, dirs, files in os.walk(root):
        skip = ALWAYS_SKIP if include_deps else (SKIP_DIRS | (DEPS_DIRS - {"lib"}) | ALWAYS_SKIP)
        dirs[:] = sorted(x for x in dirs if x not in skip and (include_deps or not x.startswith("."))
                         and x not in ALWAYS_SKIP
                         and not any(x == e or os.path.join(d, x).endswith(e) for e in exclude)
                         and (include_tests or x not in ("tests", "test", "spec", "testing", "__tests__", "e2e",
                                                         "e2e-tests", "cypress", "playwright")))
        for f in sorted(files):
            if os.path.splitext(f)[1] in LANGS:
                if f.endswith(".d.ts") or ".map." in f:
                    continue
                if not include_deps and f.endswith((".min.js", ".bundle.js")):
                    continue
                if not include_tests and (f.startswith("test_") or f.endswith("_test.py")
                                          or ".spec." in f or ".test." in f or ".e2e." in f
                                          or f.endswith(("Test.java", "Tests.java", "IT.java", "Test.cs", "Tests.cs",
                                                         "Test.php", "_test.go", "Test.kt", "Tests.kt",
                                                         "_spec.rb", "_test.rb"))):
                    continue
                yield os.path.join(d, f)


def _is_generated(path):
    """Minified or bundled JavaScript (one huge line, or a source map next to it)."""
    try:
        if os.path.exists(path + ".map"):
            return True
        with open(path, "rb") as fh:
            head = fh.read(200_000)
        lines = head.split(b"\n")
        return any(len(l) > 3000 for l in lines) or (len(head) > 20_000 and len(head) / max(1, len(lines)) > 400)
    except OSError:
        return False


def load(path, exclude=(), include_tests=False, langs=None, progress=None, include_deps=False) -> Project:
    t0 = time.monotonic()
    root = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
    proj = Project(root)
    files = list(discover(path, exclude, include_tests, include_deps))
    has_cpp = any(LANGS[os.path.splitext(f)[1]] == "cpp" for f in files)
    for i, f in enumerate(files):
        lang = LANGS[os.path.splitext(f)[1]]
        if lang == "c_header":
            if not has_cpp:
                continue                 # C headers: declarations only, the C frontend reads the .c files
            lang = "cpp"
        if langs and lang not in langs:
            continue
        if progress:
            progress(i, len(files), f)
        if lang == "typescript" and not TS_AVAILABLE:
            proj.missing["typescript"] = ("TypeScript/JavaScript support needs tree-sitter: run "
                                          "'pip install -r requirements.txt' in the BEL venv "
                                          f"({TS_IMPORT_ERROR})")
            proj.skipped += 1
            continue
        if lang in ("java", "csharp", "php") and not frontend_lang.available(lang):
            proj.missing[lang] = (f"{lang} support needs {frontend_lang.PIP[lang]}: run "
                                  "'pip install -r requirements.txt'")
            proj.skipped += 1
            continue
        if lang == "cpp" and not frontend_cpp.available():
            proj.missing["cpp"] = "C++ support needs tree-sitter-cpp: run 'pip install -r requirements.txt'"
            proj.skipped += 1
            continue
        if lang in EXTRA and not EXTRA[lang][0].available():
            proj.missing[lang] = f"{lang} support needs {EXTRA[lang][0].PIP}: run 'pip install -r requirements.txt'"
            proj.skipped += 1
            continue
        if lang == "go" and not frontend_go.available():
            proj.missing["go"] = "go support needs tree-sitter-go: run 'pip install -r requirements.txt'"
            proj.skipped += 1
            continue
        prog = proj.programs.get(lang)
        if prog is None:
            prog = proj.programs[lang] = ir.Module(lang, f, root=os.path.abspath(root))
        try:
            if os.path.getsize(f) > 2_000_000:
                proj.errors.append((f, "file too large (> 2 MB), skipped"))
                continue
            if lang == "typescript" and not include_deps and _is_generated(f):
                proj.skipped_generated.append(f)
                continue
            if lang == "c":
                parse_c_into(prog, f)
            elif lang == "typescript":
                parse_ts_into(prog, f, root)
            elif lang in ("java", "csharp", "php"):
                frontend_lang.parse_lang_into(prog, f, lang, root)
            elif lang == "go":
                frontend_go.parse_go_into(prog, f, root)
            elif lang == "cpp":
                frontend_cpp.parse_cpp_into(prog, f, root)
            elif lang in EXTRA:
                getattr(EXTRA[lang][0], EXTRA[lang][1])(prog, f, root)
            else:
                parse_py_into(prog, f, root)
            proj.files.setdefault(lang, []).append(f)
        except Exception as e:
            proj.errors.append((f, f"{type(e).__name__}: {str(e)[:140]}"))
    if "go" in proj.programs:
        frontend_go.finalize(proj.programs["go"])
    for lang, (module, _) in EXTRA.items():
        if lang in proj.programs and hasattr(module, "finalize"):
            module.finalize(proj.programs[lang])
    proj.load_time = time.monotonic() - t0
    return proj
