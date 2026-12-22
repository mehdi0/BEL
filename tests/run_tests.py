"""Regression tests: python3 tests/run_tests.py (from the project folder)."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from bel import results                     # noqa: E402
from bel.classify import Classifier          # noqa: E402

SPEC = json.load(open(os.path.join(ROOT, "specs", "default.json")))
CLF = Classifier()

if __name__ != "__main__":
    sys.exit("run this file as a program")

# expected (CWE, file, line): classification is dynamic, so it is checked too
EXPECTED = {
    "vuln_server.c": {("CWE-369", "vuln_server.c", 20), ("CWE-787", "vuln_server.c", 26),
                      ("CWE-787", "vuln_server.c", 36), ("CWE-787", "vuln_server.c", 43),
                      ("CWE-78", "vuln_server.c", 51), ("CWE-862", "vuln_server.c", 81)},
    "safe_server.c": set(),
    "inventory_service.py": {("CWE-89", "inventory_service.py", 24), ("CWE-129", "inventory_service.py", 41),
                             ("CWE-369", "inventory_service.py", 45), ("CWE-78", "inventory_service.py", 49),
                             ("CWE-22", "inventory_service.py", 57), ("CWE-862", "inventory_service.py", 71)},
    "inventory_service_safe.py": set(),
    "webapp": {("CWE-78", "app.py", 35), ("CWE-918", "app.py", 49), ("CWE-601", "app.py", 55),
               ("CWE-1336", "app.py", 61), ("CWE-862", "app.py", 76), ("CWE-369", "app.py", 95),
               ("CWE-89", "storage.py", 11)},
    "node-api": {("CWE-78", "src/server.ts", 30), ("CWE-22", "src/server.ts", 35), ("CWE-918", "src/server.ts", 45),
                 ("CWE-601", "src/server.ts", 50), ("CWE-862", "src/server.ts", 59), ("CWE-79", "src/server.ts", 73),
                 ("CWE-79", "src/server.ts", 46),   # fetched page of an attacker-chosen URL sent back as HTML
                 ("CWE-347", "src/auth.ts", 8),      # the access-check middleware reads the token without verifying it
                 ("CWE-89", "src/store.ts", 9)},
    # anti false-UNSAT suite: each T is easy to wrongly prove safe; the S twins must stay UNSAT (ANSWER_KEY.md)
    "false-unsat-traps": {("CWE-78", "traps.py", 31), ("CWE-89", "traps.py", 47), ("CWE-79", "traps.py", 63),
                          ("CWE-79", "traps.py", 77), ("CWE-78", "traps.py", 84), ("CWE-78", "traps.py", 93),
                          ("CWE-22", "traps.py", 103), ("CWE-78", "traps.py", 124), ("CWE-78", "traps.py", 157),
                          ("CWE-190", "traps.c", 13), ("CWE-190", "traps.c", 31), ("CWE-787", "traps.c", 40),
                          ("CWE-787", "traps.c", 58),
                          ("CWE-78", "traps_controller.rb", 8), ("CWE-89", "traps.py", 178),
                          ("CWE-78", "traps.py", 207), ("CWE-22", "traps.py", 224), ("CWE-22", "traps.py", 253),
                          ("CWE-22", "TrapsController.java", 27), ("CWE-89", "traps.php", 9),
                          ("CWE-78", "traps.c", 76), ("CWE-1335", "traps.c", 82), ("CWE-190", "traps.c", 89),
                          ("CWE-78", "traps.py", 261), ("CWE-78", "traps.py", 274), ("CWE-79", "traps.py", 288),
                          ("CWE-22", "TrapsServlet.java", 12), ("CWE-79", "TrapsServlet.java", 19),
                          ("CWE-22", "TrapsServlet.java", 25), ("CWE-22", "traps.py", 301)},
    # mixed project in 12 languages: see its ANSWER_KEY.md
    "testbed": {("CWE-89", "server-node/src/db.ts", 9), ("CWE-78", "server-node/src/app.ts", 31),
                ("CWE-22", "server-node/src/app.ts", 42), ("CWE-918", "server-node/src/app.ts", 63),
                ("CWE-601", "server-node/src/app.ts", 75), ("CWE-79", "server-node/src/app.ts", 80),
                ("CWE-94", "server-node/src/app.ts", 86), ("CWE-502", "server-node/src/app.ts", 100),
                ("CWE-347", "server-node/src/app.ts", 106), ("CWE-328", "server-node/src/app.ts", 112),
                ("CWE-338", "server-node/src/app.ts", 119), ("CWE-862", "server-node/src/app.ts", 132),
                ("CWE-89", "api-python/app.py", 23), ("CWE-78", "api-python/app.py", 37),
                ("CWE-22", "api-python/app.py", 53), ("CWE-502", "api-python/app.py", 60),
                ("CWE-918", "api-python/app.py", 68), ("CWE-1336", "api-python/app.py", 75),
                ("CWE-502", "api-python/app.py", 81), ("CWE-129", "api-python/app.py", 90),
                ("CWE-369", "api-python/app.py", 108), ("CWE-862", "api-python/app.py", 123),
                ("CWE-489", "api-python/app.py", 129), ("CWE-787", "native-c/tool.c", 16),
                ("CWE-787", "native-c/tool.c", 36), ("CWE-134", "native-c/tool.c", 42),
                ("CWE-369", "native-c/tool.c", 53), ("CWE-78", "native-c/tool.c", 60),
                ("CWE-787", "native-c/tool.c", 70), ("CWE-94", "web-client/src/Preview.tsx", 4),
                # second batch: IDOR, prototype pollution, ReDoS, regex injection, stored SSRF, mass assignment,
                # NoSQL injection, router-level auth, callbacks, XXE, loop invariants
                ("CWE-639", "server-node/src/more.ts", 20), ("CWE-1321", "server-node/src/more.ts", 35),
                ("CWE-1321", "server-node/src/more.ts", 51), ("CWE-1333", "server-node/src/more.ts", 58),
                ("CWE-625", "server-node/src/more.ts", 72), ("CWE-918", "server-node/src/more.ts", 79),
                ("CWE-915", "server-node/src/more.ts", 85), ("CWE-943", "server-node/src/more.ts", 97),
                ("CWE-862", "server-node/src/more.ts", 117), ("CWE-78", "server-node/src/more.ts", 125),
                ("CWE-611", "api-python/extra.py", 19), ("CWE-943", "api-python/extra.py", 33),
                ("CWE-1333", "api-python/extra.py", 48), ("CWE-639", "api-python/extra.py", 55),
                ("CWE-915", "api-python/extra.py", 73), ("CWE-787", "native-c/tool.c", 92),
                # third batch: Java (Spring + servlet API), C# (ASP.NET Core), PHP (plain scripts + Laravel routes)
                ("CWE-89", "api-java/src/main/java/com/acme/ItemController.java", 24),
                ("CWE-78", "api-java/src/main/java/com/acme/ItemController.java", 39),
                ("CWE-22", "api-java/src/main/java/com/acme/ItemController.java", 53),
                ("CWE-918", "api-java/src/main/java/com/acme/ItemController.java", 66),
                ("CWE-502", "api-java/src/main/java/com/acme/ItemController.java", 72),
                ("CWE-129", "api-java/src/main/java/com/acme/ItemController.java", 80),
                ("CWE-369", "api-java/src/main/java/com/acme/ItemController.java", 96),
                ("CWE-862", "api-java/src/main/java/com/acme/ItemController.java", 102),
                ("CWE-601", "api-java/src/main/java/com/acme/ItemController.java", 115),
                ("CWE-79", "api-java/src/main/java/com/acme/ItemController.java", 121),
                ("CWE-89", "api-csharp/Controllers/OrdersController.cs", 25),
                ("CWE-78", "api-csharp/Controllers/OrdersController.cs", 42),
                ("CWE-22", "api-csharp/Controllers/OrdersController.cs", 50),
                ("CWE-918", "api-csharp/Controllers/OrdersController.cs", 65),
                ("CWE-601", "api-csharp/Controllers/OrdersController.cs", 73),
                ("CWE-502", "api-csharp/Controllers/OrdersController.cs", 88),
                ("CWE-369", "api-csharp/Controllers/OrdersController.cs", 95),
                ("CWE-862", "api-csharp/Controllers/OrdersController.cs", 102),
                ("CWE-79", "api-csharp/Controllers/OrdersController.cs", 120),
                ("CWE-89", "web-php/index.php", 9), ("CWE-79", "web-php/index.php", 22),
                ("CWE-78", "web-php/index.php", 32), ("CWE-98", "web-php/index.php", 42),
                ("CWE-94", "web-php/index.php", 47), ("CWE-502", "web-php/index.php", 52),
                ("CWE-601", "web-php/index.php", 57), ("CWE-918", "web-php/index.php", 62),
                ("CWE-79", "web-php/index.php", 62), ("CWE-862", "web-php/admin.php", 17),
                ("CWE-369", "web-php/admin.php", 24), ("CWE-89", "web-php/routes/web.php", 9),
                ("CWE-862", "web-php/routes/web.php", 26),
                # Go (net/http + gin)
                ("CWE-89", "api-go/main.go", 22), ("CWE-78", "api-go/main.go", 36), ("CWE-22", "api-go/main.go", 49),
                ("CWE-918", "api-go/main.go", 62), ("CWE-601", "api-go/main.go", 68), ("CWE-79", "api-go/main.go", 73),
                ("CWE-129", "api-go/main.go", 83), ("CWE-369", "api-go/main.go", 100),
                ("CWE-862", "api-go/main.go", 114),
                # C++ (classes, std::string, std::vector, new[], std::cin)
                ("CWE-787", "native-cpp/vault.cpp", 18), ("CWE-787", "native-cpp/vault.cpp", 29),
                ("CWE-78", "native-cpp/vault.cpp", 36), ("CWE-134", "native-cpp/vault.cpp", 41),
                ("CWE-125", "native-cpp/vault.cpp", 51), ("CWE-129", "native-cpp/vault.cpp", 57),
                ("CWE-787", "native-cpp/vault.cpp", 72), ("CWE-369", "native-cpp/vault.cpp", 78),
                ("CWE-787", "native-cpp/vault.cpp", 84),
                # Kotlin (Spring + Ktor), Ruby (Rails + Sinatra), Rust (axum)
                ("CWE-89", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 19),
                ("CWE-78", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 30),
                ("CWE-22", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 43),
                ("CWE-918", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 56),
                ("CWE-129", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 66),
                ("CWE-369", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 79),
                ("CWE-862", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 92),
                ("CWE-601", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 105),
                ("CWE-79", "api-kotlin/src/main/kotlin/com/acme/ItemController.kt", 117),
                ("CWE-78", "api-kotlin/src/main/kotlin/com/acme/Application.kt", 14),
                ("CWE-862", "api-kotlin/src/main/kotlin/com/acme/Application.kt", 28),
                ("CWE-78", "api-ruby/app.rb", 7),
                ("CWE-89", "api-ruby/app/controllers/items_controller.rb", 7),
                ("CWE-78", "api-ruby/app/controllers/items_controller.rb", 20),
                ("CWE-78", "api-ruby/app/controllers/items_controller.rb", 32),
                ("CWE-22", "api-ruby/app/controllers/items_controller.rb", 44),
                ("CWE-918", "api-ruby/app/controllers/items_controller.rb", 56),
                ("CWE-601", "api-ruby/app/controllers/items_controller.rb", 68),
                ("CWE-502", "api-ruby/app/controllers/items_controller.rb", 78),
                ("CWE-94", "api-ruby/app/controllers/items_controller.rb", 90),
                ("CWE-79", "api-ruby/app/controllers/items_controller.rb", 95),
                ("CWE-369", "api-ruby/app/controllers/items_controller.rb", 107),
                ("CWE-915", "api-ruby/app/controllers/items_controller.rb", 126),
                ("CWE-862", "api-ruby/app/controllers/items_controller.rb", 138),
                ("CWE-89", "api-rust/src/main.rs", 23),
                ("CWE-78", "api-rust/src/main.rs", 40),
                ("CWE-22", "api-rust/src/main.rs", 53),
                ("CWE-918", "api-rust/src/main.rs", 67),
                ("CWE-129", "api-rust/src/main.rs", 79),
                ("CWE-369", "api-rust/src/main.rs", 93),
                ("CWE-601", "api-rust/src/main.rs", 107),
                ("CWE-79", "api-rust/src/main.rs", 113),
                ("CWE-862", "api-rust/src/main.rs", 124)},
}

# points that must NOT be reported as "no exploitable path" (second-order flows: reported apart, never proven)
NOT_PROVEN = {"false-unsat-traps": {("traps.py", 245)}}

def unknown_provenance_check():
    """A value of unknown provenance (a construct with no known operands) reaching a sink: never proven, reported
    apart with low confidence."""
    import tempfile
    from bel import ir as _ir, engine as _engine, project as _project
    src = ("from flask import Flask, request\nimport os\napp = Flask(__name__)\n"
           "@app.route('/x')\ndef x():\n    v = PLACEHOLDER\n    os.system('ls ' + v)\n")
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "u.py")
        open(p, "w").write(src)
        orig = _project.load
        def patched(*a, **k):
            pr = orig(*a, **k)
            for _, m in pr.programs.items():
                for fn in m.functions.values():
                    for st_ in fn.body:
                        if isinstance(st_, _ir.Assign) and getattr(st_.value, "id", "") == "PLACEHOLDER":
                            st_.value = _ir.Call(st_.line, "__unknown__", [])
            return pr
        _project.load = patched
        try:
            R = results.run(d, SPEC, CLF)
        finally:
            _project.load = orig
    direct = [f for _, _, f in R.findings()]
    hidden = [f for _, _, f in R.findings(show_all=True) if f.evidence.startswith("unknown provenance")]
    proven = [k for _, k, v in R.site_list if not v["sat"] and k[0] == "shell-injection"]
    return not direct and len(hidden) == 1 and not proven


ok = True
for name, expected in EXPECTED.items():
    R = results.run(os.path.join(ROOT, "examples", name), SPEC, CLF)
    got = {(f.cls["id"], an.m.rel(f.file), f.line) for _, an, f in R.findings()}
    incomplete = any(an.incomplete for _, an in R.analyzers)
    proven = {(an.m.rel(f), l) for an, (r, f, l), v in R.site_list if not v["sat"] and not v["unknown"]}
    wrong = NOT_PROVEN.get(name, set()) & proven
    second = {(an.m.rel(f.file), f.line) for _, an, f in R.findings(show_all=True) if not f.attacker_controlled}
    missing2 = NOT_PROVEN.get(name, set()) - second
    passed = got == expected and not incomplete and not wrong and not missing2
    ok = ok and passed
    print(f"{'PASS' if passed else 'FAIL'}  {name:<28} found={len(got)} expected={len(expected)}")
    if not passed:
        print("      missing:", expected - got, " unexpected:", got - expected, " incomplete:", incomplete,
              " wrongly proven:", wrong, " second-order not reported:", missing2)
up = unknown_provenance_check()
ok = ok and up
print(f"{'PASS' if up else 'FAIL'}  unknown-provenance values: reported apart, never proven")
sys.stdout.flush()
# a program of its own: on macOS and Windows its worker processes import the main file again
ok = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "suites.py")]).returncode == 0 and ok
sys.exit(0 if ok else 1)
