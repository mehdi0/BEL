# Development

## Tests

```bash
python3 tests/run_tests.py
```

| Suite | What it checks |
|---|---|
| `examples/testbed` | 129 vulnerabilities in 12 languages, 67 safe twins and 17 traps: all found, no false positive |
| `examples/false-unsat-traps` | 31 vulnerabilities that are easy to prove safe by mistake, and 19 safe twins ([answer key](../examples/false-unsat-traps/ANSWER_KEY.md)) |
| `tests/forms` | 596 small vulnerable programs in 11 languages, one per way of writing an assignment, a call or a branch: none may be "proven" |
| `tests/attacks` | 81 annotated points for the newer classes of attack |
| `tests/stored` | second-order paths |
| agent, watch | baseline, git hook, MCP server; recovery from a solver that hangs or crashes |

A wrong "no exploitable path" is the most serious defect BEL can have. When you find one, add it to `tests/forms` or to
`examples/false-unsat-traps`.

The C and C++ witnesses of the testbed crash the real binaries under AddressSanitizer and UBSan at the predicted lines
(`./run_demo.sh`). The [OWASP Benchmark](BENCHMARK.md) is run before every release.

## Building the binaries

Releases are built by GitHub Actions (`.github/workflows/release.yml`) when a tag `v*` is pushed: Linux
x86_64 and ARM64, macOS Apple Silicon and Intel, Windows x64, each with a smoke test and a SHA-256 checksum.
The same workflow then updates the Homebrew formula in
[mehdi0/homebrew-bel](https://github.com/mehdi0/homebrew-bel) (template in `packaging/homebrew/`).

To build for your own system:

```bash
bash packaging/build.sh                                      # macOS, Linux
powershell -ExecutionPolicy Bypass -File packaging\build.ps1 # Windows
```

The archive lands in `dist/`. PyInstaller binaries need a C library at least as recent as the one of the
build machine: glibc 2.35 for Linux x86_64 and 2.39 for Linux ARM64.

---

## Repository layout

```text
bel/ir.py              common IR                     bel/engine.py         symbolic execution + Z3
bel/frontend_c.py      C -> IR                       bel/frontend_cpp.py   C++ -> IR
bel/frontend_py.py     Python -> IR                  bel/frontend_ts.py    TypeScript / JavaScript -> IR
bel/frontend_lang.py   Java, C#, PHP -> IR           bel/frontend_go.py    Go -> IR
bel/frontend_kotlin.py Kotlin -> IR                 bel/frontend_ruby.py  Ruby -> IR
bel/frontend_rust.py   Rust -> IR
bel/project.py         files and folders             bel/results.py        aggregation, graph
bel/classify.py        features -> CWE               bel/cwe.py            MITRE catalog
bel/report.py          text and JSON reports         bel/sarif.py          SARIF 2.1.0
bel/secrets_scan.py    secrets and indicators        bel/finding_export.py JSON export of one finding
bel/docx_report.py     Word export of one finding    bel/server.py         local web app
bel/architecture.py    components, entry points      bel/attack.py         attack vector, CVSS, CAPEC, ATT&CK
bel/vectors.py         newer classes of attack       bel/supervise.py      process supervisor
bel/agent.py           coding agents, git hook, MCP server
web/index.html         interface (Three.js)          web/architecture.js   isometric map and flow drawing
specs/                 what a vulnerability is
examples/              vulnerable and fixed code     tests/run_tests.py    regression tests
tests/suites.py        attacks, stored data, agents, supervisor, 596 program forms
examples/false-unsat-traps/   code built to be wrongly proven safe, with its answer key
benchmarks/            OWASP Benchmark harness
bel/contract_check.py  differential tests of the sanitizer contracts (bel verify-contracts)
CHANGELOG.md           what changed in each version
packaging/             binary builds and the Homebrew formula template
docs/                  this documentation, logo and screenshots
install.sh             one-line installer for macOS and Linux
```
