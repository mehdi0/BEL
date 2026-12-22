<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bel-logo.svg">
    <img src="docs/assets/bel-logo-light.svg" alt="BEL logo" width="112">
  </picture>
</p>

<h1 align="center">BEL</h1>

<p align="center"><b>Formal vulnerability analysis for source code</b></p>

<p align="center">
  <a href="#install">Install</a> &nbsp;·&nbsp;
  <a href="#web-app">Web app</a> &nbsp;·&nbsp;
  <a href="#command-line">Command line</a> &nbsp;·&nbsp;
  <a href="#coding-agents-and-git">Coding agents</a> &nbsp;·&nbsp;
  <a href="#results">Results</a> &nbsp;·&nbsp;
  <a href="#documentation">Documentation</a>
</p>

BEL is a static analyser that finds exploitable vulnerabilities in source code. It follows the data an attacker controls
from every entry point of an application to the operations that can be abused, translates each path into a formula, and
uses the [Z3](https://github.com/Z3Prover/z3) solver to decide whether the vulnerability can be reached.

For each sensitive point BEL gives one of three results:

| Result | Meaning | What the report contains |
|---|---|---|
| **Exploitable** | an input reaches the point and breaks the security rule | the path in the code, the conditions, an example input, the attack vector and a fix |
| **No exploitable path** | no input does, on the paths analysed | a proof that can be checked again, with the assumptions it depends on |
| **Undecided** | the solver did not reach an answer within its limits | the point, listed apart and never counted as safe |

- **12 languages:** C, C++, Python, JavaScript, TypeScript, Java, Kotlin, C#, PHP, Go, Ruby and Rust.
- **Runs locally:** the analysis makes no network calls and sends no telemetry.
- **Repeatable:** the analysis uses no AI model.
- **Fits existing tools:** web app, command line, SARIF, Word and JSON export, git hook, MCP server for coding agents.

BEL is free for non-commercial use. Commercial use requires a [licence](#licence).

<p align="center">
  <img src="docs/assets/bel-results.jpg" alt="Results of a scan of OWASP RailsGoat: the 3D map of the paths, the list of findings and the flow of the selected finding" width="900">
</p>

## Install

macOS and Linux, with Homebrew:

```bash
brew install mehdi0/bel/bel
```

macOS and Linux, without Homebrew:

```bash
curl -fsSL https://raw.githubusercontent.com/mehdi0/BEL/main/install.sh | sh
```

Windows: download `bel-<version>-windows-x64.zip` from [Releases](https://github.com/mehdi0/BEL/releases), extract it and
run `bel.exe`.

<details>
<summary>Manual download and checksums</summary>

| System | File |
|---|---|
| Linux x86_64 | `bel-<version>-linux-x86_64.tar.gz` |
| Linux ARM64 | `bel-<version>-linux-arm64.tar.gz` |
| macOS Apple Silicon | `bel-<version>-macos-arm64.tar.gz` |
| macOS Intel | `bel-<version>-macos-x86_64.tar.gz` |
| Windows x64 | `bel-<version>-windows-x64.zip` |

Each archive has a `.sha256` file next to it:

```bash
sha256sum -c bel-1.4.0-linux-x86_64.tar.gz.sha256      # macOS: shasum -a 256 -c ...
tar xzf bel-1.4.0-linux-x86_64.tar.gz
./bel-1.4.0-linux-x86_64/bel --version
```

The binaries are not code-signed. Homebrew and the install script take care of this. After a manual download on macOS, run
`xattr -d com.apple.quarantine ./bel` once. On Windows, SmartScreen may ask for confirmation.

</details>

<details>
<summary>From source</summary>

Python 3.10 or newer:

```bash
git clone https://github.com/mehdi0/BEL.git bel && cd bel
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python3 -m bel --version
```

Use `python3 -m bel` in place of `bel` in the commands below.

</details>

## Web app

```bash
bel serve
```

The app opens in the browser and works in four steps.

**1. Open a folder.** BEL reads the code and draws its architecture: the components, the entry points, and the external
systems the code uses. External systems are closed boxes, because the code only shows how they are called.
The list on the left shows every entry point and whether BEL sees an access check on it.

<p align="center">
  <img src="docs/assets/bel-architecture.jpg" alt="Architecture view with the entry points on the left and the scan options on the right" width="900">
</p>

**2. Start the scan.** The architecture stays on screen. Findings appear on the components as they are confirmed, and the
solver log shows each query with its answer.

<p align="center">
  <img src="docs/assets/bel-scan.jpg" alt="A scan in progress: findings on the components, progress and solver log on the right" width="900">
</p>

**3. Review the results.** The upper part is a 3D map of every path, from the entry points to the vulnerable points. The
lower part is the flow of the selected finding, from the attacker to the vulnerable line.

**4. Open a finding.** The details include the path with its code, the conditions, the attack vector with a suggested CVSS
score, an example input and the fix. A finding can be exported to Word, with or without the flow diagram, or to JSON.

<p align="center">
  <img src="docs/assets/bel-finding.jpg" alt="Details of a command injection in OWASP RailsGoat" width="900">
</p>

In the architecture, a double click on a component shows the functions inside it and the calls between them.

<p align="center">
  <img src="docs/assets/bel-component.jpg" alt="Inside a component: functions, calls and vulnerable flow" width="900">
</p>

The server listens on 127.0.0.1 only and requires a session token for each request. The page loads Three.js and two fonts
from public CDNs.

## Command line

```bash
bel analyze path/to/repo                         # text report
bel analyze path/to/repo --entry-points          # entry points, their protection and what they reach
bel analyze path/to/repo --json > report.json    # JSON
bel analyze path/to/repo --sarif bel.sarif       # SARIF 2.1.0 for GitHub, GitLab and IDEs
bel analyze path/to/repo --html map.html         # results as a single HTML file
bel analyze path/to/repo --secrets               # also keys, tokens and passwords in the code
bel analyze path/to/repo --emit-proofs proofs    # save the proofs as SMT-LIB files
bel check-proofs proofs                          # check them again with a new solver
```

Example, on `examples/webapp`:

```python
@app.route("/backup")
def backup():
    target = request.args.get("dir")
    cmd = build_backup_cmd(target)        # helpers.py: "tar czf /tmp/backup.tgz " + target
    os.system(cmd)
    return "ok"
```

```text
$ bel analyze examples/webapp
VERDICT: VULNERABLE

[1] CWE-78 Improper Neutralization of Special Elements used in an OS Command
    where:       app.py:35   os.system(cmd)
    entry point: app.backup()  [app.py]
    ATTACK VECTOR:
      enters through:  query string or form field
      login needed:    no check seen on this path
      gives:           full control of the process
      suggested CVSS:  9.8 critical  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    EXPLOITATION PATH:
       > app.py:32    entry: app.backup()
      -> app.py:34    call build_backup_cmd()
      !! app.py:35    <- vulnerable point
    EXPLOITABILITY CONDITIONS:
      [attacker must] '|' in request.args.get('dir') OR ';' in request.args.get('dir') OR ...
    WITNESS (concrete input that proves it): request.args.get('dir') = '|'
    FIX:       do not pass attacker input to a shell: start the program with an argument list and no shell,
               escape it (shlex.quote, escapeshellarg) or use an allowlist
```

| Option | Meaning |
|---|---|
| `--fail-on any\|high\|never` | when to return exit code 1: any finding (default), high confidence only, or never |
| `--timeout S` | seconds per entry point (default 20) |
| `--exclude DIR` | skip a folder (repeatable) |
| `--entry NAME` | analyse only this function or method |
| `--all-public` | treat every public function as an entry point |
| `--include-tests`, `--include-deps` | also analyse tests, or dependencies and build output |
| `--show-all` | also show paths that depend on stored data or on values of unknown origin |
| `--strict` | report a proof that depends on a risky assumption as undecided |
| `--strict proof` | also refuse proofs that depend on library behaviour that was tested, not proven |
| `--bound N` | iterations analysed one by one for each loop (default 8) |
| `--max-memory MB` | memory limit of the solver (default 512) |

Exit codes: `0` no exploitable finding, `1` exploitable findings, `2` error. `bel analyze --help` lists all options.

### Continuous integration

```yaml
# GitHub Actions
- name: BEL
  run: |
    curl -fsSL https://raw.githubusercontent.com/mehdi0/BEL/main/install.sh | BEL_DIR=. sh
    ./bel analyze . --sarif bel.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: bel.sarif
```

## Coding agents and git

BEL can check code while it is being written, by a person or by a coding agent. `bel check --changed` analyses only the
entry points that reach the files changed since the last commit.

```bash
bel agent install claude-code     # hook at the end of each turn, and MCP server
bel agent install opencode        # MCP server
bel agent install pre-commit      # git hook
bel check . --update-baseline     # existing project: accept the current findings, report only new ones
```

Only new findings with high confidence block the work. The others are shown as warnings. See
[docs/AGENTS.md](docs/AGENTS.md).

## What BEL detects

| Family | Examples |
|---|---|
| Injection | SQL, NoSQL, LDAP, XPath, OS command, command arguments, code, template, expression language, JNDI, XXE, HTTP and mail headers |
| Files and network | path traversal, file upload, file inclusion, SSRF, open redirect, data extracted from archives |
| Web | cross-site scripting, mass assignment, prototype pollution, regular expressions with exponential cost |
| Access control | missing authorization, access to records of other users (IDOR), trust boundary violations |
| Memory and arithmetic | out-of-bounds read and write, division by zero, integer overflow in C and C++, format strings |
| Deserialization and reflection | unsafe deserialization, unsafe model files, class or function chosen by the client |
| AI applications | output of a language model or tool input used in a sensitive operation, client data in system prompts |
| Configuration and cryptography | JWT without verification, TLS checks disabled, weak hashes, ciphers and random numbers, insecure cookies, debug mode, open CORS |

BEL also follows **second-order** paths, where the data is stored by one entry point and used by another.

Each finding has a CWE, a suggested CVSS 3.1 score, and references to CAPEC, MITRE ATT&CK and OWASP Top 10 2025. The score is
calculated from the code alone and should be reviewed in the context of the deployment. With `--secrets`, BEL
also lists credentials found in the code. That part is pattern matching and carries no proof.

Rules are data: sources, sinks, sanitizers and entry points are in `specs/default.json`, and `--spec` loads a different file.

## Supported languages

| Language | Parser | Entry points recognised |
|---|---|---|
| C | pycparser + simplified preprocessor | `main` (argv), roots of the call graph |
| C++ | tree-sitter | `main` (argv, `std::cin`, `std::getline`), roots of the call graph; classes, namespaces, templates, lambdas, `std::string`, `std::vector`, `std::array`, `new T[n]` |
| Python | `ast` | Flask, FastAPI and Django routes, `main` |
| TypeScript / JavaScript | tree-sitter | Express, Fastify, Koa, Hono routes with middlewares, NestJS, React components (DOM sources) |
| Java | tree-sitter | Spring `@GetMapping` / `@PostMapping` / `@RequestMapping` (with `@PreAuthorize`, `@Secured`), servlets |
| C# | tree-sitter | ASP.NET Core controllers (`[HttpGet]`, `[Route]`, `[Authorize]`), minimal APIs `app.MapGet` |
| PHP | tree-sitter | plain scripts (`$_GET`, `$_POST`...), functions, Laravel routes and middleware groups, controllers |
| Go | tree-sitter | net/http handlers (also wrapped by middlewares), gin, echo and chi routes, groups and `Use()` |
| Kotlin | tree-sitter | Spring controllers (`@GetMapping`..., `@PreAuthorize`), Ktor routing DSL (`get("/x") { }`, `route`, `authenticate { }`) |
| Ruby | tree-sitter | Rails controller actions with `before_action` / `skip_before_action` filters (`only:` / `except:`, inherited), strong parameters, Sinatra routes |
| Rust | tree-sitter | axum routers (`.route("/x", get(h))`, `route_layer`), actix-web and Rocket attributes (`#[get("/x")]`); request extractors (`Query`, `Path`, `Json`, `Form`...) are the attacker's, identity extractors (`AdminUser`, `AuthUser`, `Claims`...) count as access checks |

Adding a language means writing one parser to the IR and adding its sources, sinks and sanitizers to the
spec. The engine, the proofs and the classification do not change.

## Results

### OWASP Benchmark

The [OWASP Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava) is an independent suite of 2,740 test
cases, each labelled as vulnerable or safe. The score is the detection rate minus the false positive rate: 1 is a
perfect result, 0 is equivalent to a random choice.

<!-- benchmark -->
| Average score | Precision | Correct reports | False reports |
|---|---|---|---|
| **+0.39** | 95.2% | 855 | 43 |

BEL 1.3.2, all 2,740 cases.
<!-- /benchmark -->

Results per category, and how to run the benchmark: [docs/BENCHMARK.md](docs/BENCHMARK.md).

### Open-source projects

| Project | Language | Result |
|---|---|---|
| [OWASP RailsGoat](https://github.com/OWASP/railsgoat) (`f5951f1`), intentionally vulnerable | Ruby | 12 findings in the Ruby code, all of them vulnerabilities planted by the project, and 3 in the JavaScript libraries it includes |
| [DVWA](https://github.com/digininja/DVWA) (`5c41a21`), intentionally vulnerable | PHP | command injections, SQL injections, open redirects, a cross-site scripting in a JSONP page and an `eval` of a file chosen by the client. Pages that use dynamic `include` are followed only in part |
| [spring-petclinic](https://github.com/spring-projects/spring-petclinic) (`3be767b`) | Java | no findings. Partial: 2 entry points reach the time limit |
| [spring-petclinic-kotlin](https://github.com/spring-petclinic/spring-petclinic-kotlin) (`a2a8457`) | Kotlin | no findings |
| [eShopOnWeb](https://github.com/dotnet-architecture/eShopOnWeb) (`4da8212`) | C# | no findings |
| [realworld-axum-sqlx](https://github.com/launchbadge/realworld-axum-sqlx) (`f1b2565`) | Rust | no findings |

Thanks to the authors of these projects.

### Limits

- A proof covers the model of the program that BEL builds, with the assumptions listed next to it. It is not a
  certification that an application is secure.
- Code that BEL does not know, such as an unlisted library, becomes an assumption. `--strict` reports the points that
  depend on it as undecided.
- Checks made outside the code, by a proxy, a gateway or a configuration file, are not visible to BEL.
- Not covered: CSRF, business logic, race conditions, use-after-free, and languages other than those listed.
- On large projects some entry points can reach the time limit. The verdict is then PARTIAL and the report lists them.

The complete list is in [What a proof covers](docs/HOW_IT_WORKS.md#what-a-proof-covers).

## Documentation

| Document | Content |
|---|---|
| [How BEL works](docs/HOW_IT_WORKS.md) | the analysis in detail: formulas, forbidden zones, assumptions, loops, integers, references |
| [Coding agents and git](docs/AGENTS.md) | Claude Code, opencode, MCP, pre-commit, baseline |
| [OWASP Benchmark](docs/BENCHMARK.md) | results per category and how to run it |
| [Development](docs/DEVELOPMENT.md) | tests, building the binaries, repository layout |
| [Changelog](CHANGELOG.md) | what changed in each version |
| [Contributing](CONTRIBUTING.md), [Security](SECURITY.md) | how to contribute, how to report a vulnerability in BEL |

## Responsible use

BEL exists to make software safer. It is meant for:

- **development and security teams** that want to find exploitable paths in their own applications during
  development and in CI, and fix them **before** release;
- **education**: students, trainers and researchers who want to understand how vulnerabilities arise and how a
  proof of safety works, on intentionally vulnerable code (such as the testbed in this repository) or their own;
- **authorised security assessments**, with the written permission of the owner of the code.

It must **not** be used for illegal activities: analysing code or systems you have no right to assess, developing
attacks against third parties, or any use that breaks the law or the terms under which you obtained the code.

**Found a vulnerability in someone else's project? Disclose it responsibly.** If you run BEL on an open-source
project you do not maintain and it reports a real, exploitable weakness:

1. confirm it on your own copy of the code, never on someone else's running system;
2. report it **privately** to the maintainers, through the project's `SECURITY.md`, its security advisory form
   (on GitHub: *Security → Report a vulnerability*) or the contact they publish;
3. give them reasonable time to release a fix (90 days is the common practice) before you talk about it publicly;
4. never publish the witness or a working exploit for an unfixed vulnerability. The
witnesses BEL produces are meant to confirm and fix a weakness in a test environment, never to attack production
systems or other people. You are responsible for how you use it; the software is provided "as is", without
warranty, as stated in the licence.

---

## Licence

BEL is **source-available** software by Mehdi Tazi ([mehdi@0t.systems](mailto:mehdi@0t.systems)),
[Zero Trust Systems](https://0t.systems), released under the
[PolyForm Noncommercial License 1.0.0](LICENSE.md).

- **Free** for non-commercial use: personal projects, study, research, teaching, charities and public
  institutions.
- **Commercial use needs a licence**: paid assessments, use inside a company or in its CI, or BEL inside a
  product or service. See [COMMERCIAL.md](COMMERCIAL.md).

BEL is not "open source" in the OSI sense, because that definition does not allow restricting commercial use.
Third-party components keep their own licences: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Contributions are welcome under the terms in [CONTRIBUTING.md](CONTRIBUTING.md).
