<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/bel-logo.svg">
    <img src="docs/assets/bel-logo-light.svg" alt="BEL logo: a wave crossing into the forbidden zone" width="128">
  </picture>
</p>

<h1 align="center">BEL</h1>

<p align="center"><b>Find exploitable paths in source code with mathematics, not guesswork.</b></p>

<p align="center"><code>brew install mehdi0/bel/bel</code> &nbsp;·&nbsp; <code>bel analyze .</code></p>

BEL turns a program into logical formulas and asks an SMT solver ([Z3](https://github.com/Z3Prover/z3)) one
question at every sensitive point of the code:

> *Is there an input, chosen by an attacker, that reaches this point **and** breaks the security rule?*

The solver can only give three answers, and BEL reports each one for what it is:

| Answer | Verdict | What you get |
|---|---|---|
| **SAT** | **VULNERABLE** | the full path from the entry point to the sink (file:line of every step, across files), the conditions the attacker must meet, a **concrete input that proves it** (the *witness*) and a fix |
| **UNSAT** | **NO EXPLOITABLE PATH** | a proof that no input reaches the modelled forbidden zone on any explored path, **with the list of assumptions it depends on**, exported as SMT-LIB and re-checkable by anyone |
| **unknown** | **UNDECIDED** | the solver ran out of time; listed apart and never counted as safe |

There is **no AI and no heuristic scoring in the analysis**: deterministic parsers, one intermediate
representation for every language, and a solver. Same code, same answer.

BEL is free for non-commercial use. See [Licence](#licence).

> **Status: beta.** Version 1.3 was spent on one goal: no wrong "no exploitable path". A proof is only as good as
> the model behind it, so every UNSAT now says what it assumes and whether that assumption is risky, sanitizer
> contracts are tested against the real functions, an [anti false-UNSAT suite](examples/false-unsat-traps/ANSWER_KEY.md)
> of code built to fool the engine runs on every change, and the [OWASP Benchmark](#independent-benchmark) score is
> published as it is. See [What a proof covers](#what-a-proof-covers) and the [changelog](CHANGELOG.md).

> **Purpose and responsible use.** BEL is built for education and for defence: it helps development and security
> teams find and fix exploitable weaknesses in **their own code, before it is released**, proactively. Use it only
> on code you own or are explicitly authorised to assess. It must **not** be used for any illegal activity, such as
> attacking systems or analysing software without permission. See [Responsible use](#responsible-use).

## Why BEL

- **A finding comes with its proof of exploit.** Every report carries a concrete input, computed by the solver,
  that satisfies every branch on the path and lands in the forbidden zone. No "possible issue", no severity guess.
- **"No exploitable path" is a proof, and it says what it assumes.** When BEL says a sink cannot be exploited,
  it hands you the SMT-LIB file that proves it and the assumptions the proof rests on (a sanitizer's contract,
  an unmodelled call, a loop bound). Anyone can re-check the proof with a fresh solver, without trusting BEL.
- **The forbidden zone depends on the context.** The same value is checked differently inside SQL quotes or
  in a numeric position, in HTML text or in an unquoted attribute, in single quotes or bare in a shell
  command. An escaping function used in the wrong place is a finding, not a pass.
- **It follows the code, not the text.** Branches, guards, sanitizers, helpers in other files, loops (proven for
  any number of iterations with inductive invariants), framework routes and access-control filters.
- **12 languages, one engine.** C, C++, Python, TypeScript/JavaScript, Java, Kotlin, C#, PHP, Go, Ruby, Rust:
  each one is parsed into the same intermediate representation, so the mathematics is the same everywhere.
- **Fits your workflow.** Text, JSON, SARIF for GitHub and GitLab code scanning, a single-file interactive 3D
  attack map, and a local web app that streams every solver query live.
- **Deterministic and offline.** No AI, no cloud, no telemetry. Same code, same answer, on your machine.

<p align="center">
  <img src="docs/assets/bel-attack-map.png" alt="BEL attack map on OWASP RailsGoat: exploitable paths in red, points with no exploitable path in green" width="900">
</p>

---

## Contents

- [Example](#example)
- [Install](#install)
- [Usage](#usage)
- [Why BEL](#why-bel)
- [How it works: the mathematics](#how-it-works-the-mathematics)
- [What it looks for](#what-it-looks-for)
- [Supported languages](#supported-languages)
- [Results and limits](#results-and-limits)
- [Background and references](#background-and-references)
- [Responsible use](#responsible-use)
- [Building the binaries](#building-the-binaries)
- [Licence](#licence)

---

## Example

```python
# examples/webapp/app.py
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
coverage: python: 3 files; 19 functions; 11 entry points; 14 sensitive points; 8 UNSAT proofs

[1] CWE-78 Improper Neutralization of Special Elements used in an OS Command
      MITRE hierarchy: CWE-78 <- CWE-77 <- CWE-74 <- CWE-707
    where:       app.py:35   os.system(cmd)
    entry point: app.backup()  [app.py]
    EXPLOITATION PATH:
       > app.py:32    entry: app.backup()
      -> app.py:34    call build_backup_cmd()
      !! app.py:35    <- vulnerable point
    EXPLOITABILITY CONDITIONS (reduced: no condition implied by the others):
      [attacker must] ';' in request.args.get('dir') OR '|' in request.args.get('dir') OR
                      '$' in request.args.get('dir') OR '\n' in request.args.get('dir') OR ...
    ATTACKER POWER: attacker-controlled string reaches os.system() (unquoted in a shell command:
                    ; | & $ ` ( ) < > and new lines start another command)
    WITNESS (concrete input that proves it): request.args.get('dir') = ')'
    FIX:       do not pass attacker input to a shell: start the program with an argument list
               and no shell, escape it (shlex.quote, escapeshellarg) or use an allowlist
```

The witness is not a guess: it is a model returned by the solver, so it satisfies every condition on the
path at the same time.

---

## Install

```bash
brew install mehdi0/bel/bel
bel analyze .
```

That is all: Homebrew on macOS (Apple Silicon and Intel) and Linux, no Python, no dependencies.

Without Homebrew, on macOS or Linux, one line downloads the latest release, checks its SHA-256 and installs `bel`:

```bash
curl -fsSL https://raw.githubusercontent.com/mehdi0/BEL/main/install.sh | sh
```

On Windows, download `bel-<version>-windows-x64.zip` from the
[Releases](https://github.com/mehdi0/BEL/releases) page, extract it and run `bel.exe`.

### Binaries

Every release on the [Releases](https://github.com/mehdi0/BEL/releases) page has an archive per system:

| System | File |
|---|---|
| Linux x86_64 | `bel-<version>-linux-x86_64.tar.gz` |
| Linux ARM64 | `bel-<version>-linux-arm64.tar.gz` |
| macOS Apple Silicon | `bel-<version>-macos-arm64.tar.gz` |
| macOS Intel | `bel-<version>-macos-x86_64.tar.gz` |
| Windows x64 | `bel-<version>-windows-x64.zip` |

Each archive has a `.sha256` file next to it. Check it, extract the archive and run `bel`:

```bash
sha256sum -c bel-1.3.1-linux-x86_64.tar.gz.sha256      # macOS: shasum -a 256 -c ...
tar xzf bel-1.3.1-linux-x86_64.tar.gz
./bel-1.3.1-linux-x86_64/bel --version
```

The binaries are not code-signed yet. Homebrew and the install script handle this for you; if you download an
archive by hand on macOS, remove the quarantine flag once: `xattr -d com.apple.quarantine ./bel`. On Windows,
SmartScreen may ask for confirmation.

### From source

Python 3.10 or newer:

```bash
git clone https://github.com/mehdi0/BEL.git bel && cd bel
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python3 -m bel --version
```

Then use `python3 -m bel` wherever this README says `bel`.

---

## Usage

```bash
bel analyze path/to/repo                         # text report
bel analyze path/to/repo --secrets               # also hard-coded secrets, URLs, IPs, e-mails
bel analyze path/to/repo --json > report.json    # everything as JSON
bel analyze path/to/repo --sarif bel.sarif       # SARIF 2.1.0 for GitHub / GitLab / IDEs
bel analyze path/to/repo --html map.html         # interactive 3D attack map in one HTML file

bel analyze examples/safe_server.c --emit-proofs proofs   # save the UNSAT proofs as SMT-LIB
bel check-proofs proofs                                   # re-check them with a fresh solver

bel analyze path/to/repo --strict                # a proof that rests on a risky assumption counts as undecided
bel verify-contracts                             # run the real sanitizers and check their contracts

bel serve                                        # local web app: folder picker, live solver log, 3D map
bel update-cwe                                   # download the latest CWE catalog from MITRE
bel license                                      # licence terms
```

Main options of `analyze`:

| Option | Meaning |
|---|---|
| `--entry NAME` | analyse only this function or method |
| `--all-public` | every public function becomes an entry point with attacker-controlled parameters |
| `--bound N` | iterations unrolled per loop before the generic iteration (default 8) |
| `--timeout S` | seconds per entry point (default 20) |
| `--exclude DIR` | skip a folder (repeatable) |
| `--include-tests`, `--include-deps` | also analyse tests, or dependencies and build output |
| `--show-all` | also violations that depend only on internal state, and second-order paths through stored data |
| `--strict` | a "no exploitable path" that rests on a risky assumption (unmodelled call, stored data, loop bound, unverified contract, integer semantics) is reported as undecided |
| `--fail-on any\|high\|never` | exit code 1 on any finding (default), only on high-confidence ones, or never |
| `--dump-ir` | print the intermediate representation |

Exit codes: `0` no exploitable finding, `1` exploitable findings, `2` error.

### In CI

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

Each SARIF result carries the vulnerable line, the whole path as a code flow, the witness and the fix.

### Web app

`bel serve` opens a local page where you pick a folder and watch the analysis live: every query sent to Z3
appears in the solver log (`unsat` = no exploitable path for that query, `SAT` = witness found).

<p align="center">
  <img src="docs/assets/bel-scan.png" alt="BEL web app while it analyses a project, with the live Z3 solver log" width="900">
</p>

Then you get:

- **Attack map**: a 3D graph from entry points through functions to vulnerable points (red) and points
  with no exploitable path (green). Click a node for path, code, conditions, witness and fix, or for the
  proof and the assumptions it depends on.
- **Input space**: a 3D grid over two attacker-controlled dimensions, where every cell is a question to
  the solver (see [the input space](#11-the-input-space)).
- Export of a single finding as Word or JSON (code of every function on the path, formulas, witness,
  HTTP request template), ready for a second review.

The server listens on 127.0.0.1 only, accepts only localhost `Host` headers and requires a per-session token
on every API call. The page loads Three.js and two fonts from public CDNs.

---

## How it works: the mathematics

```text
 file / folder ─► parsers (C, C++, Python, TS/JS, Java, Kotlin, C#, PHP, Go, Ruby, Rust) ─► common IR
                                         │
         symbolic execution from every entry point (routes, controllers, main, roots of the call graph)
         each path π becomes a formula PC_π over the attacker's inputs
                                         │
         at every sensitive point s:   Z3 decides   D ∧ PC_π ∧ K ∧ V_s(context)
              SAT     ─► witness, path, reduced conditions, attacker power
              UNSAT   ─► proof: the forbidden zone is unreachable on this path, + its assumptions
              unknown ─► the forbidden zone is split into cases; still unknown ─► undecided
                                         │
         features of the violation ─► rules ─► CWE + MITRE hierarchy
```

### 1. Inputs are variables

Everything the attacker controls (route parameters, query string, body, headers, `argv`, `input()`...)
becomes a free variable of the right sort:

- strings: $s \in \Sigma^{\*}$, where $\Sigma$ is **every** character: control characters, new lines and Unicode
  included;
- integers: $n \in \mathbb{Z}$, restricted to 32 bits in C and C++ (see [integers](#10-integers));
- booleans.

Let $x = (x_1, \dots, x_k)$ be all these variables. The **domain constraint** $D(x)$ of a proof is

$$
D(x) \;=\; \bigwedge_{s_i \text{ string}} |s_i| \le L
\;\wedge\; \bigwedge_{n_j \text{ int, C/C++}} \big( -2^{31} \le n_j \le 2^{31}-1 \big)
$$

with $L = 4096$ by default (`max_input_len` in `specs/default.json`). Up to version 1.2 the strings of a proof
were also limited to printable ASCII, to keep witnesses readable. That silently left new lines and control
characters out of every proof, so a filter that forgot `\n` could be "proven" safe. Readability is now handled
only after a model exists ([readable witnesses](#8-readable-witnesses)) and never narrows what a proof covers. Data that the attacker does not
control (database rows, configuration, the output of a command) is a variable too, labelled *state*, so
BEL can tell "the attacker can do this" from "this happens only if the database holds a strange value".

### 2. A path is a formula

BEL executes every function **symbolically**: values are expressions over $x$, not numbers. At each branch
`if (c)` the execution forks; one side adds $c$ to the path, the other adds $\neg c$. When the execution
reaches a point, the conjunction of the branch conditions taken so far is the **path condition**:

$$
PC_\pi(x) \;=\; c_1(x) \wedge c_2(x) \wedge \dots \wedge c_m(x)
$$

The set of inputs that follow exactly the path $\pi$ is

$$
S_\pi \;=\; \{\, x \;:\; D(x) \wedge PC_\pi(x) \,\}
$$

Infeasible branches (those with $PC_\pi$ unsatisfiable) are pruned as soon as they appear.
Calls to functions of the analysed code are inlined, across files, with their own parameters bound to the
caller's expressions. Library functions have models (string concatenation, `strlen`, `atoi`, `sprintf`,
`str.replace`, regular-expression matches with each language's anchors, ...). A function without a model
returns a fresh unknown value that **keeps the taint** of its arguments and of its receiver: if any input
came from the attacker, so does the result. A method that stores its argument (`append`, `push`, `add`,
`put`, `StringBuilder.append`...) makes the container carry that data. When BEL does decide that a value holds
no attacker data (an unmodelled call with clean inputs, the content of a file or a database record), that
decision is recorded and listed next to every proof that depends on it.

### 3. A vulnerability is a forbidden zone

Every security rule defines, at a sensitive point, a formula $V(x)$: the **forbidden zone**, the inputs
that break the rule there. Some of them:

| Rule | Sink | Forbidden zone $V$ |
|---|---|---|
| out-of-bounds access, C | `buf[i]`, size $n$ | $i < 0 \;\vee\; i \ge n$ |
| index out of range, Python | `a[i]`, length $n$ | $i < -n \;\vee\; i \ge n$ |
| index out of range, Java / Kotlin / C# / Go / Rust | `a[i]`, length $n$ | $i < 0 \;\vee\; i \ge n$ (an exception or a panic: denial of service) |
| division by zero | `a / d` | $d = 0$ |
| SQL, OS command, HTML, path | `execute(q)`, `system(q)`, `send(q)`, `open(q)` | $\bigvee_{p \in P(q)} V_{\mathrm{kind}}\big(\mathrm{ctx}(p),\, p\big)$, see below |
| code, template, format string, regex, XXE | `eval(q)`, ... | $\mathrm{contains}(q, m) \;\wedge\; \bigvee_{a \in A(q)} \mathrm{contains}(a, m)$ for the marker $m$ of the sink kind |
| SSRF, open redirect | `requests.get(u)` | $\mathrm{prefixOf}(a, u) \;\wedge\; \lvert a \rvert > 0$, where $a$ is an attacker string at the start of $u$ |
| integer overflow, C / C++ | `a * b` | $a \cdot b > 2^{31}-1 \;\vee\; a \cdot b < -2^{31}$ |
| missing authorization | `delete_user(...)` | $\neg\, \mathrm{guarded}$, where *guarded* means an access check is part of $PC_\pi$ |

$A(q)$ is the set of attacker-controlled variables that occur in $q$: the dangerous character must come
**from the attacker**, not from a constant the program wrote itself.

#### Context-aware forbidden zones

A query, a command, a page or a path is built as a concatenation $q = c_0 \cdot p_1 \cdot c_1 \cdot p_2 \cdots$
of constants $c_i$ and pieces $p_j$. For every piece that carries attacker data, the constant text written
before it decides the **context** the piece lands in, and the context decides what breaks out of it:

| Sink | Context of the piece $p$ (from the text before it) | $p$ is in the forbidden zone when |
|---|---|---|
| SQL | inside a literal quoted with $q$ | $\mathrm{contains}(p, q) \vee \mathrm{contains}(p, \texttt{"\\"})$ |
| SQL | outside quotes: a number or an identifier | $p \notin [\texttt{A-Za-z0-9\_.}]^{\*}$ |
| shell | unquoted | $p$ contains one of `; \| & $ `` ` `` ( ) < >`, a new line or a carriage return |
| shell | inside `'...'` / inside `"..."` | $p$ contains `'` / $p$ contains one of `" $ `` ` `` \` |
| HTML | text | $\mathrm{contains}(p, \texttt{"<"})$ |
| HTML | attribute quoted with $q$ | $\mathrm{contains}(p, q)$, and for `href`, `src`, `action`...: $\mathrm{prefixOf}(\texttt{"javascript:"}, p) \vee \mathrm{prefixOf}(\texttt{"data:"}, p)$ |
| HTML | unquoted attribute or inside a tag | $p$ contains a space, a tab, a new line, `>`, `<`, `=`, a quote or a backtick |
| HTML | inside `<script>` | in a JavaScript string: the quote, `\`, `</` or a new line; elsewhere: $p \notin [\texttt{A-Za-z0-9\_}]^{\*}$ |
| path | anywhere | $p$ contains `../` or `..\`, is `..` or ends with `/..` |
| path | at the start of the path | also an absolute path (`/...`, `\...`), unless the path condition checks a constant base prefix |

The whole forbidden zone is the disjunction over the pieces. This is why `"WHERE id = " + escape(x)` is a SQL
injection (no quote to break out of, and `1 OR 1=1` has none) while `"WHERE name = '" + escape(x) + "'"` is not,
and why `html.escape` protects `<p>` text but not `<img alt=` followed by an unquoted value.

#### Sanitizers are contracts, not erasers

A sanitizer `y = f(x)` (escaping, quoting, `shlex.quote`, `htmlspecialchars`, `secure_filename`...) does **not**
remove the attacker label. Its output $y$ stays an attacker variable, and what the sanitizer guarantees becomes
a constraint $K_f(y)$, conjoined to the query **only at sinks of the kinds it is listed for**:

| Contract | Meaning of $K_f(y)$ | Examples |
|---|---|---|
| escape | $y$ contains none of the characters special for that sink kind (SQL: `' " \`; HTML: `< > " ' &`) | `mysqli_real_escape_string`, `html.escape`, `htmlspecialchars` |
| literal | $y \in [\texttt{A-Za-z0-9\_}]^{\*}$: a complete quoted or encoded token, harmless in any position | `shlex.quote`, `pg.escapeLiteral`, `PDO::quote`, `re.escape`, `urlencode` |
| digits | $y \in [\texttt{0-9}]^{\*}$ | `intval` |
| filename | no `/`, no `\`, not `.` or `..` | `secure_filename`, `sanitize-filename` |
| component | no `/` unless $y$ is exactly `/`; it **can** be `..` | `basename`, `filepath.Base`, `Path.GetFileName`, `File.getName` |
| normalize | no `..` segment (the code is assumed to compare the result with its base directory) | `realpath`, `File.expand_path`, `canonicalize` |

For an escaping function the identity on harmless inputs is added too, $K_f(x) \Rightarrow y = x$, so the
witness is a real input. At a sink of another kind the contract does not apply, only a weaker fact that holds
for every sanitizer: it adds no character except its own escape sequences (entities, backslashes, quotes, `%XX`),
so for every other character $c$ that matters at that sink, $\mathrm{contains}(y, c) \Rightarrow \mathrm{contains}(x, c)$.
An HTML escaper in front of a shell is therefore reported (`$(` goes through it untouched; medium confidence, with
the evidence "html.escape neutralises html contexts, not shell"), while an SQL escaper followed by
`htmlspecialchars` keeps its protection inside SQL quotes. Contracts are data: `sanitizer_contracts` in
`specs/default.json` assigns one to each sanitizer.

A function defined in the analysed project is never trusted by its name: if the project has its own `escape_sql`,
BEL analyses its code instead of applying a contract.

#### Contracts are tested against the real functions

A wrong contract would turn a wrong assumption into a correct-looking proof, so `bel verify-contracts` runs the
real sanitizers, in their own runtimes (Python, Node.js, PHP, Ruby, Go), on 1 500 hostile strings each (quotes,
backslashes, new lines, `..`, Unicode, entities, shell and regex metacharacters) and checks the property each
contract promises, semantically:

- an SQL escape, wrapped in quotes, must give **one** literal that decodes back to the input;
- a shell quote must give exactly **one** shell word equal to the input, with no expansion (POSIX rules);
- an escaped regular expression must match the input and nothing else;
- an HTML escape must leave no `< > " '` and only valid character references after `&`.

It also checks the weaker property used at sinks of other kinds (no character added beyond the function's escape
sequences). The result is `specs/verified_contracts.json`, and the assumption ledger marks those contracts as
verified. On this release 43 contracts out of 43 pass. Getting there corrected the spec twice: `basename` in Python,
Node.js, PHP, Ruby and Go can return `.` or `..` (so it has the weaker *component* contract, and
`rmtree(base + "/" + basename(x))` is a finding), and PHP's `escapeshellcmd` leaves quotes in pairs (fine against
command injection, which is what its contract promises, not against argument injection). Contracts of runtimes
that are not installed (Java, C#, Kotlin, Rust libraries) stay "declared" and count as risky assumptions.

Each language keeps its own semantics where it matters for security, written explicitly into the IR:

| Language | `a[i]` out of range | Division by zero | Shell |
|---|---|---|---|
| C, C++ | undefined behaviour: memory read or write | crash | `system()` always uses a shell |
| Python | exception; $-n \le i < 0$ is valid | exception | only with `shell=True` or a string |
| Java, Kotlin, C# | exception | exception | only when the program started is a shell with `-c` |
| Go, Rust | panic | panic | only when the program started is a shell with `-c` |
| JavaScript, Ruby | `undefined` / `nil`, no crash | `Infinity` / exception in Ruby | a string goes to a shell, an argument list does not |

That is why `system("ping", "-c", "1", host)` in Ruby or `Command::new("ping").arg(&host)` in Rust have no
exploitable path to command injection (no shell ever parses `host`), while `Command::new("sh").arg("-c").arg(script)` does.

Strings are not approximated by "tainted or not": Z3 reasons on them with the theory of sequences
(concatenation, length, `contains`, `prefixOf`, regular-expression membership). A check such as
`if name.contains("..") { return }` adds $\neg\,\mathrm{contains}(name, \texttt{".."})$ to the path, and the
solver proves on its own that `"../"` can no longer appear in the file path built from `name`. Paths follow the
platform of the server (`"path_platform": "posix"` by default, `"windows"` in the spec when `\` and `C:` matter);
functions that only build a path are modelled exactly, including `os.path.join(base, "/etc/passwd") ==
"/etc/passwd"` (also `pathlib`, `Path.Combine`, `path.resolve`), and a path ending in `..` counts as a traversal
for operations on folders (`rmtree`, `listdir`, `chmod`...), where it names the parent folder. Regular
expressions keep the anchors of their language: in Ruby `^` and `$` match at line boundaries, so
`host =~ /^[a-z0-9.-]+$/` is bypassed by a new line, and BEL finds it; `/\A[a-z0-9.-]+\z/` is not.

### 4. The central question

At every sensitive point $s$ reached by a path $\pi$, BEL asks Z3 whether this formula is satisfiable:

$$
\exists x \;:\; D(x) \;\wedge\; A_{\mathrm{env}} \;\wedge\; PC_\pi(x) \;\wedge\; K(x) \;\wedge\; V_s(x)
$$

where $A_{\mathrm{env}}$ are global assumptions (for example $1 \le argc \le 64$ in C) and $K$ the contracts of the
sanitizers whose outputs reach the point.

- **SAT**: Z3 returns a model $M$, an assignment of every variable. $M$ follows the path and lands inside
  the forbidden zone, so **it is an exploit input**. That is the witness.
- **UNSAT**: no input can do both. Equivalently, for every input,

$$
\forall x \;:\; D(x) \wedge PC_\pi(x) \;\Rightarrow\; \neg V_s(x)
$$

  No input exploits the point along this path, and the query is saved as an SMT-LIB file. `bel check-proofs`
  re-runs every file with a fresh solver and must get `unsat` for each.

- **unknown**: Z3 could not decide. Its theory of strings is incomplete on disjunctions, so BEL then splits the
  forbidden zone $V = V_1 \vee \dots \vee V_n$ and asks one query per case: SAT if one case is SAT (that model is
  the witness), UNSAT only if every case is UNSAT (one proof file per case). If a case is still unknown the
  point is **undecided**: neither a bug nor a proof.

A point is reported with **no exploitable path** only when *every* path that reaches it is UNSAT, that is when

$$
\Big( \bigvee_{\pi \,\to\, s} PC_\pi(x) \Big) \;\wedge\; D(x) \;\wedge\; V_s(x) \quad \text{is unsatisfiable.}
$$

Crashes stop a path: after a bounds or arithmetic check, the path continues under $\neg V_s$, so later
points are analysed only for inputs that did not already crash.

#### A worked example

```c
int get(int idx) {
    int buf[10];
    if (idx < 20)
        return buf[idx];      /* sensitive point: read of buf */
    return -1;
}
```

$$
PC = (idx < 20), \qquad V = (idx < 0 \;\vee\; idx \ge 10), \qquad D = (-2^{31} \le idx \le 2^{31}-1)
$$

```smt2
(declare-const idx Int)
(assert (and (>= idx (- 2147483648)) (<= idx 2147483647)))   ; D
(assert (< idx 20))                                           ; PC
(assert (or (< idx 0) (>= idx 10)))                           ; V
(check-sat)          ; sat   ->  a witness, e.g. idx = -1 or idx = 10
```

With the fix `if (idx >= 0 && idx < 10)` the path condition becomes $0 \le idx < 10$, the conjunction with
$V$ is empty, Z3 answers `unsat`, and the file above becomes a proof.

#### A worked example with strings

```ruby
def ping
  host = params[:host]
  return head(:bad_request) if host.include?(";")
  system("ping -c 1 #{host}")
end
```

`host` lands unquoted in a shell command, so the forbidden zone is "any metacharacter of an unquoted shell
word", and the path condition only removes `;`:

$$
PC = \neg\,\mathrm{contains}(h, \texttt{";"}), \qquad
V = \bigvee_{m \,\in\, \{ ; \;|\; \&\; \$ \;\text{`}\; (\;)\; <\; >\; \backslash n\; \backslash r \}} \mathrm{contains}(h, m)
$$

```smt2
(declare-const h String)
(assert (<= (str.len h) 4096))                                     ; D
(assert (not (str.contains h ";")))                                ; PC
(assert (or (str.contains h ";") (str.contains h "|") (str.contains h "&")
            (str.contains h "$") (str.contains h "`") (str.contains h "(")
            (str.contains h ")") (str.contains h "<") (str.contains h ">")
            (str.contains h "\n") (str.contains h "\r")))           ; V
(check-sat)          ; sat  ->  witness h = "<", a deny-list of ";" is not a fix
```

With an allowlist, `return head(:bad_request) unless host.match?(/\A[a-z0-9.-]+\z/)`, the path condition becomes
$h \in [\texttt{a-z0-9.-}]^{+}$, which shares no character with $V$: Z3 answers `unsat`, and that file is the proof.
Version 1.2 checked only `;` here and called the deny-list safe; that is the kind of error the
[anti false-UNSAT suite](examples/false-unsat-traps/ANSWER_KEY.md) exists to catch.

### 5. Reduced exploitability conditions

A path can carry dozens of conditions; most of them do not matter for the attack. BEL removes, one at a
time, every condition implied by the others plus the violation:

$$
c_j \text{ is dropped} \iff \Big( \bigwedge_{i \ne j} c_i \Big) \wedge V \wedge \neg c_j \;\text{ is unsatisfiable}
$$

What remains is an irredundant set of conditions (no one is implied by the others; not necessarily the
smallest such set), split into *attacker must*, *access control* and *system state*. On very long paths only
the last 40 conditions are reduced.

### 6. Attacker power

For memory and arithmetic violations BEL also measures how far the attacker can go, by optimising over
the same formula:

$$
\mathrm{power}(t) \;=\; \Big[ \min_{x} t(x),\; \max_{x} t(x) \Big] \quad \text{subject to} \quad D \wedge PC_\pi \wedge V
$$

For the example above, $t = idx$ gives "reachable index from $-2^{31}$ to 19": the attacker can read anywhere below
the buffer and up to 10 elements past its end. BEL uses Z3's optimiser and falls back to a binary search over
$t \le m$ when the optimiser cannot answer.

### 7. The assumptions of a proof

A model always simplifies the program, and a proof is only as strong as the model. So every UNSAT records the
modelling decisions it actually depends on, found from the variables of its query and the path that led to it:

- the contract of each sanitizer whose output reaches the point;
- each unmodelled call, unsupported construct, file or database read that BEL decided carries no attacker data;
- loops analysed only up to the unrolling bound;
- integer semantics where the language wraps around and the model does not.

`bel analyze` prints them under each point with no exploitable path and in a summary at the end, the JSON report
has them per point, and the web app shows them next to the proof.

Each assumption has a kind, and the kind decides how much the proof is worth:

| Kind | Example | Risky |
|---|---|---|
| unmodelled | "unmodelled call `helper()` returns a value that carries no attacker data" | yes |
| stored | "the record returned by `find()` is stored data" | yes |
| bounded | "the loop at `app.py:40` is analysed only for its first 8 iterations" | yes |
| contract | "trusted contract of `escape_x()`", not verified against the real function | yes |
| integers | "integer arithmetic is modelled with mathematical integers (Java int wraps around)" | yes |
| verified contract | "trusted contract of `html.escape()` (verified by differential tests)" | no |

A point whose proof rests on no risky assumption is **proven on the model alone** (`proven` in the text report);
the others are **proven under listed assumptions** (`assumes`). The verdict counts both. With `--strict`, the
second kind is reported as undecided: use it when "no exploitable path" must mean exactly that.

#### Second-order data

A value read back from a file, a database or a command output that was selected with the attacker's input
(`open(base + name).read()`, the rows of a query built from the request, the output of a command) is not chosen
directly by the attacker, but it may hold data the attacker stored there earlier. BEL keeps it tainted with a
**second-order** label. A forbidden zone reached only through second-order data is reported apart (`--show-all`,
medium confidence, the evidence says how to exploit it) and the point is never counted as having no exploitable
path.

### 8. Readable witnesses

Any model is a valid witness, but `"\x7f\x00..."` helps nobody. Before showing it, BEL asks again with
extra constraints and keeps the first satisfiable one:

$$
D \wedge PC_\pi \wedge V \wedge \bigwedge_i \big( s_i \in [A\text{-}Za\text{-}z0\text{-}9]^{\*} \wedge |s_i| \le 12 \big)
$$

then the same with a few punctuation characters allowed, then without the length limit. When a sanitizer is
on the path, the first attempts also ask for its output to equal its input, so the witness is an input you can
send. These constraints are added only after the proof query was answered SAT: they never decide whether a
point is safe.

### 9. Loops: unrolling plus inductive invariants

Loops are unrolled $k$ times (`--bound`, default 8). That alone would prove nothing about iteration 9 or
iteration 10 000, so after the unrolled iterations BEL analyses **one generic iteration**: every variable
modified by the loop is replaced by a fresh variable $x'$, constrained only by the loop condition and by
**inductive invariants** found automatically with the Houdini algorithm:

1. Candidates are simple facts about each integer loop variable, built from its value $x_0$ at loop entry
   and the constants $K$ of the loop condition:
   $\; \mathcal{C} = \{\, x \ge x_0,\; x \le x_0 \,\} \cup \{\, x \ge k,\; x \le k \;:\; k \in K \cup \{0\} \,\}$
2. **Initiation**: keep only the candidates true at entry, $\; PC_0 \Rightarrow c(x_0)$.
3. **Consecution**: keep only the candidates preserved by one iteration from a state where all current
   candidates hold. With $I = \bigwedge \mathcal{C}$ and $T(x, x')$ the effect of the body:
   $\; PC_0 \wedge I(x) \wedge \mathrm{cond}(x) \wedge T(x, x') \Rightarrow c(x')$
4. Repeat step 3 until nothing is removed. The remaining conjunction $I$ is inductive. Each round removes at least
   one candidate, so this ends after at most $|\mathcal{C}| + 1$ rounds; if it ever did not, BEL would use no
   invariant at all rather than an unchecked one.

At the generic iteration the query becomes

$$
D \wedge PC_0 \wedge I(x') \wedge \mathrm{cond}(x') \wedge PC_{\mathrm{body}} \wedge V
$$

If it is **UNSAT**, there is no exploitable path for **any number of iterations**, not just the first $k$. If it is
SAT, the finding is reported with medium confidence, because $I$ may be weaker than the states the loop can
really reach. Three more rules keep the generic iteration honest:

- **Collections are generalised too.** A list modified by the loop becomes a list of unknown length, a C buffer
  gets unknown contents (still shorter than its size: overflowing writes are checked where they happen).
- **Taint is a least fixpoint.** Which variables carry attacker data at the generic iteration is computed by
  running it until nothing new is tainted. The set only grows and is bounded by the loop's variables, so it
  converges in at most one round per variable; a value tainted at iteration 10 that moves through five variables
  before reaching a sink at iteration 20 is found. If it ever failed to converge, every loop variable would be
  treated as tainted.
- **Strings get a value-set invariant.** A string the loop overwrites without reading it is either its entry
  value or one of the values the body assigns, $\; x' = x_0 \vee x' = e_1 \vee \dots \vee x' = e_n$, which is
  inductive by construction and keeps the sanitizers' contracts.

The code after the loop is analysed from the generic state as well, with the loop condition false: it covers an
exit after any number of iterations. A loop nested inside a generic iteration is not generalised again: it is
explored for $k$ iterations, and every proof that depends on it says so.

Two rules keep the number of paths under control without losing any: a loop that runs a known constant number
of times (`for ch in "abc"`, `for i in range(12)`, up to 64) is unrolled completely, and when the unrolled
iterations or the ways out of a loop exceed 16 paths, BEL stops unrolling and continues from the generic state,
which covers all of them.

### 10. Integers

**C and C++ use machine integers.** The parsers record the type of every integer variable and parameter (`int`,
`unsigned`, `short`, `size_t`, `uint8_t`..., LP64: `long` and `size_t` are 64 bits), and the engine follows the
language:

- **domain:** a variable of type $t$ ranges over $[\min_t, \max_t]$;
- **integer promotion and usual arithmetic conversions** decide the type of every `+ - * / %` and of every
  comparison, so `idx < sizeof(buf)` with a negative `int idx` is *false*, as in C;
- **unsigned arithmetic wraps:** the result is $r \bmod 2^n$, so `off + len > 64` with `off = 4294967231` and
  `len = 65` is `0 > 64`;
- **signed overflow** is undefined behaviour: every attacker-dependent `+ - *` outside the range of its type is a
  finding (CWE-190), and the path continues only without it, as after a crash;
- **conversions** to a narrower or unsigned type (assignment, a `size_t` parameter of `memcpy`) are modular, so
  `memcpy(buf, src, -1)` copies $2^{64}-1$ bytes; signed division truncates toward zero.

This is the semantics of fixed-width bit-vectors, encoded with modular arithmetic on Z3 integers so it mixes freely
with string lengths. In Java, Kotlin, C#, Go, Rust, PHP and JavaScript integers are still modelled as mathematical
integers: the proofs that involve integer arithmetic list this as an assumption, and `--strict` does not accept
them.

### 11. The input space

For a finding, the web app draws the space of inputs over two dimensions $(a, b)$ chosen among the variables
that occur in $V$ and $PC$ (attacker variables first, string lengths $|s|$ for strings, and
$\mathrm{contains}(s, p)$ as a 0/1 dimension for injections). The values sampled on each axis always include
the constants of the formulas and their neighbours, where the behaviour changes. Every cell $(a, b) = (u, v)$
is one solver query, classified in this order:

| Cell | Condition (satisfiable for some value of the other variables) |
|---|---|
| **E** exploitable | $PC \wedge V \wedge a = u \wedge b = v$ |
| **R** reachable, safe | $PC \wedge \neg V \wedge a = u \wedge b = v$ |
| **F** forbidden but unreachable | $V \wedge a = u \wedge b = v$ (the code keeps the attacker out) |
| **U** neither | none of the above |

A fixed version of the code shows the red **E** cells turning into violet **F** cells: the forbidden zone is
still there, but no path leads into it.

### 12. Authorization without annotations

You do not declare "only admins may delete". BEL recognises sensitive operations (verbs such as `delete*`,
`setRole`, `resetPassword`, `grant`, and modifying SQL such as `DELETE` or `UPDATE ... SET role`), and access
checks (calls like `isAdmin`, `hasRole`, `require_admin()`, decorators and middlewares like
`@login_required`, `@PreAuthorize`, `[Authorize]`). A sensitive operation is protected on a path when an
access check is a term of $PC_\pi$ or guards the entry point.

Then it compares paths: if the same operation is protected on some paths and not on others, the
unprotected ones are reported with **high** confidence and the evidence "protected in X, not here".

### 13. Naming the vulnerability

The engine knows no vulnerability names. It emits the **features** of each violation, for example
`{property: bounds, op: write, memory: unsafe}` or `{property: dataflow, sink_kind: sql}`. The rules in
`specs/classification.json` map features to a CWE; name, abstraction and parent chain come from the MITRE
CWE catalog. A violation that no rule matches is reported as **UNCLASSIFIED** with its raw features, never
dropped.

---

## What it looks for

| Family | Examples |
|---|---|
| Injections | SQL, NoSQL, OS command, code (`eval`), template, regex, XXE, PHP file inclusion |
| Files and network | path traversal, SSRF (also **stored**: URL read from the database), open redirect |
| Web | XSS (only when the response is HTML), mass assignment, prototype pollution, ReDoS |
| Memory and arithmetic | out-of-bounds read and write, index out of range, division by zero, integer overflow (C / C++), format string |
| Access control | missing authorization (inferred), **IDOR** (a record chosen by the user without an ownership check) |
| Dangerous APIs | JWT without verification, `verify=False`, unsafe YAML or deserialization, weak hashes and randomness, debug mode, `CORS *` |

With `--secrets`, BEL also reports private keys, cloud and API tokens, JWTs, credentials inside URLs and
hard-coded passwords, plus the URLs, IP addresses and e-mail addresses in the code. **This part is pattern
matching, not a proof.** Values are always masked in reports.

Everything BEL checks is data, not code: sources, sinks, sanitizers and their contracts, entry points and
forbidden zones are in `specs/default.json`, the naming rules in `specs/classification.json`. Use `--spec` to
pass your own.

---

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

---

## Results and limits

### Tests

`python3 tests/run_tests.py` runs the regression suite. The testbed in `examples/testbed` (intentionally
vulnerable code, never deploy it) has 129 vulnerabilities in 12 languages, 67 safe twins and 17 traps: BEL finds
all 129 with no false positive. Passing it is necessary, not sufficient, since the testbed was written together
with the tool.

The [anti false-UNSAT suite](examples/false-unsat-traps/ANSWER_KEY.md) goes the other way: 20 vulnerabilities
written to be **wrongly proven safe**, and 13 safe twins that must stay proven. They cover a deny-list that forgets
`$(`, escaping functions in a numeric SQL position, in an unquoted attribute or in front of a shell, taint through
an unmodelled method, absolute paths and `os.path.join`, values tainted beyond the unrolled loop iterations or
through five variables, a project function named like a sanitizer, `basename("..")` in front of `rmtree`, C
integer overflow, `size_t` conversion and unsigned wrap-around, Ruby line anchors, a Java `switch` fall-through, and a
second-order flow through a file. BEL 1.3.1 finds all 20 (the second-order one as second order) and keeps every
twin UNSAT; BEL 1.2 missed or proved safe most of them, or found them with impossible witnesses. Eight came after
the 1.3.0 release: seven from an independent review of its engine, one from the OWASP Benchmark run.
Every false UNSAT found from now on becomes a case there.

The C and C++ witnesses of the testbed crash the real binaries under AddressSanitizer and UBSan at the predicted
lines (`./run_demo.sh`).

### Real projects

Code that BEL was not written for. Thanks to the authors of these projects: go and star them.

| Project | Language | What BEL reports |
|---|---|---|
| [OWASP RailsGoat](https://github.com/OWASP/railsgoat) (`f5951f1`), intentionally vulnerable | Ruby | 12 findings in the Ruby code, all of them vulnerabilities the project plants: SQL injection, command injection in the file backup, insecure `Marshal` deserialization, mass assignment (`permit!`), unsafe reflection with `constantize` (3), path traversal on download and upload, open redirect after login, IDOR on pay entries, XSS through `html_safe`. 3 more, with medium confidence, are in vendored JavaScript libraries (`$.extend` in jQuery plugins, whose parameters BEL assumes the attacker controls): exclude them with `--exclude app/assets` |
| [DVWA](https://github.com/digininja/DVWA) (`5c41a21`), intentionally vulnerable | PHP | the command injections, the SQL injections (low, medium, blind low, medium and high, brute force), the open redirects, the JSONP XSS and an `eval` of a file chosen by `id`. The "medium" SQL injections (`mysqli_real_escape_string`, then `WHERE user_id = $id` without quotes) are found since 1.3, thanks to the context-aware forbidden zones; the stored-XSS page, where the message goes through an SQL escaper and then `htmlspecialchars`, is proven to have no SQL injection. Misses what flows through dynamic `include`s, unrestricted upload and CSRF, which are not modelled |
| [spring-petclinic](https://github.com/spring-projects/spring-petclinic) (`3be767b`) | Java | no findings, after 2 false positives were fixed; 2 entry points (pet creation and update) hit the time limit, so the verdict is PARTIAL |
| [spring-petclinic-kotlin](https://github.com/spring-petclinic/spring-petclinic-kotlin) (`a2a8457`) | Kotlin | no findings; 19 routes, no exploitable path at any sensitive point |
| [eShopOnWeb](https://github.com/dotnet-architecture/eShopOnWeb) (`4da8212`) | C# | no findings, after the fixes above |
| [realworld-axum-sqlx](https://github.com/launchbadge/realworld-axum-sqlx) (`f1b2565`) | Rust | no findings; 20 routes with their `AuthUser` extractors recognised, queries checked at compile time by `sqlx::query!` |

On the intentionally vulnerable projects, every report is a planted bug: zero false positives in the
application code. On the clean ones, zero reports.

### Independent benchmark

The [OWASP Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava) is a suite of 2 740 servlets, each
labelled vulnerable or not, written by people unrelated to BEL. `benchmarks/owasp_benchmark.py` runs BEL on it and
scores it like the official scorecard: per category, true positive rate (TPR), false positive rate (FPR) and their
difference (the Youden index: 0 is random guessing, 1 is perfect). Result of BEL 1.3.1 on 30 random cases per
category (330 cases, `--sample 30`, 10 s per entry point; [scorecard](benchmarks/owasp-benchmark-1.3.1.json)):

| Category | Cases | TPR | FPR | Score |
|---|---|---|---|---|
| cmdi | 30 | 15% | 0% | +0.15 |
| crypto | 30 | 100% | 0% | +1.00 |
| hash | 30 | 67% | 0% | +0.67 |
| ldapi (not modelled) | 30 | 0% | 0% | +0.00 |
| pathtraver | 30 | 20% | 0% | +0.20 |
| securecookie (not modelled) | 30 | 0% | 0% | +0.00 |
| sqli | 30 | 72% | 0% | +0.72 |
| trustbound (not modelled) | 30 | 0% | 0% | +0.00 |
| weakrand | 30 | 100% | 0% | +1.00 |
| xpathi (not modelled) | 30 | 0% | 0% | +0.00 |
| xss | 30 | 35% | 8% | +0.28 |

Average score **+0.57** on the categories BEL models, **+0.37** on all of them.
How to read it, honestly:

- **Precision is the strong side**: one false positive in 330 cases. What BEL reports, it can show.
- **Recall is the weak side.** 48 of the 330 cases hit the time limit on an entry point, which hides whatever comes
  after it. Many command-injection cases pass the input as an argument or an environment variable of a fixed
  program, which BEL does not call command injection (a shell must parse the data); the Benchmark does. Most of the
  missed path-traversal and XSS cases go through constructs the Java front end still models coarsely.
- LDAP and XPath injection, the secure-cookie flag and trust boundaries are not modelled: 0 there is the honest score.
- The first run of this benchmark scored +0.10 and exposed several engine problems, among them a `switch` fall-through that
  produced a false "proven" (see the [changelog](CHANGELOG.md)); that is what an independent benchmark is for.

To reproduce, or to run all 2 740 cases:

```bash
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git
python3 benchmarks/owasp_benchmark.py BenchmarkJava --sample 30      # or without --sample: all cases
```

### What a proof covers

A proof is a proof **about the model** of the program: the IR, the attacker model, the library models, the
sanitizer contracts and the loop abstraction. Each UNSAT lists the [assumptions](#7-the-assumptions-of-a-proof)
it depends on. In particular:

- Code BEL cannot model becomes an opaque unknown value. It keeps the taint of its inputs; when none of them
  came from the attacker it is clean, and that decision is listed with the proofs that rely on it. Unknown
  values never create findings on their own, so unsupported code can still hide vulnerabilities.
- Forbidden zones are context-aware for SQL, HTML, shell and paths. Code, template, format-string, regex and
  XXE sinks are still checked for one marker each (for example `(` for `eval`, `{{` for templates).
- Inside quoted SQL literals a backslash counts as a break-out (MySQL); on databases where it does not, this
  can report a false positive. Escaping quotes by doubling them with `replace` is not recognised.
- Integers: C and C++ follow machine semantics (LP64); Java, Kotlin, C#, Go, Rust, PHP and JavaScript use
  mathematical integers, an assumption listed with the proofs it affects.
- Paths are POSIX unless the spec says `"path_platform": "windows"`.
- Command injection means a shell parses the attacker's data. Passing data as an argument or an environment
  variable of a fixed program (`exec(cmd, env)`) is argument injection at most, and is not reported as CWE-78;
  some benchmarks count it (see [Independent benchmark](#independent-benchmark)).
- Objects of unknown size never produce bounds errors: BEL prefers silence to invented findings.
- No type inference for Java and C#; framework configuration outside the code (Spring Security config,
  ASP.NET policies, `web.config`) is not read.
- On large projects some entry points can run out of time: the verdict becomes PARTIAL and the report lists them.
- PHP: variables that cross a dynamic `include` are not followed.
- Not modelled: unrestricted file upload, CSRF, business logic, race conditions, pointer arithmetic in C and
  C++, use-after-free and double free, iterator invalidation, virtual dispatch, unsigned wrap-around in C and
  C++, integer wrap-around in managed languages, HTTP header injection.
- Ruby: metaprogramming (`method_missing`, `define_method`, `send` with a computed name used as a dispatcher) and
  ERB views are not analysed; a hash parameter passed whole to a model is reported as mass assignment even
  when it holds a single scalar.
- Rust: macros other than `format!`, `vec!`, `write!` and the `sqlx` query macros are opaque; trait methods
  resolve by name; `unsafe` pointer code is not modelled. Only a `Command` built in one expression is folded.
- Kotlin: coroutines run sequentially in the model; extension functions resolve by name.
- Not covered: Swift, Scala, Elixir.

So "no exploitable path" means "no input reaches the modelled forbidden zone, along every path BEL explored,
under the model and the assumptions listed with the proof". It is much stronger than "no pattern matched", and
weaker than a full formal verification of the program.

---

## Background and references

BEL puts together classic, peer-reviewed ideas. If you want to go deeper:

- **Symbolic execution**: J. C. King, *Symbolic execution and program testing*, Communications of the ACM, 1976
  ([doi:10.1145/360248.360252](https://doi.org/10.1145/360248.360252)).
- **SMT solving**: L. de Moura, N. Bjørner, *Z3: An Efficient SMT Solver*, TACAS 2008
  ([doi:10.1007/978-3-540-78800-3_24](https://doi.org/10.1007/978-3-540-78800-3_24)); the solver itself is
  [Z3Prover/z3](https://github.com/Z3Prover/z3).
- **The SMT-LIB format** of the exported proofs: [smt-lib.org](https://smt-lib.org).
- **Inductive invariants**: C. Flanagan, K. R. M. Leino, *Houdini, an Annotation Assistant for ESC/Java*,
  FME 2001 ([doi:10.1007/3-540-45251-6_29](https://doi.org/10.1007/3-540-45251-6_29)).
- **Parsers**: [tree-sitter](https://github.com/tree-sitter/tree-sitter) and its grammars,
  [pycparser](https://github.com/eliben/pycparser), Python's `ast`.
- **Weakness names**: the [MITRE CWE](https://cwe.mitre.org) catalog.

---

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
build machine, so Linux releases are built on an older distribution.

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
web/index.html         3D interface (Three.js)       specs/                what a vulnerability is
examples/              vulnerable and fixed code     tests/run_tests.py    regression tests
examples/false-unsat-traps/   code built to be wrongly proven safe, with its answer key
benchmarks/            OWASP Benchmark harness and its scorecard
bel/contract_check.py  differential tests of the sanitizer contracts (bel verify-contracts)
CHANGELOG.md           what changed in each version
packaging/             binary builds and the Homebrew formula template
docs/assets/           logo (dark and light), icon, social preview image and screenshots
install.sh             one-line installer for macOS and Linux
```

---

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
