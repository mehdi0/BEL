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
| **SAT** | **VULNERABLE** | the full path from the entry point to the sink (file:line of every step, across files), the minimal conditions the attacker must meet, a **concrete input that proves it** (the *witness*) and a fix |
| **UNSAT** | **SAFE (proven)** | a proof that no input can reach the forbidden zone on any explored path, exported as SMT-LIB and re-checkable by anyone |
| **unknown** | **UNDECIDED** | the solver ran out of time; listed apart and never counted as safe |

There is **no AI and no heuristic scoring in the analysis**: deterministic parsers, one intermediate
representation for every language, and a solver. Same code, same answer.

BEL is free for non-commercial use. See [Licence](#licence).

> **Purpose and responsible use.** BEL is built for education and for defence: it helps development and security
> teams find and fix exploitable weaknesses in **their own code, before it is released**, proactively. Use it only
> on code you own or are explicitly authorised to assess. It must **not** be used for any illegal activity, such as
> attacking systems or analysing software without permission. See [Responsible use](#responsible-use).

## Why BEL

- **A finding comes with its proof of exploit.** Every report carries a concrete input, computed by the solver,
  that satisfies every branch on the path and lands in the forbidden zone. No "possible issue", no severity guess.
- **"Safe" means proven, not "nothing matched".** When BEL says a sink is safe, it hands you the SMT-LIB file
  that proves it. Anyone can re-check it with a fresh solver, without trusting BEL.
- **It follows the code, not the text.** Branches, guards, sanitizers, helpers in other files, loops (proven for
  any number of iterations with inductive invariants), framework routes and access-control filters.
- **12 languages, one engine.** C, C++, Python, TypeScript/JavaScript, Java, Kotlin, C#, PHP, Go, Ruby, Rust:
  each one is parsed into the same intermediate representation, so the mathematics is the same everywhere.
- **Fits your workflow.** Text, JSON, SARIF for GitHub and GitLab code scanning, a single-file interactive 3D
  attack map, and a local web app that streams every solver query live.
- **Deterministic and offline.** No AI, no cloud, no telemetry. Same code, same answer, on your machine.

<p align="center">
  <img src="docs/assets/bel-attack-map.png" alt="BEL attack map on OWASP RailsGoat: exploitable paths in red, proven-safe points in green" width="900">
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
coverage: python: 3 files; 19 functions; 11 entry points; 14 sensitive points; 7 UNSAT proofs

[1] CWE-78 Improper Neutralization of Special Elements used in an OS Command
      MITRE hierarchy: CWE-78 <- CWE-77 <- CWE-74 <- CWE-707
    where:       app.py:35   os.system(cmd)
    entry point: app.backup()  [app.py]
    EXPLOITATION PATH:
       > app.py:32    entry: app.backup()
      -> app.py:34    call build_backup_cmd()
      !! app.py:35    <- vulnerable point
    EXPLOITABILITY CONDITIONS (minimal):
      [attacker must] ';' in request.args.get('dir')
    WITNESS (concrete input that proves it): request.args.get('dir') = ';'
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
sha256sum -c bel-1.2.0-linux-x86_64.tar.gz.sha256      # macOS: shasum -a 256 -c ...
tar xzf bel-1.2.0-linux-x86_64.tar.gz
./bel-1.2.0-linux-x86_64/bel --version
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
| `--show-all` | also violations that depend only on internal state, not on the attacker |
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
appears in the solver log (`unsat` = proven safe, `SAT` = witness found).

<p align="center">
  <img src="docs/assets/bel-scan.png" alt="BEL web app while it analyses a project, with the live Z3 solver log" width="900">
</p>

Then you get:

- **Attack map**: a 3D graph from entry points through functions to vulnerable points (red) and points
  proven safe (green). Click a node for path, code, conditions, witness and fix.
- **Input space**: a 3D grid over two attacker-controlled dimensions, where every cell is a question to
  the solver (see [the input space](#8-the-input-space)).
- Export of a single finding as Word or JSON (code of every function on the path, formulas, witness,
  HTTP request template), ready for a second review.

The server listens on 127.0.0.1 only, accepts only localhost `Host` headers and requires a per-session token
on every API call. The page loads Three.js and two fonts from public CDNs.

---

## How it works: the mathematics

```text
 file / folder ─► parsers (C, C++, Python, TS/JS, Java, C#, PHP, Go) ─► common IR
                                         │
         symbolic execution from every entry point (routes, controllers, main, roots of the call graph)
         each path π becomes a formula PC_π over the attacker's inputs
                                         │
         at every sensitive point s:   Z3 decides   D ∧ PC_π ∧ V_s
              SAT     ─► witness, path, minimal conditions, attacker power
              UNSAT   ─► proof: the forbidden zone is unreachable on this path
              unknown ─► undecided
                                         │
         features of the violation ─► rules ─► CWE + MITRE hierarchy
```

### 1. Inputs are variables

Everything the attacker controls (route parameters, query string, body, headers, `argv`, `input()`...)
becomes a free variable of the right sort:

- strings: $s \in \Sigma^{\*}$, where $\Sigma$ is the printable ASCII alphabet;
- integers: $n \in \mathbb{Z}$, restricted to 32 bits in C and C++;
- booleans.

Let $x = (x_1, \dots, x_k)$ be all these variables. A **domain constraint** $D(x)$ keeps them realistic:

$$
D(x) \;=\; \bigwedge_{s_i \text{ string}} \big( s_i \in \Sigma^{\*} \;\wedge\; |s_i| \le L \big)
\;\wedge\; \bigwedge_{n_j \text{ int, C/C++}} \big( -2^{31} \le n_j \le 2^{31}-1 \big)
$$

with $L = 4096$ by default (`max_input_len` in `specs/default.json`). Data that the attacker does not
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
`str.replace`, ...); a function without a model returns a fresh unknown value.

### 3. A vulnerability is a forbidden zone

Every security rule defines, at a sensitive point, a formula $V(x)$: the **forbidden zone**, the inputs
that break the rule there. Some of them:

| Rule | Sink | Forbidden zone $V$ |
|---|---|---|
| out-of-bounds access, C | `buf[i]`, size $n$ | $i < 0 \;\vee\; i \ge n$ |
| index out of range, Python | `a[i]`, length $n$ | $i < -n \;\vee\; i \ge n$ |
| index out of range, Java / Kotlin / C# / Go / Rust | `a[i]`, length $n$ | $i < 0 \;\vee\; i \ge n$ (an exception or a panic: denial of service) |
| division by zero | `a / d` | $d = 0$ |
| OS command injection | `os.system(q)` | $\mathrm{contains}(q, \texttt{";"}) \;\wedge\; \bigvee_{a \in A(q)} \mathrm{contains}(a, \texttt{";"})$ |
| SQL injection | `execute(q)` | $\mathrm{contains}(q, \texttt{"'"}) \;\wedge\; \bigvee_{a \in A(q)} \mathrm{contains}(a, \texttt{"'"})$ |
| path traversal | `open(p)` | $\mathrm{contains}(p, \texttt{"../"}) \;\wedge\; \bigvee_{a \in A(p)} \mathrm{contains}(a, \texttt{"../"})$ |
| SSRF | `requests.get(u)` | $\mathrm{prefixOf}(a, u) \;\wedge\; \lvert a \rvert > 0$, where $a$ is an attacker string at the start of $u$ |
| missing authorization | `delete_user(...)` | $\neg\, \mathrm{guarded}$, where *guarded* means an access check is part of $PC_\pi$ |

$A(q)$ is the set of attacker-controlled string variables that occur in the expression $q$. The second
half of the injection formulas matters: the dangerous character must come **from the attacker**, not from
a constant the program wrote itself.

A **sanitizer** (escaping, quoting, parameterised queries, `shlex.quote`, `htmlspecialchars`, ...) returns
a new value that no longer carries the attacker label. After it, $A(q) = \emptyset$ and $V$ is the constant
*false*: the point is proven safe.

Each language keeps its own semantics where it matters for security, written explicitly into the IR:

| Language | `a[i]` out of range | Division by zero | Shell |
|---|---|---|---|
| C, C++ | undefined behaviour: memory read or write | crash | `system()` always uses a shell |
| Python | exception; $-n \le i < 0$ is valid | exception | only with `shell=True` or a string |
| Java, Kotlin, C# | exception | exception | only when the program started is a shell with `-c` |
| Go, Rust | panic | panic | only when the program started is a shell with `-c` |
| JavaScript, Ruby | `undefined` / `nil`, no crash | `Infinity` / exception in Ruby | a string goes to a shell, an argument list does not |

That is why `system("ping", "-c", "1", host)` in Ruby or `Command::new("ping").arg(&host)` in Rust are proven
safe (no shell ever parses `host`), while `Command::new("sh").arg("-c").arg(script)` is not.

Strings are not approximated by "tainted or not": Z3 reasons on them with the theory of sequences
(concatenation, length, `contains`, `prefixOf`, regular-expression membership). A check such as
`if name.contains("..") { return }` adds $\neg\,\mathrm{contains}(name, \texttt{".."})$ to the path, and the
solver proves on its own that `"../"` can no longer appear in the file path built from `name`.

### 4. The central question

At every sensitive point $s$ reached by a path $\pi$, BEL asks Z3 whether this formula is satisfiable:

$$
\exists x \;:\; D(x) \;\wedge\; A_{\mathrm{env}} \;\wedge\; PC_\pi(x) \;\wedge\; V_s(x)
$$

where $A_{\mathrm{env}}$ are global assumptions (for example $1 \le argc \le 64$ in C).

- **SAT**: Z3 returns a model $M$, an assignment of every variable. $M$ follows the path and lands inside
  the forbidden zone, so **it is an exploit input**. That is the witness.
- **UNSAT**: no input can do both. Equivalently, for every input,

$$
\forall x \;:\; D(x) \wedge PC_\pi(x) \;\Rightarrow\; \neg V_s(x)
$$

  The path is safe, and the query is saved as an SMT-LIB file. `bel check-proofs` re-runs every file with
  a fresh solver and must get `unsat` for each.

- **unknown**: Z3 hit its time limit. The point is **undecided**: neither a bug nor a proof.

A point is reported **proven safe** only when *every* path that reaches it is UNSAT, that is when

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

The path condition says the attacker's string has no `;`, the forbidden zone says the command contains one
that came from the attacker:

$$
PC = \neg\,\mathrm{contains}(h, \texttt{";"}), \qquad
V = \mathrm{contains}(\texttt{"ping -c 1 "} \cdot h, \texttt{";"}) \;\wedge\; \mathrm{contains}(h, \texttt{";"})
$$

```smt2
(declare-const h String)
(assert (str.in_re h (re.* (re.range " " "~"))))                  ; D: printable
(assert (<= (str.len h) 4096))
(assert (not (str.contains h ";")))                                ; PC
(assert (and (str.contains (str.++ "ping -c 1 " h) ";")
             (str.contains h ";")))                                ; V
(check-sat)          ; unsat  ->  proven safe for ";"
```

The proof is exactly as strong as the forbidden zone: it rules out `;`, not `|` or `` ` ``. The spec says which
character each sink kind is checked for, so a weaker filter is reported, not silently accepted.

### 5. Minimal exploitability conditions

A path can carry dozens of conditions; most of them do not matter for the attack. BEL removes, one at a
time, every condition implied by the others plus the violation:

$$
c_j \text{ is dropped} \iff \Big( \bigwedge_{i \ne j} c_i \Big) \wedge V \wedge \neg c_j \;\text{ is unsatisfiable}
$$

What remains is the small set of conditions the attacker really has to meet, split into *attacker must*,
*access control* and *system state*.

### 6. Attacker power

For memory and arithmetic violations BEL also measures how far the attacker can go, by optimising over
the same formula:

$$
\mathrm{power}(t) \;=\; \Big[ \min_{x} t(x),\; \max_{x} t(x) \Big] \quad \text{subject to} \quad D \wedge PC_\pi \wedge V
$$

For the example above, $t = idx$ gives "reachable index from $-2^{31}$ to 19": the attacker can read anywhere below
the buffer and up to 10 elements past its end. BEL uses Z3's optimiser and falls back to a binary search over
$t \le m$ when the optimiser cannot answer.

### 7. Readable witnesses

Any model is a valid witness, but `"\x7f\x00..."` helps nobody. Before showing it, BEL asks again with
extra constraints and keeps the first satisfiable one:

$$
D \wedge PC_\pi \wedge V \wedge \bigwedge_i \big( s_i \in [A\text{-}Za\text{-}z0\text{-}9]^{\*} \wedge |s_i| \le 12 \big)
$$

then the same with a few punctuation characters allowed, then without the length limit.

### 8. Loops: unrolling plus inductive invariants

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
4. Repeat step 3 until nothing is removed. The remaining conjunction $I$ is inductive.

At the generic iteration the query becomes

$$
D \wedge PC_0 \wedge I(x') \wedge \mathrm{cond}(x') \wedge PC_{\mathrm{body}} \wedge V
$$

If it is **UNSAT**, the point is safe for **any number of iterations**, not just the first $k$. If it is SAT,
the finding is reported with medium confidence, because $I$ may be weaker than the states the loop can
really reach.

### 9. The input space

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

### 10. Authorization without annotations

You do not declare "only admins may delete". BEL recognises sensitive operations (verbs such as `delete*`,
`setRole`, `resetPassword`, `grant`, and modifying SQL such as `DELETE` or `UPDATE ... SET role`), and access
checks (calls like `isAdmin`, `hasRole`, `require_admin()`, decorators and middlewares like
`@login_required`, `@PreAuthorize`, `[Authorize]`). A sensitive operation is protected on a path when an
access check is a term of $PC_\pi$ or guards the entry point.

Then it compares paths: if the same operation is protected on some paths and not on others, the
unprotected ones are reported with **high** confidence and the evidence "protected in X, not here".

### 11. Naming the vulnerability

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
| Memory and arithmetic | out-of-bounds read and write, index out of range, division by zero, format string |
| Access control | missing authorization (inferred), **IDOR** (a record chosen by the user without an ownership check) |
| Dangerous APIs | JWT without verification, `verify=False`, unsafe YAML or deserialization, weak hashes and randomness, debug mode, `CORS *` |

With `--secrets`, BEL also reports private keys, cloud and API tokens, JWTs, credentials inside URLs and
hard-coded passwords, plus the URLs, IP addresses and e-mail addresses in the code. **This part is pattern
matching, not a proof.** Values are always masked in reports.

Everything BEL checks is data, not code: sources, sinks, sanitizers, entry points and forbidden zones are in
`specs/default.json`, the naming rules in `specs/classification.json`. Use `--spec` to pass your own.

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
with the tool. The C and C++ witnesses crash the real binaries under AddressSanitizer and UBSan at the
predicted lines (`./run_demo.sh`).

### Real projects

Code that BEL was not written for. Thanks to the authors of these projects: go and star them.

| Project | Language | What BEL reports |
|---|---|---|
| [OWASP RailsGoat](https://github.com/OWASP/railsgoat) (`f5951f1`), intentionally vulnerable | Ruby | 12 findings in the Ruby code, all of them vulnerabilities the project plants: SQL injection, command injection in the file backup, insecure `Marshal` deserialization, mass assignment (`permit!`), unsafe reflection with `constantize` (3), path traversal on download and upload, open redirect after login, IDOR on pay entries, XSS through `html_safe`. 3 more, with medium confidence, are in vendored JavaScript libraries (`$.extend` in jQuery plugins, whose parameters BEL assumes the attacker controls): exclude them with `--exclude app/assets` |
| [DVWA](https://github.com/digininja/DVWA), intentionally vulnerable | PHP | the command injections, the SQL injections (low, blind low and high, brute force), the open redirects, the JSONP XSS and an `eval` of a file chosen by `id`. Misses what flows through dynamic `include`s, the "medium" SQL injection (escaped but unquoted), unrestricted upload and CSRF, which are not modelled |
| [spring-petclinic](https://github.com/spring-projects/spring-petclinic) | Java | no findings, after 2 false positives were fixed |
| [spring-petclinic-kotlin](https://github.com/spring-petclinic/spring-petclinic-kotlin) (`a2a8457`) | Kotlin | no findings; 19 routes, every sensitive point proven safe |
| [eShopOnWeb](https://github.com/dotnet-architecture/eShopOnWeb) | C# | no findings, after the fixes above |
| [realworld-axum-sqlx](https://github.com/launchbadge/realworld-axum-sqlx) (`f1b2565`) | Rust | no findings; 20 routes with their `AuthUser` extractors recognised, queries checked at compile time by `sqlx::query!` |

On the intentionally vulnerable projects, every report is a planted bug: zero false positives in the
application code. On the clean ones, zero reports.

### What a proof means, and what it does not

A proof is a proof **about the model** of the program: the IR, the attacker model, the library models and
the loop abstraction. In particular:

- Code BEL cannot model becomes an opaque unknown value. Unknown values never create findings on their own,
  so unsupported code can hide vulnerabilities.
- Objects of unknown size never produce bounds errors: BEL prefers silence to invented findings.
- No type inference for Java and C#; framework configuration outside the code (Spring Security config,
  ASP.NET policies, `web.config`) is not read.
- On large projects some entry points can run out of time: the verdict becomes PARTIAL and the report lists them.
- PHP: variables that cross a dynamic `include` are not followed; an escaping function counts as a full
  sanitizer even when the value is used without quotes.
- Not modelled: unrestricted file upload, CSRF, business logic, race conditions, pointer arithmetic in C and
  C++, use-after-free and double free, iterator invalidation, virtual dispatch.
- Ruby: metaprogramming (`method_missing`, `define_method`, `send` with a computed name used as a dispatcher) and
  ERB views are not analysed; a hash parameter passed whole to a model is reported as mass assignment even
  when it holds a single scalar.
- Rust: macros other than `format!`, `vec!`, `write!` and the `sqlx` query macros are opaque; trait methods
  resolve by name; `unsafe` pointer code is not modelled. Only a `Command` built in one expression is folded.
- Kotlin: coroutines run sequentially in the model; extension functions resolve by name.
- Not covered: Swift, Scala, Elixir.

So "proven safe" means "safe for every input, along every path BEL explored, under these assumptions". It is
much stronger than "no pattern matched", and weaker than a full formal verification of the program.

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
bel/frontend_kotlin.py Kotlin -> IR                bel/frontend_ruby.py  Ruby -> IR
bel/frontend_rust.py   Rust -> IR
bel/project.py         files and folders             bel/results.py        aggregation, graph
bel/classify.py        features -> CWE               bel/cwe.py            MITRE catalog
bel/report.py          text and JSON reports         bel/sarif.py          SARIF 2.1.0
bel/secrets_scan.py    secrets and indicators        bel/finding_export.py JSON export of one finding
bel/docx_report.py     Word export of one finding    bel/server.py         local web app
web/index.html         3D interface (Three.js)       specs/                what a vulnerability is
examples/              vulnerable and fixed code     tests/run_tests.py    regression tests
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
