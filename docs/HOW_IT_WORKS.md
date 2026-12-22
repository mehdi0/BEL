# How BEL works

This page describes the analysis in detail: how a program becomes a set of formulas, what the solver is asked, and what a
result covers. It is not needed to use BEL. For installation and usage see the [README](../README.md).

- [Overview](#overview)
- [Inputs](#1-inputs-are-variables), [paths](#2-a-path-is-a-formula), [forbidden zones](#3-a-vulnerability-is-a-forbidden-zone), [the query](#4-the-central-question)
- [Assumptions of a proof](#7-the-assumptions-of-a-proof), [second-order data](#second-order-data), [loops](#9-loops-unrolling-plus-inductive-invariants), [integers](#10-integers)
- [What a proof covers, and the limits](#what-a-proof-covers)
- [References](#background-and-references)

## Overview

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

with $L = 4096$ by default (`max_input_len` in `specs/default.json`). Readable witnesses are looked for
only after a model exists ([readable witnesses](#8-readable-witnesses)), so readability never narrows what a proof covers. Data that the attacker does not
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
| LDAP, XPath | `search(filter)`, `evaluate(q)` | the value leaves the quoted or escaped position it lands in |
| argument injection | `exec(["git", "clone", a])` | $\mathrm{prefixOf}(\texttt{"-"}, a)$, for programs with dangerous options |
| program choice | `exec(p)` | $p$ is free: it differs from every constant the path compares it with |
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

#### Sanitizers are contracts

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

- an SQL escape, wrapped in quotes, must give **one** literal, checked separately for each SQL dialect (see below);
- a shell quote must give exactly **one** shell word equal to the input, with no expansion (POSIX rules);
- an escaped regular expression must match the input and nothing else;
- an HTML escape must leave no `< > " '` and only valid character references after `&`.

It also checks the weaker property used at sinks of other kinds (no character added beyond the function's escape
sequences). The result is `specs/verified_contracts.json`, and the assumption ledger marks those contracts as
"empirically tested on 1500 inputs against the real function: a test, not a proof". On this release 45 contracts
out of 45 pass. Getting there corrected the spec twice: `basename` in Python,
Node.js, PHP, Ruby and Go can return `.` or `..` (so it has the weaker *component* contract, and
`rmtree(base + "/" + basename(x))` is a finding), and PHP's `escapeshellcmd` leaves quotes in pairs (fine against
command injection, which is what its contract promises, not against argument injection). Contracts of runtimes
that are not installed (Java, C#, Kotlin, Rust libraries) stay "declared" and count as risky assumptions.

**SQL dialects.** An escape is only right for the quoting rules of one database. MySQL reads a backslash as an escape;
PostgreSQL (with `standard_conforming_strings`, the default), SQLite and SQL Server do not. There
`addslashes("x' OR 1=1 --")` gives `x\' OR 1=1 --`, the quote closes the literal and the injection works. So a contract
holds only in the dialects where it passes on **every** input (`addslashes`: MySQL only). The dialect of a query comes
from its driver (`pg_query`, `mysqli_query`, `sqlite3`...) or from `"sql_dialect"` in the spec; when neither is known, a
generic escape is not trusted.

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
The [anti false-UNSAT suite](../examples/false-unsat-traps/ANSWER_KEY.md) collects cases of this kind.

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
| contract | "trusted contract of `escape_x()`", not tested against the real function | yes |
| integers | "integer arithmetic is modelled with mathematical integers (Java int wraps around)" | yes |
| tested contract | "trusted contract of `html.escape()` (empirically tested on 1500 inputs against the real function: a test, not a proof)" | only with `--strict proof` |

This gives three tiers, counted apart in the verdict: **proven on the model alone** (`proven` in the text report),
**resting on empirically tested contracts** (`tested`), and **proven under listed assumptions** (`assumes`). With
`--strict` the third tier is reported as undecided; with `--strict proof` the second one too. Use them when "no
exploitable path" must mean exactly that.

A value computed from an assumed value inherits the assumption: in `x = helper(); y = x.split(" ")[0]`, a proof about
`y` lists what was assumed about `helper()`.

**Unknown provenance.** A construct a front end does not support keeps its sub-expressions, so their taint and the sinks
inside them still reach the engine. When it has none, its value has unknown provenance: a path from it to a sink is
reported apart (`--show-all`, low confidence), never as a finding and never as a proof.

#### Second-order data

A value read back from a file, a database or a command output that was selected with the attacker's input
(`open(base + name).read()`, the rows of a query built from the request, the output of a command) is not chosen
directly by the attacker, but it may hold data the attacker stored there earlier. BEL keeps it tainted with a
**second-order** label, and never counts the point as having no exploitable path.

BEL then looks for **who can write that data**: it records the storage each value was read from (the SQL table in the
constant text of the query, or the folder of the file) and every entry point that stores client data there. If there is
a writer, the finding is a direct one: medium confidence when the writer needs no login, low when it does (a user
attacking others). If there is none, the path stays apart (`--show-all`), and the evidence says so. A second pass covers
the reads that do not depend on the request at all (`SELECT * FROM comments` shown on a page): when an entry point stores
client data in the same table and columns, the read is analysed again with that data. Storages are matched by table, column
and folder; when the columns cannot be read from the code, the whole table counts.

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
`unsigned`, `short`, `size_t`, `uint8_t`...), and the engine follows the language. The default data model is LP64
(Linux, macOS: `long` is 64 bits); `"data_model": "llp64"` in the spec, or `"path_platform": "windows"`, makes `long`
32 bits:

- **domain:** a variable of type $t$ ranges over $[\min_t, \max_t]$;
- **integer promotion and usual arithmetic conversions** decide the type of every `+ - * / %` and of every
  comparison, so `idx < sizeof(buf)` with a negative `int idx` is *false*, as in C;
- **unsigned arithmetic wraps:** the result is $r \bmod 2^n$, so `off + len > 64` with `off = 4294967231` and
  `len = 65` is `0 > 64`;
- **signed overflow** is undefined behaviour: every attacker-dependent `+ - *` outside the range of its type is a
  finding (CWE-190), and the path continues only without it, as after a crash; so is `INT_MIN / -1`;
- **shifts** by a negative amount, or by at least the width of the type, are undefined behaviour (CWE-1335); a constant
  shift is exact, and `x & mask` with a constant mask is bounded by it, so `table[v & 0xff]` on 256 bytes is safe;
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

## What a proof covers

A proof is a proof **about the model** of the program: the IR, the attacker model, the library models, the
sanitizer contracts and the loop abstraction. Each UNSAT lists the [assumptions](#7-the-assumptions-of-a-proof)
it depends on. In particular:

- Code BEL cannot model becomes an opaque unknown value. It keeps the taint of its inputs; when none of them
  came from the attacker it is clean, and that decision is listed with the proofs that rely on it. In particular, a
  request object passed to a helper that is not in the analysed code counts as an assumption, not as tainted data.
- Forbidden zones are context-aware for SQL, HTML, shell, paths, LDAP and XPath. Code, template, format-string, regex
  and XXE sinks are still checked for one marker each (for example `(` for `eval`, `{{` for templates).
- Inside quoted SQL literals a backslash counts as a break-out (MySQL); on databases where it does not, this
  can report a false positive. Escaping quotes by doubling them with `replace` is not recognised.
- Integers: C and C++ follow machine semantics (LP64 by default, LLP64 on request; no floating point); Java, Kotlin, C#, Go, Rust, PHP and JavaScript use
  mathematical integers, an assumption listed with the proofs it affects.
- Paths are POSIX unless the spec says `"path_platform": "windows"`.
- Command injection (CWE-78) means that a shell parses the attacker's data, or that the attacker chooses the program.
  Data passed as an argument of a fixed program is argument injection (CWE-88), reported for the programs whose options
  are known to be dangerous (`git`, `tar`, `curl`, `ssh`...). Data in the environment of a program is CWE-454. Some
  benchmarks count all of them as command injection (see [the benchmark](BENCHMARK.md)).
- Objects of unknown size never produce bounds errors.
- No type inference for Java and C#; framework configuration outside the code (Spring Security config,
  ASP.NET policies, `web.config`) is not read.
- On large projects some entry points can run out of time: the verdict becomes PARTIAL and the report lists them.
- PHP: variables that cross a dynamic `include` are not followed.
- Not modelled: CSRF, business logic, race conditions, pointer arithmetic in C and
  C++, use-after-free and double free, iterator invalidation, virtual dispatch, floating point, integer
  wrap-around in managed languages.
- Entry points with "no check seen": a check made by a proxy, a gateway or a configuration file is not visible in the code.
- Ruby: metaprogramming (`method_missing`, `define_method`, `send` with a computed name used as a dispatcher) and
  ERB views are not analysed; a hash parameter passed whole to a model is reported as mass assignment even
  when it holds a single scalar.
- Rust: macros other than `format!`, `vec!`, `write!` and the `sqlx` query macros are opaque; trait methods
  resolve by name; `unsafe` pointer code is not modelled. Only a `Command` built in one expression is folded.
- Kotlin: coroutines run sequentially in the model; extension functions resolve by name.
- Not covered: Swift, Scala, Elixir.

So "no exploitable path" means "no input reaches the modelled forbidden zone, along every path BEL explored,
under the model and the assumptions listed with the proof". It is a stronger statement than
"no pattern matched" and a weaker one than a full formal verification of the program.

---

## Background and references

BEL is built on published work:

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
