# Changelog

## 1.4.0

Architecture view, newer classes of attack, attack vector for each finding, and integration with coding agents and git. This
version also corrects results that earlier versions reported as proven and were not. **Updating from 1.3.1 is recommended.**

### Web app

- New flow: open a folder, review the architecture, start the scan, open the results.
- **Architecture:** components, entry points and external systems found in the code, in an isometric view. A component opens to
  show its functions and calls. During a scan, findings appear on the components as they are confirmed.
- **Entry points:** the list of every entry point, with a filter on the access check BEL sees. Also `bel analyze --entry-points`.
- **Results:** the 3D map and the flow of the selected finding are in the same window. Details open as a dialog; the arrow
  keys move to the previous and next finding.
- **Word export:** optional diagram of the vulnerable flow. The export also works in the binaries, where it failed with
  `FileNotFoundError: default-header.xml`.

### Detection

- New classes: LDAP and XPath injection, argument injection (CWE-88), control of environment variables (CWE-454), expression
  language and JNDI, class or function chosen by the client, file upload, headers in e-mail messages, insecure cookies, trust
  boundary violations, unsafe model files, output of language models and tool input in sensitive operations, client data in
  system prompts, data extracted from archives.
- A program chosen by the client is reported as command injection also when no shell is involved.
- **Second-order paths** no longer need an input in the request that reads the data. BEL looks for the entry points that write
  the same table and columns, or the same folder.
- **Attack vector** for each finding: how the attacker enters, whether a login is needed, what the attack gives, a suggested
  CVSS 3.1 score, and references to CAPEC, MITRE ATT&CK and OWASP Top 10 2025. SARIF includes the severity.
- C and C++: `INT_MIN / -1`, shifts out of range, and the LLP64 data model for Windows.

### Corrected proofs

- Values assigned inside an expression, blocks used as values, `switch` and `when` with a declaration, reference and output
  parameters, pointers and iterators, closures and scope functions are now followed in all languages.
- An SQL escape is trusted only for the databases whose quoting rules it follows. `addslashes` with PostgreSQL is an example.
- Arrays of request values, such as `getParameterValues("x")[0]`, are followed as text.
- Every argument of `printf` and `format` is checked, not only the first.
- A value calculated from an assumed value keeps the assumption.
- A construct BEL does not support gives a value of unknown origin, which is never part of a proof.

### Coding agents and git

- `bel check --changed` analyses the entry points that reach the changed files and reports new findings only.
- `bel agent install claude-code | opencode | pre-commit`, and an MCP server (`bel mcp`). See [docs/AGENTS.md](docs/AGENTS.md).

### Reliability

- The analysis runs in a separate process, which is stopped and started again when the solver does not answer, crashes or uses
  too much memory. The entry point involved is listed as not finished.
- Memory limit for the solver (`--max-memory`, default 512 MB).

### Proof levels

- `--strict` accepts proofs that depend on library behaviour tested against the real functions. `--strict proof` does not.

### Documentation and tests

- The README is shorter. Details are in `docs/`: how BEL works, coding agents, OWASP Benchmark, development.
- `benchmarks/owasp_benchmark.py` can continue an interrupted run and update the documentation.
- 596 small vulnerable programs in 11 languages, 81 points for the newer classes of attack, and 11 more cases in the anti
  false-UNSAT suite.

## 1.3.1: after an independent review

An independent review of the 1.3.0 engine, and a first run of the OWASP Benchmark, found more ways an UNSAT
could be wrong. This release closes them; it changes no command-line option except the new `--strict`, and adds
`bel verify-contracts`.

- **Guaranteed fixpoints.** The taint of the generic loop iteration is a least fixpoint (at most one round per loop
  variable; a 3-round limit could miss taint moving through several variables), and Houdini runs until it converges
  (without convergence no invariant is used, never an unchecked one).
- **Names are not trusted.** A function defined in the analysed project with a sanitizer's name is analysed for
  what it does.
- **Machine integers in C / C++.** Types from the parsers, integer promotion and usual arithmetic conversions,
  modular unsigned arithmetic, `size_t` conversions (`memcpy(buf, src, -1)`), signed / unsigned comparisons,
  truncating signed division; signed overflow stays a finding. Encoded with modular arithmetic on Z3 integers:
  the semantics of bit-vectors without mixing theories with string lengths.
- **Second-order data.** Data read back from files, databases and command output selected with the attacker's
  input stays tainted with a second-order label: reported apart, never counted as "no exploitable path".
- **Verdict tiers and `--strict`.** Every assumption has a kind; a point is "proven on the model alone" or
  "proven under listed assumptions", and `--strict` reports the second kind as undecided.
- **Contracts verified against the real functions.** `bel verify-contracts` runs the sanitizers in Python,
  Node.js, PHP, Ruby and Go on 1 500 hostile strings and checks each contract semantically (43 of 43 pass,
  `specs/verified_contracts.json`). It found two wrong contracts: `basename` can return `..` (new *component*
  contract) and `escapeshellcmd` leaves paired quotes (its contract is "no active metacharacter").
- **Paths.** Path builders are modelled exactly (`os.path.join` drops the base for an absolute part), a final `..`
  is a traversal for folder operations (`rmtree`, `listdir`...), and the path platform is explicit (POSIX by
  default).
- **Independent benchmark.** `benchmarks/owasp_benchmark.py` scores BEL on the OWASP Benchmark for Java; the
  first run exposed path explosion in servlet loops (now merged into the generic loop state), a quadratic
  variable walk, missing Java weak-crypto, weak-hash and weak-random rules, `charAt` on constants, list
  `get` / `remove` by index, fully qualified sanitizer names and methods of inner classes.
- **`switch` fall-through** in C, C++, Java, C#, PHP and JavaScript: `case 'C': case 'D':` shares the code of
  `'D'`. The old lowering gave the first label an empty body: with a constant selector it produced a false UNSAT
  "proven on the model alone" (found by the OWASP Benchmark run, now trap T20).
- **Solver.** The disjunctive split of an undecided forbidden zone is a full disjunctive normal form (up to 64
  cases).

## 1.3.0: trustworthy UNSAT

A formal tool earns trust through its "no exploitable path" answers, so this release adds no new checks for
their own sake: it closes the ways an UNSAT could be wrong, and says what each proof assumes.

### Soundness

- **Context-aware forbidden zones** for SQL (inside quotes or in a numeric / identifier position), HTML (text,
  quoted or unquoted attribute, URL attribute, `<script>`), shell (unquoted, single or double quotes) and paths
  (`..` segments, absolute paths). Before, each sink kind was checked for a single character (`'`, `<`, `;`, `../`).
- **Sanitizers are contracts, not taint erasers.** The output of a sanitizer stays attacker data; what the
  sanitizer guarantees (escape, literal, digits, file name, normalised path) is a constraint, applied only at sinks
  of the kinds it is listed for. An escaping function in the wrong context, or an HTML escaper in front of a
  shell, is now a finding. At sinks of other kinds a sanitizer still adds no character beyond its own escape
  sequences, so an SQL escaper followed by `htmlspecialchars` keeps its protection.
- **Full string domain in proofs.** Strings range over every character (new lines, control characters, Unicode);
  the printable-ASCII restriction now applies only to the search for a readable witness.
- **Taint preservation.** Results of unmodelled methods keep the receiver's taint in every language; values that
  the engine cannot represent keep their taint; methods that store their argument (`append`, `push`, `add`,
  `put`...) taint the container; identity wrappers (`html_safe`, `Markup`, `Html.Raw`...) pass values through.
- **Loops.** The generic iteration generalises lists and buffers, computes which variables carry attacker data by
  a fixpoint, keeps a value-set invariant for strings, and the code after a loop is also analysed from the generic
  state (an exit after any number of iterations).
- **Integers.** C / C++: signed overflow of attacker-dependent `+ - *` is a finding (CWE-190) and stops the path.
- **Regular expressions** keep each language's anchors: Ruby `^ $` are line anchors (bypassed by a new line),
  `\A \z` are not; Python `fullmatch`, `match`, `search` and `$`; JavaScript `^ $` and the `m` flag.
- **Case splitting.** When Z3 answers `unknown` on a disjunctive forbidden zone, each case is decided separately
  (one proof file per case).

### Honesty of results

- **Assumption ledger.** Every UNSAT lists the modelling assumptions it depends on (sanitizer contracts,
  unmodelled calls, data read from files or databases, loops not generalised, integer semantics), in the text and
  JSON reports, the finding export and the web app. The text report ends with the model of the run and a summary.
- **Terminology.** `SAFE (proven)` is now `NO EXPLOITABLE PATH FOUND (proven for the modelled properties, ...,
  under the stated assumptions)`; "minimal conditions" are now "reduced conditions" (irredundant, not minimum).

### Tests

- New **anti false-UNSAT suite** (`examples/false-unsat-traps`): 12 vulnerabilities written to be wrongly proven
  safe, and their safe twins. Version 1.2 proved all 12 safe.
- Two false UNSATs found in the older examples: the deny-list in `examples/safe_server.c` (the example is now
  really safe) and `examples/node-api/src/server.ts:46` (a fetched page sent back as HTML, now expected).
- Real projects: on DVWA the "medium" SQL injections (escaped but unquoted), missed by 1.2, are found; RailsGoat,
  spring-petclinic, spring-petclinic-kotlin, eShopOnWeb and realworld-axum-sqlx give the same results as 1.2.
- The regression suite runs about twice as fast (the string domain no longer needs a regular-expression
  constraint on every variable).

## 1.2.0

First public release: 12 languages (C, C++, Python, TypeScript/JavaScript, Java, Kotlin, C#, PHP, Go, Ruby,
Rust), SARIF output, Homebrew tap, binaries for Linux, macOS and Windows.
