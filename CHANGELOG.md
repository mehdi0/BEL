# Changelog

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
