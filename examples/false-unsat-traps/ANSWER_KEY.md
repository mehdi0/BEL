# Anti false-UNSAT suite: answer key

A formal tool earns trust through its UNSAT answers. One wrong "no exploitable path" costs more than
any missing feature, so this folder collects code that is **easy to prove safe by mistake**. Each `T` case
is vulnerable; each `S` case is its safe twin and must stay UNSAT. The suite runs in `tests/run_tests.py`
on every change.

BEL 1.2 answered UNSAT (or found nothing) on every `T` case below. BEL 1.3.1 finds all of them and keeps
every `S` case UNSAT. T13 to T19 were added after an independent review of the 1.3.0 engine, T20 after the OWASP Benchmark run.

| Case | File:line | Weakness | Why it is easy to miss | What BEL 1.3 does |
|---|---|---|---|---|
| T1 | traps.py:31 | CWE-78 | a deny-list of `; \| & \`` leaves `$(...)`, `(`, `<` and new lines | the shell forbidden zone covers every metacharacter of the unquoted context, and strings range over all characters |
| S1 | traps.py:39 | safe | `shlex.quote` | the contract of `shlex.quote` (a complete quoted word) |
| T2 | traps.py:47 | CWE-89 | a quote-escaping function used where the value is a number: there is no quote to break out of | SQL context from the constant text before the value: outside quotes any character beyond letters, digits, `_` and `.` is an injection |
| S2 | traps.py:55 | safe | the same escaping inside quotes | the escape contract matches the quoted context |
| T3 | traps.py:63 | CWE-79 | HTML escaping inside an unquoted attribute: a space starts a new attribute | HTML context: unquoted attribute |
| S3 | traps.py:70 | safe | the same escaping inside a quoted attribute | |
| T4 | traps.py:77 | CWE-79 | HTML escaping does not stop `javascript:` in `href` | HTML context: URL attribute |
| T5 | traps.py:84 | CWE-78 | an HTML escaper used before a shell | a sanitizer's contract applies only to the sink kinds it is listed for (reported with medium confidence) |
| T6 | traps.py:93 | CWE-78 | the taint goes through a method BEL does not model (`str.removeprefix`) | the result of a method keeps the receiver's taint in every language |
| T7 | traps.py:103 | CWE-22 | a `..` check does not stop an absolute path | when the input is the start of the path, an absolute path is in the forbidden zone (unless the code checks a base prefix) |
| S7 | traps.py:111 | safe | `secure_filename` | the file-name contract (one path component) |
| T8 | traps.py:124 | CWE-78 | the tainted command is built at iteration 10 and run at iteration 20, beyond the 8 unrolled iterations | taint fixpoint over the generic loop iteration |
| S8 | traps.py:140 | safe | the same loop with `shlex.quote` | value-set invariant: the string is its entry value or one of the values assigned in the body |
| T9 | traps.py:157 | CWE-78 | a list filled by `append` beyond the unrolled iterations | lists are generalised in the generic iteration; `append` and the other mutating methods carry the taint into the container |
| T10 | traps.c:13 | CWE-190 | `n * 4` overflows a C `int`; the solver's integers are mathematical | signed overflow of attacker-dependent `+ - *` is a finding, and the path continues only without it (undefined behaviour) |
| S10 | traps.c:22 | safe | `n` bounded before the multiplication | |
| T11 | traps.c:31 | CWE-190 | `count + 1` at `INT_MAX` | |
| T18 | traps.c:40 | CWE-787 | a length checked only from above: `memcpy` takes a `size_t`, so `len = -1` copies 2^64-1 bytes | C machine integers: arguments are converted to the parameter type (`size_t`) |
| S18 | traps.c:49 | safe | the length checked from both sides | |
| T19 | traps.c:58 | CWE-787 | `unsigned` `off + len` wraps to 0 and passes `> 64`; with mathematical integers it never wraps | unsigned arithmetic is modular (witness `off = 4294967231`, `len = 65`; BEL 1.2 reported this with an impossible negative `off`) |
| S19 | traps.c:66 | safe | `idx < sizeof(buf)` with a signed `idx`: C converts `-1` to `size_t`, so the check holds | comparisons follow the usual arithmetic conversions (BEL 1.2 reported a false positive here) |
| T20 | TrapsController.java:27 | CWE-22 | `"ABC".charAt(2)` is `'C'`, and `case 'C': case 'D':` falls through into the code of `'D'` | `switch` fall-through in C, C++, Java, C#, PHP and JavaScript (a group without `break` runs into the next one). Found by the OWASP Benchmark run: once constants fold, the old lowering gave a false UNSAT "proven on the model alone" |
| S20 | TrapsController.java:47 | safe | the constant selects the branch that uses a constant | constant strings fold (`charAt` on a literal) |
| T12 | traps_controller.rb:8 | CWE-78 | in Ruby `^` and `$` are LINE anchors: `"x\n;reboot"` passes `/^[a-z0-9.-]+$/` | regular expressions are translated with each language's anchor semantics (witness: a new line) |
| S12 | traps_controller.rb:14 | safe | `\A` and `\z` anchor the whole string | |
| S13 | traps.py:166 | safe | an SQL escaper, then `html.escape`, inside SQL quotes (the pattern of DVWA's stored-XSS page) | outside its own sink kind a sanitizer still adds no character beyond its escape sequences, so the SQL escaper's guarantee survives |
| T13 | traps.py:178 | CWE-89 | a project function named like a sanitizer (`escape_sql`) that does nothing useful | a function defined in the project is analysed for what it does; its name is never trusted |
| S14 | traps.py:193 | safe | a project function (`escape_shell`) that really rejects every metacharacter, in a loop over a 15-character string | loops with a known constant trip count (up to 64) are unrolled completely |
| T14 | traps.py:207 | CWE-78 | the attacker's value enters at iteration 10 and moves through five variables before reaching the sink at iteration 20 | the taint of the generic iteration is a true least fixpoint (at most one round per loop variable); a 3-round limit missed it |
| T15 | traps.py:224 | CWE-22 | `os.path.join(base, name)` returns `name` alone when it is absolute: a `..` check does not help | path builders are modelled with that rule (`os.path.join`, `pathlib`, `Path.Combine`, `path.resolve`...) and the forbidden zone follows both branches |
| S15 | traps.py:234 | safe | the same join with an allowlisted name | |
| T16 | traps.py:245 | CWE-78, second order | the content of a file chosen by the user goes to a shell; whoever can write that file controls the command | data read back from files, databases and command output stays tainted as second order: reported apart (`--show-all`), never "no exploitable path" |
| T17 | traps.py:253 | CWE-22 | `basename("..")` is `".."`: `rmtree(base + "/" + basename(x))` deletes the parent folder | `basename` has the verified contract "component" (no separator, but it can be `..`), and folder operations treat a final `..` as a traversal |

Two more false UNSATs were found in the older examples while building this suite and are now part of the
regression tests: `examples/safe_server.c` (the deny-list of `ping`, fixed in the example) and
`examples/node-api/src/server.ts:46` (a page fetched from an attacker-chosen URL sent back as HTML).

Add a case here every time a false UNSAT is found.
