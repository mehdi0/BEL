# Anti false-UNSAT suite: answer key

A formal tool earns trust through its UNSAT answers. One wrong "no exploitable path" costs more than
any missing feature, so this folder collects code that is **easy to prove safe by mistake**. Each `T` case
is vulnerable; each `S` case is its safe twin and must stay UNSAT. The suite runs in `tests/run_tests.py`
on every change.

BEL 1.2 answered UNSAT (or found nothing) on every `T` case below. BEL 1.3 finds all of them and keeps
every `S` case UNSAT.

| Case | File:line | Weakness | Why it is easy to miss | What BEL 1.3 does |
|---|---|---|---|---|
| T1 | traps.py:29 | CWE-78 | a deny-list of `; \| & \`` leaves `$(...)`, `(`, `<` and new lines | the shell forbidden zone covers every metacharacter of the unquoted context, and strings range over all characters |
| S1 | traps.py:37 | safe | `shlex.quote` | the contract of `shlex.quote` (a complete quoted word) |
| T2 | traps.py:45 | CWE-89 | a quote-escaping function used where the value is a number: there is no quote to break out of | SQL context from the constant text before the value: outside quotes any character beyond letters, digits, `_` and `.` is an injection |
| S2 | traps.py:53 | safe | the same escaping inside quotes | the escape contract matches the quoted context |
| T3 | traps.py:61 | CWE-79 | HTML escaping inside an unquoted attribute: a space starts a new attribute | HTML context: unquoted attribute |
| S3 | traps.py:68 | safe | the same escaping inside a quoted attribute | |
| T4 | traps.py:75 | CWE-79 | HTML escaping does not stop `javascript:` in `href` | HTML context: URL attribute |
| T5 | traps.py:82 | CWE-78 | an HTML escaper used before a shell | a sanitizer's contract applies only to the sink kinds it is listed for (reported with medium confidence) |
| T6 | traps.py:91 | CWE-78 | the taint goes through a method BEL does not model (`str.removeprefix`) | the result of a method keeps the receiver's taint in every language |
| T7 | traps.py:101 | CWE-22 | a `..` check does not stop an absolute path | when the input is the start of the path, an absolute path is in the forbidden zone (unless the code checks a base prefix) |
| S7 | traps.py:109 | safe | `secure_filename` | the file-name contract (one path component) |
| T8 | traps.py:122 | CWE-78 | the tainted command is built at iteration 10 and run at iteration 20, beyond the 8 unrolled iterations | taint fixpoint over the generic loop iteration |
| S8 | traps.py:138 | safe | the same loop with `shlex.quote` | value-set invariant: the string is its entry value or one of the values assigned in the body |
| T9 | traps.py:155 | CWE-78 | a list filled by `append` beyond the unrolled iterations | lists are generalised in the generic iteration; `append` and the other mutating methods carry the taint into the container |
| T10 | traps.c:13 | CWE-190 | `n * 4` overflows a C `int`; the solver's integers are mathematical | signed overflow of attacker-dependent `+ - *` is a finding, and the path continues only without it (undefined behaviour) |
| S10 | traps.c:22 | safe | `n` bounded before the multiplication | |
| T11 | traps.c:31 | CWE-190 | `count + 1` at `INT_MAX` | |
| T12 | traps_controller.rb:8 | CWE-78 | in Ruby `^` and `$` are LINE anchors: `"x\n;reboot"` passes `/^[a-z0-9.-]+$/` | regular expressions are translated with each language's anchor semantics (witness: a new line) |
| S12 | traps_controller.rb:14 | safe | `\A` and `\z` anchor the whole string | |
| S13 | traps.py:164 | safe | an SQL escaper, then `html.escape`, inside SQL quotes (the pattern of DVWA's stored-XSS page) | outside its own sink kind a sanitizer still adds no character beyond its escape sequences, so the SQL escaper's guarantee survives |

Two more false UNSATs were found in the older examples while building this suite and are now part of the
regression tests: `examples/safe_server.c` (the deny-list of `ping`, fixed in the example) and
`examples/node-api/src/server.ts:46` (a page fetched from an attacker-chosen URL sent back as HTML).

Add a case here every time a false UNSAT is found.
