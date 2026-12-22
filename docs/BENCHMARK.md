# OWASP Benchmark

The [OWASP Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava) is a suite of 2,740 test cases written
by a team unrelated to BEL. Each case is a small servlet with a known answer: vulnerable, or safe but similar to a
vulnerable one. It measures two things at the same time: how many vulnerabilities a tool detects, and how many safe cases it
reports by mistake.

The score of a category is the detection rate minus the false positive rate:

| Score | Meaning |
|---|---|
| 1 | every vulnerability detected, no false positives |
| 0 | equivalent to a random choice |
| below 0 | worse than a random choice |

## Results

<!-- benchmark -->
BEL 1.3.2, all 2,740 cases, 10 seconds per entry point.

| Category | Cases | Detected | False positives | Score |
|---|---|---|---|---|
| Command injection | 251 | 21% | 1% | +0.20 |
| Cross-site scripting | 455 | 73% | 7% | +0.67 |
| Insecure cookie | 67 | 0% | 0% | +0.00 |
| LDAP injection | 59 | 0% | 0% | +0.00 |
| Path traversal | 268 | 39% | 7% | +0.32 |
| SQL injection | 504 | 71% | 8% | +0.63 |
| Trust boundary | 126 | 0% | 0% | +0.00 |
| Weak encryption | 246 | 92% | 0% | +0.92 |
| Weak hashing | 236 | 61% | 0% | +0.61 |
| Weak randomness | 493 | 94% | 0% | +0.94 |
| XPath injection | 35 | 0% | 0% | +0.00 |
| **Average** | | | | **+0.39** |

- Correct reports: 855. False reports: 43. Precision: 95.2%.
<!-- /benchmark -->

## Reading the results

- **Each case is analysed alone.** The helper classes of the Benchmark are not included, so a value that passes through one
  of them becomes an assumption and the case is not reported. Including them (`--helpers`) is closer to the real
  application and takes several times longer.
- **Command injection.** The Benchmark counts as command injection any input that reaches a started program. BEL uses
  CWE-78 when a shell reads the input or when the input chooses the program, CWE-88 for arguments and CWE-454 for
  environment variables. The cases reported with the last two classes do not count in this score.
- **Trust boundary.** BEL reports these cases as notes, visible with `--show-all`, because the weakness alone
  gives nothing to an attacker. They count in the second average, not in the table.
- **A case that is not reported is not a proof.** BEL lists the assumption that the result depends on, and `--strict` reports the
  point as undecided.
- The Benchmark covers Java servlets only. It says nothing about the other languages.

## Running the benchmark

The benchmark is useful to check these results, to measure the effect of a change in the rules, or to compare BEL with
another tool on the same cases. It needs a clone of both repositories and the [installation from
source](../README.md#install).

```bash
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git

# a random sample of 30 cases per category
python3 benchmarks/owasp_benchmark.py BenchmarkJava --sample 30

# all cases
python3 benchmarks/owasp_benchmark.py BenchmarkJava --resume run.jsonl --json result.json
```

The full run takes one to two hours on a computer with 2 cores and less with more cores. With `--resume`, a run that was interrupted
continues from the last case when the same command is run again.

| Option | Meaning |
|---|---|
| `--workers N` | cases analysed at the same time (default: number of cores) |
| `--timeout S` | seconds per entry point (default 10) |
| `--helpers` | include the helper classes of the Benchmark |
| `--json FILE` | save the result of each case and the scores |

To measure your own rules, edit `specs/default.json` in the clone and run the same sample before and after the change: the
sample is always the same.
