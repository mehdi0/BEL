# Contributing

Thank you for helping. Bug reports, false positives, false negatives and new language frontends are all welcome.

## Before you open a pull request

- For a **false positive or a missed vulnerability**, open an issue with the smallest piece of code that
  shows it, the command you ran and the output. If you can, add the case to `tests/forms` or `tests/attacks`
  (see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)).
- Run the regression tests: `python3 tests/run_tests.py`. They must still pass.
- Keep the engine deterministic: no network calls and no AI during the analysis.

## Contributor licence agreement

BEL is free for non-commercial use and sold under a commercial licence for everything else. To keep that
possible, every contribution needs this agreement. By opening a pull request you confirm that:

1. you wrote the contribution, or you have the right to submit it;
2. you give Mehdi Tazi, the author of BEL, a perpetual, worldwide, non-exclusive, royalty-free, irrevocable licence to use,
   copy, modify, sublicense and distribute your contribution, under any licence, including commercial ones;
3. you keep the copyright of your contribution and can use it as you like;
4. your contribution is provided "as is", without warranties.

Add this line to the description of your first pull request:

> I agree to the contributor licence agreement in CONTRIBUTING.md.
