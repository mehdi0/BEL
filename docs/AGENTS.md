# Coding agents and git

BEL can run while code is being written, by a person or by a coding agent, and report only what the latest change
introduces.

## Check the current change

```bash
bel check . --changed           # files changed since the last commit, untracked files included
bel check . --changed main      # files changed since another reference
bel check . --files src/app.py  # entry points that reach this file
bel check . --changed --json    # JSON output
```

`bel check` analyses the entry points that reach the changed files, so a change in a helper function is checked through
the routes that call it. The report separates:

- **new findings with high confidence**, which return exit code 1;
- **other new findings**, shown as warnings;
- **undecided points** and code that was not analysed.

`--block any` returns exit code 1 on any new finding, `--block never` always returns 0.

## Existing projects

Accept the current findings once, then only new ones are reported:

```bash
bel check . --update-baseline
```

The accepted findings are saved in `.bel/baseline.json`. Keep this file under version control. BEL reports every change to
it, so that a person can review it.

## Claude Code

```bash
bel agent install claude-code
```

This adds two entries to the project:

- a hook in `.claude/settings.json`, which runs BEL at the end of a turn on the files the agent changed. A new
  finding with high confidence is sent back to the agent once;
- an MCP server in `.mcp.json`, which lets the agent run a check during its work.

## opencode

```bash
bel agent install opencode         # add --v1 for the configuration layout of opencode 1
```

This adds the MCP server to `opencode.json`. To have the agent run it, add an instruction to `AGENTS.md`, for example:
"Run bel_check before finishing a task that changes code."

## pre-commit

```bash
bel agent install pre-commit
```

This installs a git hook that runs `bel check --changed` before each commit. An existing hook is not modified: BEL prints
the line to add.

## Other agents

`bel mcp PATH` starts an MCP server on standard input and output. The server analyses only files inside `PATH`.

## Notes

- Existing configuration files are extended, not replaced. A file that is not plain JSON is left unchanged, and BEL prints
  the section to add.
- The analysis runs on the local machine. When an agent receives a finding, its text, including the vulnerable line, becomes
  part of the conversation with the model the agent uses.
- A result with no findings covers the classes of weakness BEL knows. It does not replace a security review.
- Use inside a company requires a [commercial licence](../COMMERCIAL.md).
