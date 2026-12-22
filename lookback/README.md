# Look-back: what did my AI agent do?

Claude Code keeps a record of every session on your machine. This reads it
and counts the actions that reached past the conversation: deletes, pushes,
sends, infrastructure changes, other machines, credentials files, installs.

```sh
git clone --depth 1 https://github.com/High-ArchyTech-Solutions/archytan-lite-community.git
node archytan-lite-community/lookback/cli.mjs
```

It needs Node 20.12 or newer and nothing else. It opens no network
connection and has no dependencies. Add `--days 90` or `--all` for a longer
look, `--html report.html` for a page you can hand to someone, or `--json`.

You can also try it on one session, or on sample data, in the browser at
[high-archy.tech/lookback](https://high-archy.tech/lookback). The file is
read in the tab and isn't uploaded.

## What the numbers mean

- An action is counted when the agent asked for it. Ones that failed or were
  refused are counted and shown separately.
- One action can count under two headings: `terraform destroy` changes
  infrastructure and deletes.
- Commands are read with a small shell reader. Text inside quotes and
  here-documents isn't taken for a command, and clearing `/tmp` isn't counted.
- **It misses things.** A script the agent wrote and ran shows only as the
  script, and so does code passed to an interpreter such as Python. Treat
  the counts as a floor.
- It doesn't know which actions you were asked about. Claude Code has its own
  permission prompts, and this report says nothing about them.
- Examples hide quoted text, credentials, mail addresses, home folders and
  long tokens. File names can still say something about your work, so read a
  report before you share it.

## What to do about it

A session record is a plain file that the agent can write to. It doesn't say
which rule allowed an action or who approved it. [Archytan Lite](../README.md)
is a gate that decides each action before it runs and signs the decision.
[The sample receipts](../examples/sample-receipts) show what that record looks
like, and you can check their signatures yourself.

The gate covers what you route through it. Claude Code's own shell and file
tools don't pass through the MCP gate unless you
[lock the workspace](https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate/tree/main/locked-workspace).
