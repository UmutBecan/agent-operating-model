# FAQ and known limitations

## Frequently asked

**Does this work on Windows?** The scripts and hook are plain Python 3 (standard library only). The test suite was run on Windows 11 with Python 3.12 and passes (`python -m unittest discover -s tests`). CI runs the same tests on Linux, Windows and macOS. Use `python` or `python3`, whichever your system has.

**How do I wire the hook into Claude Code?** See `docs/hook-setup.md`. Check the hook settings format against your Claude Code version; it changes.

**Is the hook a sandbox?** No. It is one layer that blocks, asks or allows by command tier and fails closed. Pair it with OS permissions.

**Which license?** Documents and templates: CC BY 4.0 (attribution required, see ATTRIBUTION.md). Software and configuration in `scripts/`, `hooks/`, `policy/`, `tools/`, `tests/`, `adapters/`, `examples/`, `.claude-plugin/`, `.github/workflows/`: MIT, except the Markdown files in them (see LICENSE-CODE). No third-party code is included; related projects are described, not copied, in `docs/prior-art.md`.

**Can I use this with agents other than Claude Code?** The templates are plain Markdown and work with any agent that reads an instruction file. The hook is built for Claude Code. Adapters for Codex, Gemini, Cursor, Copilot, Windsurf and OpenCode are in [docs/adapters.md](docs/adapters.md); their field names come from public documentation and have not been run in each shell.

**Do I need all the templates?** No. Start with `CLAUDE.md`, the decision register and the approval gates.

## Known limitations

- One-person system today; team use needs ownership and access rules not defined here.
- The hook now also judges shell wrappers (`bash -c`), Windows commands and Write/Edit paths, and logs every decision (tiers 1 to 3, and tier 0 in [observe mode](docs/observe-mode.md)) when `AUDIT_LOG` is set (see `docs/hook-failure-modes.md`). It still matches patterns; it cannot understand every shell construct, so obfuscated commands may need extra policy lines. Add a test for each bypass you find.
- The hook judges Bash, PowerShell, Write/Edit/MultiEdit/NotebookEdit, Read/Grep/NotebookRead and MCP tools (when the matcher routes them to it). An MCP tool is judged by its name and by its path-like inputs; what the server does with other inputs (a SQL statement, an API call, a message text) is not inspected, so a tool that is not read-only asks by default. A read-only name is the server's claim, not a guarantee. `Grep` over a directory asks when a secret file lies below it, even one ripgrep would skip because it is gitignored (the hook does not read `.gitignore`); a directory over 20 000 entries or 1 s to walk asks. The tools the policy names that schedule work, start remote work, send messages or publish (`CronCreate`, `ScheduleWakeup`, `RemoteTrigger`, `SendMessage`, `CodeHost`, `Artifact`, ...) ask by name; the content of a message or prompt is shown to you, not judged, and the tiers are in the policy's `tools` section (see [policy/README.md](policy/README.md)). Other tools (WebFetch, Task, ...) are not judged (see `docs/skill-and-mcp-intake-checklist.md`).
- The audit chain detects an edited or removed entry, but someone who can rewrite the whole file can also recompute every hash. `python scripts/audit_chain.py head LOG` prints an anchor; keep it where the agent cannot write (a ticket, another repository) and check later with `verify LOG --anchor N:HASH`. Entries written after the last anchor are not covered by it. The pending buffer (`LOG.pending.jsonl`, used when the lock times out) is not part of the chain until it is drained: an agent that can write it can add or delete buffered tier-1 lines.
- Only English templates today. A Turkish translation is planned (see `docs/translation-plan.md`).
- CI runs the tests and the corpus replay on Linux, Windows and macOS with Python 3.10, 3.12 and 3.13 (`.github/workflows/tests.yml`).
- Templates describe habits; they cannot make an agent follow them.
