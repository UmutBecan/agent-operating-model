# Hook failure modes and how this hook handles them

A hook is only a control if it fails safely. These are the failure patterns that show up repeatedly in public agent-tool issue trackers (measured 2026-10-28, see the gap analysis) and what this example does about each.

| Failure mode | What goes wrong | What this hook does | Test |
|---|---|---|---|
| Hook crashes or its input is malformed | The action may proceed as if no hook existed | Every error exits 2 (block) | `test_bad_input_fails_closed` |
| Policy file missing or invalid | Silent allow | Exit 2 | `test_missing_policy_fails_closed` |
| Wrapped commands (`bash -c "..."`, `sudo`, `powershell -Command`) | The outer command looks harmless | The inner command is judged, up to four levels; `-lc`-style flags, `eval`, `xargs`, `find -exec`, `$(...)` bodies and here-documents are unwrapped | `Wrappers` in `test_hook_extra.py`, `tests/test_bypass_corpus.py` |
| Chained commands, including a single `&` (cmd) | Only the first command is checked | Highest tier of all parts wins; `2>&1` is not a separator | `Wrappers` |
| Windows commands and backslash paths | Unix-only rules miss `Remove-Item -Recurse -Force`, `rd /s`, `type .env` | Windows patterns in `policy/command-tiers.json`; paths normalised to `/`; PowerShell aliases and abbreviated parameters (`ri x -r -fo`) are recognised | `WindowsCommands`, `FileWrites`, corpus category `powershell` |
| File edits bypass a Bash-only hook | `Write`/`Edit` can change `.env` or CI files directly | `protected_paths` (ask) and `blocked_paths` (block) for Write/Edit/MultiEdit/NotebookEdit | `FileWrites` |
| Nothing records what was decided | No evidence after an incident | Tier 1, 2 and 3 decisions go to the hash-chained log when `AUDIT_LOG` is set | `AuditOfEveryDecision` |
| The hook is configured but not in front of the calls (hooks disabled, plugin off, wrong matcher, missing script, broken interpreter) | A hook that does not run is a non-blocking error: the call runs, and nothing says so | `python tools/doctor.py` sends test calls through the registered hook and reads the settings layers | `tests/test_doctor.py` |
| The agent edits its own rules | The gate is removed by the thing it gates | `policy/command-tiers.json`, `hooks/policy.json` and `CLAUDE.md` are protected paths (ask) | `FileWrites`, `test_new_policy_protects_itself` |
| Evasion: variables, quoting, absolute paths, newlines, decoded payloads | A regex per segment misses `X=rm; $X -rf y`, `"rm" -rf`, `/bin/rm -r -f`, a newline-chained command | Tokenizer, variable resolution, `rm`/`Remove-Item` flag parsing, unresolved names and uninspectable shells are tier 2 or higher | 229-case corpus, `python tools/replay_corpus.py` |
| Policy file invalid or incomplete | A typo silently weakens a rule | Strict schema: unknown schema, duplicate id, missing rationale, bad regex or missing check exits 2. Since 0.6.0 also: duplicate JSON keys, unknown keys (typos), missing required keys, wrong types, empty or control-character patterns, catch-all allow rules, a default tier or check tier below its floor, a policy with no tier 3 rule or no blocked path rule, a malformed `structure`, oversized or non-regular files. The message names the file and the JSON path | `StrictLoading` in `tests/test_policy_file.py`, `tests/test_strict_policy.py`, `python tools/lint_policy.py` |

| Parallel hooks write the audit log at the same time | Two entries chain onto one predecessor (`verify` reports BROKEN with no tampering); a half-written line crashes readers | `append` and `verify` hold an exclusive lock on the sidecar `LOG.lock` file; a damaged tail is refused, not chained onto; `verify` reports the line instead of crashing | `tests/test_audit_chain_concurrency.py`, `tests/test_audit_chain_verify_race.py` |
| A command makes the analysis slow or huge | 70 nested `$(` took 31 s, longer than the 30 s hook timeout, and Claude Code lets a call through when a hook times out | Three layers: the rules avoid quadratic regexes and a command over 100000 characters asks (`C-analysis-limit`); an in-process watchdog ends the hook with exit 2 after `AOM_HOOK_BUDGET_S` seconds (default 10, clamped to 1-25; 0 turns it off); and the plugin launcher runs the hook under GNU `timeout` (`AOM_LAUNCHER_TIMEOUT_S`, default 25) where it exists. Limit: one regex call cannot be interrupted from inside the process, and macOS has no `timeout` unless coreutils is installed, so there the first two layers apply | `AnalysisLimits`, `LauncherTimeout` in `tests/test_hardening_batch1.py` |
| A secret appears in a command line | The block or ask message and the hash-chained log keep the value; a hash chain makes a leaked secret permanent | `redact()` masks provider tokens, private keys, `password=`, `--token x` and URL passwords before the message is built and before the log entry is cut | `Redaction` in `tests/test_hardening_batch1.py` |
| An innocent command with a poisoned variable | `LD_PRELOAD=x ls`, `BASH_ENV=...`, `NODE_OPTIONS=...`, `GIT_EXTERNAL_DIFF=...` ran at tier 0 | Loader and startup variables block (`C-env-assignment`), path and editor variables ask (`C-env-assignment-ask`), ordinary ones (`CI=1`, `FOO=bar`) stay free | `EnvironmentPrefixes` |

## Not covered (known limits)
- A child agent is a separate process. The hook blocks the command lines that start `claude` with the hook switched off (`--bare`, `--safe-mode`, a `--settings` that can disable hooks, a reduced `--setting-sources`, `CLAUDE_CODE_SIMPLE`/`CLAUDE_CODE_SAFE_MODE`) and any listed agent with its approvals off, in many spellings (path, `.exe`/`.cmd`/`.ps1`, `npx`/`pnpm dlx`/`uvx`, `node cli.js`, `sudo`/`env`/`timeout`/`xargs`/`find -exec`/`sh -c`). It cannot see a renamed binary, a script written and run later, cron or `schtasks`, or what runs inside a container, WSL or an SSH session; those stay at ask. Other agent CLIs (codex, gemini, aider ...) never run this hook, so a plain launch asks.
- Obfuscated commands (encoded payloads, variables built at runtime, `read`, loops, aliases and functions defined in earlier calls) are not understood; they are tier 2 (ask) when the hook can see that it cannot tell, which is the fail-closed default, not a guarantee. The hook resolves only literal assignments in the same command line.
- The corpus in `tests/corpus/bypass_cases.jsonl` shows the evasion forms someone thought of. Passing it is not a proof of security.
- The hook cannot see what a script it allows does internally.
- It is not a sandbox. Use OS permissions, a non-admin account and branch protection as well.
- Hook configuration formats change between Claude Code versions; check the current documentation. Matcher to use for the extended hook: `Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit` (verify the tool names in your version).

## Recovering a damaged audit log

A crash in the middle of a write can leave a partial last line. Until it is repaired, `append` refuses and the hook blocks commands (fail closed, by design). Repair by hand; the tool never truncates the log for you, because silent truncation would hide the damage it is meant to show.

1. Stop agents that write to the log.
2. Copy the log file to a backup location.
3. Run `python scripts/audit_chain.py verify LOG`; it prints the first bad line N.
4. Check line N against the backup. If it is only a partial write, remove that line from the log and record the removal in a new entry written by hand in your incident notes.
5. Run `verify` again and expect `OK: chain intact`. Then restart the agents.

If `verify` reports a line in the middle of the log, treat it as tampering, not as a crash, and do not repair it without review.
