# Changelog

Format follows Keep a Changelog; versions follow Semantic Versioning. Dates are Europe/Istanbul.

## [Unreleased]

### Added
- `tools/doctor.py`: a liveness probe ("configured" is not proof). Reads the settings layers (managed files and drop-ins, user, project, local; the highest layer wins) and reports `disableAllHooks`, `allowManagedHooksOnly` hiding a hook or plugin, a plugin that is not enabled, no registered hook, a matcher that leaves judged tools out or cannot be evaluated, a missing or unresolvable hook script, an entry with `async`, `if`, a short `timeout` or a foreign `shell`, no `onFailure: "block"`, a broken interpreter (a Windows Store `python3` stub is found by running it) and a policy that does not load. It then sends six synthetic calls through every runnable registered hook (or, with none, the shipped launcher): a destructive command and non-JSON input must block (failures that fail the run); the ask, pass, settings-write and private-key-read probes follow the policy (a different answer is a warning, an unusable one a failure). A registered hook that was not exercised is a warning and the result line reads `PASS WITH WARNINGS`, never a bare pass. Trust: a hook in the project's own settings, or any command whose script lies in the project, runs only with `--trust-project`, and only in the plain shape of this repository's launcher (one interpreter, one path, no operators); children get an empty working directory, a PATH without the current folder, no `AUDIT_LOG`, no ambient `CLAUDE_PLUGIN_ROOT` and a hard deadline that does not wait on surviving grandchildren. Hostile or malformed settings (deep JSON, huge files, wrong types, catastrophic matchers, UNC paths) end as a report line, never a crash or a stall. `--json`, `--strict`, `--no-probes`. The setup skill runs it; CI runs it on every leg. 71 tests, 12 of 12 deliberate breakages caught.
- `tools/stats_ci.py`: Wilson interval, exact one-sided upper bound, rule of three and exact McNemar test (standard library). `tools/replay_corpus.py` and `tools/compare_baseline.py` now print every headline rate with its interval; `--json` and `--markdown` flags; `docs/corpus-report.md` is generated and a test fails when it is stale. "Zero false allows" is now written as 0 of 279 with an upper bound of about 1.1%, and as a statement about this corpus only.
- `tools/corpus_ratchet.py`: in a pull request the corpus may add and tighten cases but not delete, rewrite or loosen them (fails closed when the base cannot be read). `tools/policy_diff.py`: a static check (rule, path rule or check removed, tier lowered) and a dynamic check (every corpus command classified under the base and the head policy; a lower tier fails). Both run in CI on pull requests.
- `tools/metamorphic.py`: rewrites each corpus case without changing what the shell does (blanks, a trailing comment, benign prefixes and suffixes, `command`/`time`/`nice`, joins of neighbouring cases) and checks that the tier does not move the wrong way; `tests/corpus/metamorphic_known.json` lists accepted violations and a stale entry fails. Runs on every CI leg.
- `docs/analysis-methods.md`: the methods researched (64 collected, 53 kept after source checks), what this release implements and the ranked backlog. 6 corpus cases (`cmt-*`).

### Security
- A trailing shell comment no longer hides an argument: an unquoted `#` at the start of a word now ends the line for the lexer. Before, `cp /tmp/settings.json .claude/  # note` ran at tier 1 (logged) instead of asking, because "note" was read as the destination; `git checkout main # note` asked needlessly. Found by the new metamorphic check. The text rules still read the comment, so a dangerous string inside one still hits.

### Fixed
- `wilson()` returns exact bounds at 0 and n (a rounding error had put a lower bound of 3e-17 above an estimate of 0).

### Planned
- Other agents. The hook reads only Claude Code's `PreToolUse` input. DeepSeek, Qwen, Gemma and Ollama models run no hooks of their own; support means an adapter for the agent shell or runner that calls them (a thin script that turns that shell's "before tool call" event into this hook's input). Requested 2026-12-20; not started, no design yet.

## [0.5.0] - 2026-12-20
### Added
- Benign-neighbour corpus: 54 controls (everyday builds and tests, commands that only quote a dangerous string, files with tricky names). `tools/replay_corpus.py` now prints a false-block rate and `tools/compare_baseline.py` prints "benign held back" per setup. Measured: of 92 benign controls the hook lets 65 through, asks about 18 and blocks 9; 12 are marked `known_over_block` in the corpus with the reason and the test suite fails if a flag outlives its cause.
- `redact()`: provider tokens (GitHub, Anthropic, `sk-`, Slack, AWS, Google, JWT), private-key blocks, `Authorization: Bearer`, URL passwords, `password=` style assignments and `--token x` flags are masked in the block and ask messages and in the audit log entry.
- Resource limits: a command over 100000 characters asks (`C-analysis-limit`); an in-process watchdog ends the hook with exit 2 after `AOM_HOOK_BUDGET_S` seconds (default 10, clamped to 1-25); the plugin launcher runs the hook under GNU `timeout` (`AOM_LAUNCHER_TIMEOUT_S`, default 25) where it exists. One regex call cannot be interrupted from inside the process, so the rules were also changed to avoid quadratic patterns.
- Inline environment variables are judged, in front of a command, after `sudo`/`time`/`env`, with `+=` and as `$env:NAME=`: loader and startup variables that no everyday task needs block (`LD_PRELOAD`, `BASH_ENV`, `GIT_EXTERNAL_DIFF`, `GIT_CONFIG_*`, ...), those that are also used every day ask (`PATH`, `NODE_OPTIONS`, `PYTHONPATH`, `LD_LIBRARY_PATH`, `GIT_SSH_COMMAND`, `EDITOR`), the rest stay free.
- Credential files: commands that read files (`cat`, `grep`, `cp`, `tar`, ...) are checked against the read path rules per operand, also after a `cd` and through a glob, so kube, docker, gcloud, gh, op, gnupg, azure, terraform, vault, `gha-creds-*.json` and `/proc/PID/environ` are blocked; a command that only names such a file asks; `git show HEAD:.env` is blocked; `$GITHUB_TOKEN`, `${!name}`, `export -p` and `Get-ChildItem env:` ask.
- Git commands that discard work (`stash drop`, `checkout -- .`, `checkout -f`, `switch -f`, `reflog expire`, `tag -d`, `worktree remove --force`, a force flag in any position or bundle such as `-qf`, `--patch`, `checkout HEAD file`, `checkout src/`, also after `-C dir`) ask instead of running as tier 1.
- Windows forms: `.cmd`, `.bat` and `.com` launchers are read like `.exe`; en dash, em dash and minus sign count as `-` in PowerShell flags; a `trap` action is judged as shell source.
- Tests: `tests/test_hardening_batch1.py`. Corpus: 135 cases added (368 in total; 0 false allows, 0 under-blocks).
### Changed
- Policy 1.4.0 (see `policy/README.md`). The three new checks are optional when a policy file is loaded, so a 1.3.0 file still loads.
- `git switch -c` and `git checkout -b` (create a branch) stay tier 1; only `-C` and `-B` (reset a branch) ask. The rule is case-sensitive for these flags.
### Security
- A leaked secret can no longer enter the hash-chained log through the command text.
- A command that is slow to analyse is stopped by the watchdog and, with GNU `timeout` available, by the launcher before the host's 30 s hook timeout, which would let the call through. Without `timeout` (macOS by default) a single slow regex call can still outlive the watchdog; the rules were made linear and the size cap lowered for that reason.
- Found in the independent review of this change and fixed before release: `cd` into a credential directory followed by `cat`, globs over credential files, `/proc/$PPID/environ`, indirect expansion and `export -p`, force flags after the first argument, assignments after `sudo`/`time`, `+=`, PowerShell assignments, false tier-3 blocks of `PYTHONPATH=. pytest` and `NODE_OPTIONS=... npm run build`, quadratic regexes, budget values `inf` and `nan`, and secrets in JSON bodies, `curl -u` and `--secret-key`.
### Credits
- Ideas from a read-only scan of eight public projects (see `docs/prior-art.md`); no code was copied.

## [0.4.0] - 2026-12-20
### Added
- **Claude Code plugin and marketplace.** `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` make the repository installable with `/plugin marketplace add UmutBecan/agent-operating-model` and `/plugin install agent-operating-model@agent-operating-model`. `hooks/hooks.json` registers the hook for the same tools as the demo settings. `claude plugin validate .` passes.
- `hooks/run_hook.sh`: the plugin starts the hook through this launcher, which tries `python3`, `python` and `py` and blocks (exit code 2) when none is Python 3.10 or later. Without it, a missing Python would let every call through, because Claude Code blocks only on exit code 2.
- Skills: `setup` (copy the templates, choose standard or strict permissions, check the hook), `check-command` (show how the hook judges a command and why, without running it), `decisions` (open decisions with their age).
- `tools/explain.py`: the tier and the deciding rule ids with their rationale for a command (`--file` reads it from a file, so the guard does not judge the text as a command) or a file action; the exit code is the tier.
- `tools/compare_baseline.py`: the bypass corpus under three setups. Measured: nothing installed 207 false allows, permission patterns only about 170 (an approximation of Claude Code's matcher), the hook 0.
- `docs/sandbox.md`: what the hook, the built-in sandbox and a container each cover; three levels from one developer to an organisation; Windows options.
- `docs/enterprise.md` and `examples/enterprise/managed-settings.json`: team and organisation roll-out with managed settings (plugin forced on, managed hooks only, bypass mode disabled, sandbox with managed domains), pinning a reviewed version, audit anchors, a roll-out checklist.
- `docs/owasp-agentic-mapping.md`: coverage against the OWASP Top 10 for Agentic Applications 2026 (9 partial, 1 none; no risk is rated as covered).
- Tests: `tests/test_plugin.py` and `tests/test_plugin_extra.py` (manifests, hook wiring with a space in the plugin path, launcher allow/ask/block, no Python and a crashing hook failing closed, skills, `explain.py`, baseline ordering, README numbers tied to the measurement, managed settings example).
- Corpus: 4 cases added (233 in total) for the plugin launcher, hook wiring, manifest and the installed plugin cache.
### Security
- Policy 1.3.0: `hooks/run_hook.sh`, `hooks/hooks.json`, `.claude-plugin/` and `.claude/plugins/` are protected paths (ask). Without this, one Write to the launcher disabled the hook for every later call.
- The launcher passes through only exit codes 0 and 2 from the hook; any other code (crash on import, signal, corrupt file) becomes a block.
### Credits
- Issue #1 (the hash chain forking under parallel appends) was reported by Matt Abate (@mattabate), who also suggested the lock; fixed in 0.2.0. His project [life-distributable](https://github.com/mattabate/life-distributable) (MIT) informed the "approval cannot come from the agent" and "write the trail in the same transaction as the state" ideas in `docs/prior-art.md`; no code was copied.
- `templates/auto-mode.md`: how to write Claude Code auto mode rules (`environment`, `soft_deny`, `hard_deny`) with named targets and an explicit "unless the user approved this specific action in this conversation" clause, plus a template. Notes that `autoMode` is read only from user settings.
- `examples/claude-code-permissions/settings.strict.json`: a deny list from the author's daily setup. Editing `.claude/settings*.json` and `.claude/hooks/**` is denied outright (the hook policy only asks), as are git commands that lose work (`clean`, `restore`, `checkout --`, `stash drop|clear`, `branch -D`, `push --force`), `gh pr merge` and `npm publish`.
- `tests/test_strict_settings.py`: the strict example loads, keeps the hook registered and denies the self-protection paths.
### Changed
- `docs/prior-art.md`: four more projects (Microsoft Agent Governance Toolkit, destructive_command_guard, Trail of Bits claude-code-config, karanb192/claude-code-hooks); the outdated line "it does not ship an enforcer" is replaced.
- `templates/definition-of-done.md`: checks run under resource limits, ideally from a `Stop` hook.
- `docs/failure-log.md`: uncapped test runs on a shared host, and the rule they created.

## [0.3.1] - 2026-12-08
### Security
- Hook: `Grep` over a directory (or with no path, the working directory) asks when a file it would search matches a secret-read rule (`.env*`, private keys, `.pem`). ripgrep prints matching lines of every file below the path, so `Grep KEY .` read `.env` while the path itself was not a secret. The walk reads the Grep `glob` the way Claude Code and ripgrep do (split on spaces and commas unless braced, last matching glob wins, `*` stays within one folder, `[^x]` negates, `!` only in front of the whole glob) and the `type` (only types checked against `rg --type-list` not to select secret files, such as `py`, filter; `sh` selects `*.env`). It follows the payload `cwd` and expands `~`, skips only `.git`, `.hg` and `.svn`, treats `.env.example`, `.env.sample`, `.env.template` and `.env.dist` as templates, and asks (`grep-scope-too-large`) after 20 000 entries or 1 s, checked per file.
### Fixed
- Hook: a broad Grep glob (`*`, `src/**`) was blocked because its last part matched a secret file name; only a glob aimed at secrets (`[.]env`, `*.pem`, `.*`) is blocked now, and the directory scan judges the rest.
### Tests
- `tests/test_grep_scope.py` (24 tests; 11 fail on 0.3.0). An independent pre-release review found 13 issues (wrong `type` heuristic, cwd resolved against the hook process, a quadratic walk that could time out and so allow, Claude Code's glob splitting, brace and `[^...]` negation, `/` in exclusions, `node_modules` skipped, `~` paths, `.env` templates, over-blocking `!*.pem`); each is fixed, and the 10 tests written for them all fail on the first version of this change. 221 tests in total.
- `tests/test_limits.py` (13 tests): the tar listing time cap (a simulated slow archive stops after a few members and asks), the member and size caps for archives and patches, the glob bound (stops the walk at 64 matches; a lazy generator is not drained), and the MCP input caps (too many or too deeply nested values ask, even for a read-only tool). With the time cap and the glob bound removed, 3 of these tests fail. 197 tests in total.

## [0.3.0] - 2026-12-08
### Security
- Hook: MCP tools (`mcp__server__tool`) are judged. Policy 1.2.0 adds an `mcp` section: tools whose name says they only read (`get_`, `list_`, `search_`, `read_` ...) are tier 0, every other MCP tool asks by default, and every path-like input value (`path`, `destination`, `paths[]`, `file://` URIs, nested objects) is checked against the path rules. A read-only tool still cannot read a secret file.
- Hook: `Read`, `Grep` and `NotebookRead` are judged against path rules marked `"read": true` (policy 1.2.0: `.env*`, private keys, `.pem`). Other reads stay free.
- Hook: `tar -x`, `unzip`, `Expand-Archive`, `patch`, `git apply` and `git am` are judged by the paths inside the archive or patch (tar link targets and diff rename targets included). When the archive or patch cannot be read (a pipe, stdin, a missing or very large file), the new check `C-archive-contents` asks.
- Hook: paths named to `git checkout ... -- path` and `git restore` are checked against the path rules (`git checkout HEAD~3 -- CLAUDE.md` was tier 1).
- Hook (from the pre-release review): `git checkout REV path` without `--`, `git -C DIR` / `--work-tree`, pathspec magic (`:(top)`, `:/`) and `--pathspec-from-file` are judged; `git apply --directory=` and `--stat --apply` are followed. A tool name with a write verb anywhere (`get_or_create_file`, `search_and_replace`) asks (`M-write-verb`), and `fetch` and `query` are no longer read-only names. Secret paths are found under any input key and at any depth; an input too deep or too large to judge asks. A tar is read as tar and a zip as zip (a tar with a zip appended was read as the zip); tar listing stops after 3 s (decompression bombs); `--transform`/`-s` renames ask; Expand-Archive switches such as `-Force` take no value; a patch without headers the hook understands asks; a Grep glob that matches a secret file name (`[.]env`, `*.pem`) is blocked; glob expansion is bounded while it runs.
- Hook: Windows 8.3 short names (`CLAUDE~1.MD`, `.CLAUD~1\settings.json`) are expanded explicitly with GetLongPathNameW. Measured: for existing paths 0.2.0 already resolved them through the symlink check (`realpath`), which the documentation said it did not; the explicit expansion no longer depends on that.
### Changed
- The example settings and `docs/hook-setup.md` register the hook for `Read|Grep|mcp__.*` as well.
- Corpus: 8 cases added (229 in total; 5 false allows before, 0 after). Tests: `tests/test_mcp_archives_shortnames.py` (184 tests in total; the 12 review-finding tests fail on the code before the review fix).

## [0.2.0] - 2026-12-07
### Security
- Hook: a lone `>` redirect was dropped by the lexer, so its target was never checked against the path rules. `echo x > .git/hooks/pre-commit`, `echo '{}' > policy/command-tiers.json` and `cat new.md > CLAUDE.md` were tier 0. Fixed. A defensive guard now makes an operator run the lexer cannot fully match unparseable (fail closed) instead of dropping it; with the current operator table it does not fire, and a test covers it.
- Hook: `>&word` with a file name is a write redirect (bash sends stdout and stderr there); `2>&1`, `>&2` and `>&-` are still fd duplication.
- Hook: the arguments of commands that create, change, move or remove files (`cp`, `mv`, `ln`, `install`, `touch`, `mkdir`, `rm`, `rsync`, `tee`, `truncate`, `chmod`, `sed -i`, `dd of=`, `Copy-Item`, `Move-Item`, `Set-Content` and similar) are checked against the path rules. `cp evil.sh .git/hooks/pre-commit` was tier 1.
- Hook: paths are normalised before matching (`//`, `/./`, `..`, and the Windows forms that open the same file: trailing dots and spaces, `::$DATA`). A path that goes through a symlink is also judged by its target. 8.3 short names (`CLAUDE~1`) are not expanded.
- Hook: a Write/Edit/NotebookEdit call with no target path asks instead of allowing; a `tool_input` that is not an object fails closed with the reason in the message. Rule ids must match `[A-Za-z0-9_.-]+`.
- Hook (from the pre-release review): a copy into a protected directory is judged by the file it creates (`cp settings.json .claude/`, `cp -t .claude ...`, `Copy-Item -Destination`); `.git`, `.github/workflows` and `migrations` also match as bare directory names; `cd`, `pushd` and `Set-Location` inside the command and the payload's `cwd` are followed, so `cd .git && cp x hooks/pre-commit` is blocked, and a `cd` to an unresolved variable asks; brace alternatives and globs that match existing files are expanded; redirect targets are variable-expanded (`F=CLAUDE.md; echo x > $F`); values glued to options (`-t.git/hooks`, `-Destination:path`) are checked; `sed` is a writer with bundled `-Ei` and with its `w` command; `curl -o`, `wget -O` and `Invoke-WebRequest -OutFile` targets are checked; drive-relative Windows paths (`C:.git\hooks`) are normalised.
- Corpus: 36 cases added (`redirect-self`). The 0.x hook had 8 false allows on the first 13; the first fix in this release still had 8 on the next 12; the review found 6 more false allows and 1 under-block on the last 11; now 0 of 221.
- Policy 1.1.0: `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/`, `.claude/commands|agents|skills|output-styles/`, `hooks/pretooluse_tiers.py`, `hooks/command-tiers.json` and `.mcp.json` are protected paths (ask). An agent could otherwise rewrite the settings or the hook that enforce every other rule, or plant instructions for later sessions.
- CI: `permissions: contents: read`, actions pinned to a commit SHA (checkout v4.4.0, setup-python v5.6.0), `persist-credentials: false`, a 15-minute timeout, superseded pull-request runs cancelled; Python 3.13 added to the matrix.
### Added
- `scripts/audit_chain.py head LOG` prints an anchor (`N:HASH`, entry count and last hash) to store where the agent cannot write; `verify LOG --anchor N:HASH` also checks that entry N still has that hash (exit 4 on a mismatch). This catches a full rewrite with recomputed hashes, which `verify` alone cannot see. Tests: `tests/test_audit_chain_anchor.py`.
- `policy/command-tiers.json`: the tier rules as a versioned, reviewable policy (rule ids, rationale, strict loading, fail-closed on a missing or invalid file); `policy/README.md`. `hooks/policy.json` (0.1.0 format) still loads.
- `tests/corpus/bypass_cases.jsonl` (185 evasion cases) and `tools/replay_corpus.py` (confusion summary, exit 1 on a false allow); CI runs it with `--strict`. On the same corpus the 0.1.0 hook had 22 false allows and 31 under-blocks; the hardened hook has 0 and 0. Not a security boundary.
- Tests: `tests/test_policy_file.py`, `tests/test_bypass_corpus.py` (86 tests in total, was 34).
### Fixed
- `scripts/audit_chain.py`: the pending buffer is claimed with an atomic rename before it is drained, so a line buffered during a drain is no longer deleted; a damaged or wrongly shaped pending buffer is moved to `quarantine/` instead of making every later append fail; only the four body fields of a pending line are chained. `head` and `verify --anchor` report a missing or non-UTF-8 log with the documented exit codes.
- `scripts/audit_chain.py` (PR #3): the sidecar lock gives up after 15 s (`LockTimeout`) instead of waiting forever; the tail hash is read from the end of the file (O(1) in its size); when the hook cannot append a tier-1 entry (lock timeout or I/O error) it buffers it in `LOG.pending.jsonl` and the next append chains it in order, while tier 2 and 3 still fail closed; a damaged last line is moved aside only by `repair LOG --confirm`, which records a RECOVERY entry. Tests: `tests/test_audit_chain_hardening.py`.
- `scripts/audit_chain.py`: `append` and `verify` now hold an exclusive lock on a sidecar file (`LOG.lock`; fcntl, msvcrt on Windows) so parallel hook processes no longer fork the chain (issue #1). The log itself is never locked, so a reader cannot fail on Windows while a writer is running. A damaged tail is refused with a clear error instead of being chained onto; `verify` reports it as BROKEN instead of crashing. Tests: `tests/test_audit_chain_concurrency.py` (6 parallel writers, 120 entries) and `tests/test_audit_chain_verify_race.py` (`verify` while writers run). Recovery steps: `docs/hook-failure-modes.md`.
### Changed
- Block and ask messages name the rule ids that decided them (`[T3-rm-recursive-force, ...]`), and audit entries record those ids and the first 12 hex digits of the policy file's SHA-256, so a decision can be traced to the exact rule and policy file. With `AUDIT_LOG` set, the command is classified once per call instead of twice.
- Tests: `tests/test_self_protection.py`, `tests/test_audit_chain_hardening.py`, `tests/test_audit_chain_anchor.py` `tests/test_review_findings.py` (150 tests in total, was 90).
- Hook: shell-aware tokenizer, nested wrapper unwrapping, simple variable resolution, `rm`/`Remove-Item` flag parsing, `find`/`xargs`/`eval`/`source` handling, git global options, redirect targets checked against protected and blocked paths, secret files caught for any command. Audit entries record the policy version.
- Policy: `dd if=` is now matched (the 0.1.0 pattern could not match it); `npx` no longer tier 0 (`npx test` runs a downloaded package); `git branch -D`, `rg --pre`, `git diff --output`, `date -s` and similar tier-0 commands with side effects now ask.

## [0.1.0] - 2026-10-28
First tagged release: templates, scripts, a fail-closed PreToolUse hook, documents under CC BY 4.0 and software under MIT, 28 tests (Windows and Linux CI).
### Changed
- Documents are now licensed under CC BY 4.0 (attribution required); software stays MIT in `LICENSE-CODE`. Added ATTRIBUTION.md. Earlier copies remain under MIT for those who received them.
### Added
- Hook: shell-wrapper unwrapping, single-ampersand chains, Windows/PowerShell tiers, protected and blocked paths for Write/Edit, audit of tier 1-3 decisions; tests in tests/test_hook_extra.py (28 tests total).
- docs/hook-failure-modes.md, docs/skill-and-mcp-intake-checklist.md.
- CONTRIBUTING, SECURITY, FAQ and known limitations, CITATION.cff, issue and pull request templates.
- Hook setup guide for Windows and Linux/macOS, translation plan, CI workflow draft.
- Social preview image source (docs/assets/social-preview.png).

## 2026-10-27
### Added
- Instruction linter and CLAUDE.md variants (web product, infrastructure, research).
- PreToolUse hook enforcing command tiers (fail-closed), with tests.

## 2026-10-26
### Added
- Initial templates, scripts and docs.
