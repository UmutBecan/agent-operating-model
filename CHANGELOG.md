# Changelog

Format follows Keep a Changelog; versions follow Semantic Versioning. Dates are Europe/Istanbul.

## [Unreleased]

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
