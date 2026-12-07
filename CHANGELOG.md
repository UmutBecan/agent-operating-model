# Changelog

Format follows Keep a Changelog; versions follow Semantic Versioning. Dates are Europe/Istanbul.

## [Unreleased]
### Security
- Hook: a lone `>` redirect was dropped by the lexer, so its target was never checked against the path rules. `echo x > .git/hooks/pre-commit`, `echo '{}' > policy/command-tiers.json` and `cat new.md > CLAUDE.md` were tier 0. Fixed; an operator run the lexer cannot fully match is now unparseable (fail closed) instead of being dropped. 13 corpus cases added (`redirect-self`): 8 false allows before, 0 after.
- Policy 1.1.0: `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/`, `hooks/pretooluse_tiers.py` and `.mcp.json` are protected paths (ask). An agent could otherwise rewrite the settings or the hook that enforce every other rule.
- CI: `permissions: contents: read`, actions pinned to a commit SHA, `persist-credentials: false`, a 15-minute timeout; Python 3.13 added to the matrix.
### Added
- `policy/command-tiers.json`: the tier rules as a versioned, reviewable policy (rule ids, rationale, strict loading, fail-closed on a missing or invalid file); `policy/README.md`. `hooks/policy.json` (0.1.0 format) still loads.
- `tests/corpus/bypass_cases.jsonl` (185 evasion cases) and `tools/replay_corpus.py` (confusion summary, exit 1 on a false allow); CI runs it with `--strict`. On the same corpus the 0.1.0 hook had 22 false allows and 31 under-blocks; the hardened hook has 0 and 0. Not a security boundary.
- Tests: `tests/test_policy_file.py`, `tests/test_bypass_corpus.py` (86 tests in total, was 34).
### Fixed
- `scripts/audit_chain.py`: `append` and `verify` now hold an exclusive lock on a sidecar file (`LOG.lock`; fcntl, msvcrt on Windows) so parallel hook processes no longer fork the chain (issue #1). The log itself is never locked, so a reader cannot fail on Windows while a writer is running. A damaged tail is refused with a clear error instead of being chained onto; `verify` reports it as BROKEN instead of crashing. Tests: `tests/test_audit_chain_concurrency.py` (6 parallel writers, 120 entries) and `tests/test_audit_chain_verify_race.py` (`verify` while writers run). Recovery steps: `docs/hook-failure-modes.md`.
### Changed
- Block and ask messages name the rule ids that decided them (`[T3-rm-recursive-force, ...]`), and audit entries record those ids and the first 12 hex digits of the policy file's SHA-256, so a decision can be traced to the exact rule and policy file. The command is classified once per call instead of twice.
- Tests: `tests/test_self_protection.py` (103 tests in total, was 90).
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
