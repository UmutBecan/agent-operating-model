# Hook setup (Windows and Linux/macOS)

Verify the settings format against the Claude Code documentation for your version before relying on this. It is an example, not a guarantee.

1. Copy `hooks/pretooluse_tiers.py` and `policy/command-tiers.json` into your project, for example `.claude/hooks/` (the hook also finds `command-tiers.json` next to itself). `hooks/policy.json` is the 0.1.0 format; it still loads but is deprecated.
2. Register a PreToolUse hook (matcher `Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|CronCreate|CronDelete|CronList|ScheduleWakeup|RemoteTrigger|SendMessage|ListAgents|PushNotification|SendUserFile|CodeHost|ShareOnboardingGuide|Artifact|mcp__.*`; verify tool names in your version. Without `mcp__.*` the hook never sees MCP tools, and without the names after `Grep` it never sees the tools that schedule work, start remote work, send messages or publish; which of those ask is set in the policy's `tools` section) in your Claude Code settings, with this command:
   - Linux/macOS: `python3 .claude/hooks/pretooluse_tiers.py`
   - Windows (PowerShell or cmd): `python .claude\hooks\pretooluse_tiers.py`
   - Add `"onFailure": "block"` to that hook entry (Claude Code 2.1.295 or later; `examples/claude-code-permissions/settings.strict.json` shows the shape). Without it, a hook that cannot start (no `python3` on the PATH, a wrong path), crashes with a code other than 0 or 2, or runs past its timeout lets the call through. With it, such a failure blocks the call, so a broken hook stops all judged work: know how you would switch it off (remove the entry) before you add it. The plugin sets this for you.
3. Test it without the agent: pipe a sample tool-call JSON to the script and check the exit code. Exit code 2 means block. The tests in `tests/test_hook.py` show the input shape.
   Better: `python tools/doctor.py --project .` reads your settings layers and sends six synthetic calls (block, ask, pass, a write to the settings file, a read of a private key, input that is not JSON) through the registered hook, and reports what a configured-but-dead hook would hide: `disableAllHooks`, `allowManagedHooksOnly`, a plugin switched off, a matcher that leaves tools out, a missing script, a broken or Store-stub `python3`, `async`/`if`/a short `timeout` on the entry, no `onFailure`. A hook from the project's own settings is not run without `--trust-project` (a cloned repository could ship a script with that name); the report then says the registered hook was not exercised.
   Optional: register `hooks/outcome_log.py` on `PostToolUse` and `PostToolUseFailure` with the same matcher, `"timeout": 15`, no `async` and no `onFailure`, for the [outcome log and loop brake](outcome-log.md). It needs `AUDIT_LOG` and `scripts/audit_chain.py` in a `scripts/` folder next to the hook's folder, as the audit log itself does.
4. Edit `command-tiers.json` to match your commands (format and review rules: [policy/README.md](../policy/README.md)). Add a case to `tests/corpus/bypass_cases.jsonl` and a test for every rule you add, then run `python tools/replay_corpus.py --strict`.

Other agent shells (Codex, Gemini CLI, Cursor, Copilot CLI, Windsurf, OpenCode): see [adapters](adapters.md).

Rolling it out to a team: run a pilot in [observe mode](observe-mode.md) first and read the numbers with `tools/observe_report.py`.

Fail-closed: any error inside the hook is treated as a block, because a crashed hook can otherwise let an action through.
