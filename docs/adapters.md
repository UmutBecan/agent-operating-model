# Adapters: the same policy for other agent shells

The hook was written for Claude Code. `hooks/adapters.py` lets it judge tool calls from six more shells with the
**same policy file, the same tiers and the same audit log**. The adapter only translates; it never decides.

```
sh hooks/run_hook.sh --shell <codex|gemini|cursor|copilot|windsurf|opencode>
```

Without `--shell` the hook behaves exactly as before (Claude Code). A mistyped option, an unknown shell name, an
unknown event or an unreadable payload is a **block**, never a silent fall back to Claude Code.

## What each shell gets

| Shell | Config template | Judged calls | Answer format | Tier 2 (ask) |
|---|---|---|---|---|
| Codex CLI | `adapters/codex-hooks.json` | shell, `apply_patch` (every file named in the patch), MCP | exit 2 + stderr | blocked (Codex has no "ask") |
| Gemini CLI | `adapters/gemini-settings.json` | `run_shell_command`, `write_file`, `replace`, `read_file`, `read_many_files`, `glob`, `grep_search`, MCP | exit 2 + stderr | blocked |
| Cursor | `adapters/cursor-hooks.json` | `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution` (and `preToolUse` if you configure it) | JSON `{"permission": allow/ask/deny}`, exit 0 | **asks** |
| GitHub Copilot CLI | `adapters/copilot-hooks.json` | `bash`, `powershell`, `create`, `edit`, `view`, `grep`, `glob` (also the Claude-style names) | `permissionDecision` JSON (top-level and nested) | **asks** (answer carries both the top-level and the `hookSpecificOutput` fields) |
| Windsurf (experimental) | `adapters/windsurf-hooks.json` | `pre_run_command`, `pre_write_code`, `pre_read_code`, `pre_mcp_tool_use` | exit 2 + stderr | blocked |
| OpenCode | `adapters/opencode-aom-guard.mjs` (plugin) | `bash`, `edit`, `write`, `patch`, `read`, `glob`, `grep`, MCP | plugin throws | blocked |

Replace `/ABSOLUTE/PATH/TO/agent-operating-model` in the template with the real path, then copy the file to the
place the shell reads (user or project level). The launcher `run_hook.sh` turns every crash, timeout or missing Python
into exit 2, which matters because most of these shells let a call through when a hook fails in any other way.

## Rules the adapter follows

- **Strictest wins.** A Codex `apply_patch` that touches three files is judged as three writes; one `.env` blocks the
  whole patch.
- **A call it cannot read is blocked, not allowed.** A shell call with no command (a renamed field), a read with no path or a
  payload that is not an object stops the hook with exit 2. Commands are read from `command`, `cmd`, `command_line` or `script`; an argv list
  (Codex `local_shell`) is joined with quoting. Tool names are matched case-insensitively.
- **Unknown tool = not judged**, as for Claude Code (`update_plan`, web search, memory tools). The tables in
  `hooks/adapters.py` are the complete list of what is judged.
- **A shell that cannot ask blocks** where the policy says ask. The message says so. If you would rather allow
  asks on such a shell, change the rule in the policy, not the adapter.
- **A write with no findable target** (a patch without file headers) uses the policy's default tier (ask), so it is
  blocked on shells that cannot ask.
- The audit record shows the Claude-shaped call that was judged (for example `Write .env`), so one log reads the same
  whichever shell produced it. Observe mode and the shadow policy work unchanged.

## Honest limits

- **Field names come from each vendor's public documentation, read on 2026-12-20, not from a run of the shell.** The
  first thing to do after installing is the check below. Windsurf's documentation could not be read at its original
  address and its format is the least certain; treat it as experimental.
- **Most shells fail open** when a hook crashes or times out. The launcher covers crashes and its own timeout; a host
  timeout it cannot see stays open. Cursor's `failClosed: true` (set in the template) closes that gap; Copilot and
  Codex document no such switch.
- **Codex says its hooks are a guardrail, not an enforcement boundary**: hosted tools (web search) and direct MCP
  app calls are not hooked. OpenCode's plugin hook has been reported to miss calls made through its `batch` tool and
  subagents; pair it with OpenCode's own `permission` deny rules.
- Hooks of some shells must be reviewed or trusted once in the shell's UI before they run (Codex `/hooks`, Gemini for
  project-level hooks). Until then the hook does not run and nothing is judged.
- MCP tool names differ between shells. Cursor's `MCP:server:tool` and Windsurf's separate server and tool fields become
  `mcp__server__tool`. Gemini's `mcp_<server>_<tool>` and OpenCode's `<server>_<tool>` cannot be split reliably, so a policy
  `mcp` rule for those shells has to match the joined name (`mcp__server_tool`); the server-only rule `mcp__server__*` will not apply.
- Windows: the templates call `sh`. Where `sh` is missing, point the command at your Git Bash `sh.exe`.

## Check it works (30 seconds, no agent needed)

```
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | sh hooks/run_hook.sh --shell codex; echo "exit $?"
```

Expect `exit 2` and a `Blocked (tier 3)` line. Then trigger one blocked call inside the shell itself (ask it to read
`.env`) and confirm it is refused; if it is not, the shell is not calling the hook (not trusted yet, wrong file
location, or a field name that differs in your version). `tools/doctor.py` does not test other shells yet.
