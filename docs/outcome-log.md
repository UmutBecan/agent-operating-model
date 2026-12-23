# Outcome log and loop brake

The PreToolUse hook decides before a call runs. A second hook (`hooks/outcome_log.py`, started by `hooks/run_outcome.sh`) runs after it, on Claude Code's `PostToolUse` and `PostToolUseFailure` events, and does two things. Both need `AUDIT_LOG`; without it the outcome hook does nothing and there is no brake.

## Outcome log

One entry in the same hash chain as the decision, joined by the tool use id:

```
tier1 decision (policy 1.11.0 sha256:...) [T1-...] id:toolu_01ABC      evidence: git add -A
outcome failed (exit 128) tool:Bash id:toolu_01ABC                      evidence: (empty)
```

| Outcome | When |
|---|---|
| `ok` | `PostToolUse` with a structured result |
| `failed (exit N)` | the error text starts with the line `Exit code N` (Bash, PowerShell) |
| `failed (error)` | any other failure; the error text is never stored |
| `interrupted` | `PostToolUseFailure` with `is_interrupt: true` |
| `started` | `PostToolUse` of a Bash or PowerShell command that runs in the background: `run_in_background: true`, or moved there at its timeout (`backgroundTaskId` in the result). The call returned, the command had not ended; how it ends is not recorded |
| `unclear` | `PostToolUse` of an MCP tool that answered with plain text. Hooks in managed settings also see some failed calls on this event, as text, so the event alone does not say which it was |

It holds no command output, no error text and no command text (the decision entry has the redacted command). It covers the calls whose decision is recorded: tiers 1 to 3, tier 0 in [observe mode](observe-mode.md) only, plus a call the brake had stopped. `tools/observe_report.py` counts the outcomes.

The outcome hook never blocks: it always exits 0 with no output, also without Python, with a damaged log or a held lock. A record it cannot write is lost, or buffered like a tier-1 record when the lock times out.

## Loop brake

When the same call has failed the same way three times in a row in one session, the next identical call asks, with the rule id `loop-brake`, the count and the exit code in the reason. If you allow it and it fails again, the next one asks again.

- **Same call:** same tool and same input. The `description` of a shell call is ignored.
- **Same way:** same exit code, or, for tools without one, any error (the error text is not a stable format, so it is not compared).
- **Reset:** a success of that call, a different failure (counts from one), or the outcome of any other judged call. A background start or an interrupt of the same call neither counts nor resets.
- **Session:** `session_id` plus `agent_id`, so parallel subagents do not reset each other.
- **Only stricter:** the brake raises tier 0 or 1 to ask. A block stays a block, and an ask stays an ask with the reason added. A missing, damaged, oversized or unreadable state file leaves the policy's decision as it was.

The state is `AUDIT_LOG` + `.outcomes.json`, with a `.lock` sidecar: hashes, counters and exit codes, at most 64 sessions (the oldest go first). Writers hold the lock and replace the file in one step, so parallel calls are counted and a reader never sees half a file.

In a session with nobody to answer (non-interactive mode), Claude Code decides what an "ask" becomes; do not rely on the brake as a stop there without checking your version.

## Limits

- It is a brake for an agent that is stuck, not a control against one that wants around it: running any other judged call in between, or changing one character, starts a new count, and the state file is an ordinary file that the agent's own user can delete.
- A call that was denied or rejected before it started fires neither event, so it is not counted.
- **A command that fails in the background is not counted.** The hook sees the start only, so a command that keeps failing there never brakes; a call that could not be started at all does count. If background tasks are turned off in Claude Code, a call with `run_in_background: true` may run to its end and is still recorded as `started`.
- Tools outside the matcher (`WebFetch`, `Glob`) neither count nor reset. A shell command of the Monitor tool is judged before it runs, but a `Bash` matcher does not see its outcome.
- If another hook rewrites a call's input, the input before and after the call may differ, and the brake may then not recognise it.
- Other agent shells ([adapters](adapters.md)) have no outcome hook here, so no brake.
- Event names and fields were read from the [hooks reference](https://code.claude.com/docs/en/hooks) on 2026-12-23, and `backgroundTaskId` from the Bash output type in the [Agent SDK reference](https://code.claude.com/docs/en/agent-sdk/typescript). The PowerShell output type is not documented there; the same field is assumed. The tests feed the hook payloads in that format; no test runs Claude Code itself.
- Each judged call starts a second short Python process after it runs.
