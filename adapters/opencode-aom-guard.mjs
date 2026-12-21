// OpenCode plugin: ask the agent-operating-model hook before every tool call and throw (block) unless it answers "allow".
// Copy to .opencode/plugins/aom-guard.js (project) or ~/.config/opencode/plugins/ (user), and set HOOK below.
// Fail closed: a missing shell, a crash, a timeout or any exit code other than 0 blocks the call. OpenCode cannot ask a human here,
// so a call the policy marks "ask" is blocked as well (the hook turns tier 2 into exit 2 for --shell opencode).
import { spawnSync } from "node:child_process"

const HOOK = "/ABSOLUTE/PATH/TO/agent-operating-model/hooks/run_hook.sh"

export const AomGuard = async ({ directory }) => ({
  "tool.execute.before": async (input, output) => {
    const payload = JSON.stringify({ tool_name: input.tool, tool_input: output.args ?? {}, cwd: directory })
    const r = spawnSync("sh", [HOOK, "--shell", "opencode"], { input: payload, encoding: "utf8", timeout: 30000 })
    if (r.error || r.status !== 0) {
      const why = (r.stderr || (r.error && r.error.message) || "policy hook failed").trim().slice(0, 300)
      throw new Error(`Blocked by the agent-operating-model policy: ${why}`)
    }
  },
})
