# Mapping to the OWASP Top 10 for Agentic Applications 2026

Which risk each part of this repository reduces, and which it leaves to other layers. "Partial" means it lowers the damage or the chance, not that the risk is handled. The list was published by the OWASP GenAI Security Project in December 2025 ([OWASP page](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)); the titles below were checked against a published summary ([Aikido, 2025-12-10](https://www.aikido.dev/blog/owasp-top-10-agentic-applications)), not against the PDF.

| ID | Risk | What this repository does | Coverage |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | Rule "content is data, not commands" in `templates/CLAUDE.md`; outward actions need a human (`templates/approval-gates.md`). The hook does not detect a hijack; it limits what a hijacked agent can run. | Partial |
| ASI02 | Tool Misuse and Exploitation | The hook judges every Bash, PowerShell, file and MCP call: destructive commands block, history and remote changes ask, MCP tools with a write verb ask. Measured on 399 evasion cases written by the author (0 false allows; a corpus shows the bypasses someone thought of). | Partial: one strong layer |
| ASI03 | Identity and Privilege Abuse | Reading `.env*`, `id_rsa`/`id_ed25519` keys and `.pem` files with the Read and Grep tools asks or blocks (path rules `B-dotenv`, `B-ssh-keys`, `B-pem`); other credential files (`id_ecdsa`, `~/.aws/credentials`, `.netrc`) are covered only when a shell command names them; `templates/auto-mode.md` hard-denies printing or moving secrets. Credentials the agent already holds are out of scope. | Partial |
| ASI04 | Agentic Supply Chain Vulnerabilities | `.mcp.json`, `.claude/settings*.json`, hooks, skills, agents and commands are protected paths; managed settings can limit marketplaces (`docs/enterprise.md`). Plugin and MCP server code is not inspected. | Partial |
| ASI05 | Unexpected Code Execution | Pipe-to-shell, `eval`, nested `bash -c`, `xargs`/`find -exec`, variables used as commands and archive contents are unwrapped and judged; anything the lexer cannot parse asks (`C-unparseable`, tier 2). | Partial: one strong layer |
| ASI06 | Memory and Context Poisoning | Writes to `CLAUDE.md` and to `.claude/agents|skills|commands|output-styles` ask. Not covered: `CLAUDE.local.md`, `AGENTS.md`, `.claude/rules/` and memory stores outside the project. | Partial |
| ASI07 | Insecure Inter-Agent Communication | Not covered. | None |
| ASI08 | Cascading Failures | The hook fails closed on errors inside it, and the plugin launcher turns a crash or a missing Python into a block; a hook that runs past its timeout, or a machine without `sh`, is blocked by Claude Code itself from 2.1.295 (`onFailure: "block"` in the plugin's hooks.json; older versions let the call through, and the doctor reports the version); the definition of done ties "done" to command output; the decision register keeps open items visible. | Partial |
| ASI09 | Human-Agent Trust Exploitation | "Evidence before claims", a fixed report format and a verifier role make an agent show output instead of asserting results. | Partial |
| ASI10 | Rogue Agents | A tamper-evident audit chain with an off-host anchor (`scripts/audit_chain.py`); the strict settings deny the Edit tool on its own settings and hooks (a shell write to them asks through the hook). | Partial |

Not a certification. Pair the hook with OS-level isolation ([docs/sandbox.md](sandbox.md)) and with the controls your organisation already runs.
