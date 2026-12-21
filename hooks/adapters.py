"""Adapters: let the policy hook judge tool calls from agent shells other than Claude Code.

Each shell sends its own payload (other tool names, other field names) and expects its own answer format.
`to_claude(shell, payload)` turns a shell payload into a list of Claude-shaped payloads
({"tool_name", "tool_input", "cwd"}) that `pretooluse_tiers.judge` already understands; the hook judges all of them
and keeps the strictest tier. `render(shell, code, out, err)` turns the hook's answer (exit code, ask-JSON, stderr)
into what the shell expects. Nothing here decides anything: tiers still come only from the policy.

Design rules (fail closed):
- An unknown shell name, an unknown event, or a payload that is not an object raises ValueError: the hook blocks.
- A tool the adapter does not know is passed through under its own name; the hook judges only tools it knows, so an
  unknown tool is allowed, exactly as for Claude Code. The mapping tables below are the whole list of judged tools.
- A shell that cannot ask a human (Codex, Gemini CLI, Windsurf, OpenCode) gets a block where the policy says ask.
- A file write whose target cannot be found (an apply_patch with no file header) becomes a write with no target:
  the policy's default tier (ask) applies, which is a block on shells that cannot ask.

Support level (see docs/adapters.md): the field names come from each vendor's public documentation read on
2026-12-20, not from a run of the shell. Windsurf's format is the least certain and is marked experimental.
"""
import json
import re
import shlex

SHELLS = ("claude", "codex", "gemini", "cursor", "copilot", "windsurf", "opencode")
CAN_ASK = ("claude", "cursor", "copilot")  # shells with a documented "ask" answer

_PATCH_FILE = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to):[ \t]*(.+?)[ \t]*$", re.M)


def _obj(value, what):
    """A JSON object from a dict, or from a JSON string holding one (Copilot sends toolArgs as a string)."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise ValueError(f"{what} is not valid JSON")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{what} is not a JSON object")
    return value


def _pick(d, *keys):
    for k in keys:
        v = d.get(k)
        if isinstance(v, str) and v:
            return v
    return ""


_PATH_KEYS = ("file_path", "filePath", "absolute_path", "path", "target_file", "filepath", "file")
SHELL_NAMES = frozenset(("bash", "shell", "exec_command", "local_shell", "shell_command", "unified_exec", "run_shell_command", "execute_bash", "run_command"))


def _command(ti):
    """The command text of a shell call. A string, or an argv list (Codex local_shell) joined with quoting. A shell call with no readable command
    is not "empty and harmless": a renamed field would otherwise let everything through, so it raises (the hook blocks)."""
    for k in ("command", "cmd", "command_line", "script"):
        v = ti.get(k)
        if isinstance(v, str) and v.strip():
            return v
        if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            return " ".join(shlex.quote(x) for x in v)
    raise ValueError("shell call without a readable command")


def _cwd(payload):
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        return cwd
    roots = payload.get("workspace_roots")
    if isinstance(roots, list) and roots and isinstance(roots[0], str):
        return roots[0]
    return None


def _make(tool, ti, cwd):
    out = {"tool_name": tool, "tool_input": ti}
    if cwd:
        out["cwd"] = cwd
    return out


def _mcp(name):
    """mcp__server__tool from the spellings shells use ("MCP:server:tool", "mcp_server_tool", "server_tool")."""
    if name.startswith("mcp__"):
        return name
    if name.startswith("MCP:"):
        return "mcp__" + name[4:].replace(":", "__")
    if name.startswith("mcp_"):
        return "mcp__" + name[4:]
    return "mcp__" + name.replace(":", "__")


def _shell(ti, cwd, windows=False):
    return [_make("PowerShell" if windows else "Bash", {"command": _command(ti)}, cwd)]


def _write(ti, cwd, tool="Write"):
    return [_make(tool, {"file_path": _pick(ti, *_PATH_KEYS)}, cwd)]  # no target: the policy's default tier (ask) applies


def _read(ti, cwd):
    path = _pick(ti, *_PATH_KEYS)
    if not path:
        raise ValueError("read call without a readable file path")
    return [_make("Read", {"file_path": path}, cwd)]


def _search(ti, cwd, glob_keys=("glob", "include_pattern", "include", "pattern")):
    args = {}
    path = _pick(ti, "path", "dir_path")
    if path:
        args["path"] = path
    glob = _pick(ti, *glob_keys)
    if glob:
        args["glob"] = glob
    return [_make("Grep", args, cwd)]


def _patch(ti, cwd):
    """apply_patch: every file named in the patch text is a write; a patch with no file header is a write with no target."""
    explicit = _pick(ti, "file_path", "filePath", "path")
    if explicit:
        return [_make("Write", {"file_path": explicit}, cwd)]
    text = next((ti[k] for k in ("command", "input", "patchText", "patch_text", "patch") if isinstance(ti.get(k), str)), "")
    paths = _PATCH_FILE.findall(text)
    if not paths:
        return [_make("Write", {}, cwd)]
    return [_make("Write", {"file_path": p}, cwd) for p in dict.fromkeys(paths)]


def _name(payload, *keys):
    for k in keys:
        v = payload.get(k)
        if isinstance(v, str):
            return v
    return ""


_PATCH_NAMES = frozenset(("apply_patch", "applypatch", "patch"))


def _codex(payload, cwd):
    tool = _name(payload, "tool_name")
    ti = _obj(payload.get("tool_input"), "tool_input")
    low = tool.lower()
    if low in SHELL_NAMES:
        return _shell(ti, cwd)
    if low in _PATCH_NAMES or low in ("edit", "write", "multiedit"):
        return _patch(ti, cwd)
    if tool.startswith("mcp__"):
        return [_make(tool, ti, cwd)]
    return []


_GEMINI_WRITE = {"write_file": "Write", "replace": "Edit"}


def _gemini(payload, cwd):
    tool = _name(payload, "tool_name")
    ti = _obj(payload.get("tool_input"), "tool_input")
    low = tool.lower()
    if low in SHELL_NAMES:
        return _shell(ti, cwd)
    if low in _GEMINI_WRITE:
        return _write(ti, cwd, _GEMINI_WRITE[low])
    if low == "read_file":
        return _read(ti, cwd)
    if low == "glob":
        return _search(ti, cwd, ("pattern",))
    if low in ("grep_search", "search_file_content"):
        return _search(ti, cwd, ("include_pattern", "include"))
    if low == "read_many_files":
        inc = ti.get("include")
        pats = [p for p in (inc if isinstance(inc, list) else [inc]) if isinstance(p, str) and p]
        return [_make("Grep", {"glob": p}, cwd) for p in pats] or [_make("Grep", {"glob": "**"}, cwd)]
    if low.startswith("mcp_"):
        return [_make(_mcp(tool), ti, cwd)]
    return []


def _cursor(payload, cwd):
    event = payload.get("hook_event_name")
    flat = dict(payload)
    nested = payload.get("tool_input")
    if isinstance(nested, dict):  # beforeShellExecution documents top-level fields; accept them nested too
        flat = {**nested, **payload}
    if event == "beforeShellExecution":
        return _shell(flat, cwd)
    if event == "beforeReadFile":
        return _read(flat, cwd)
    if event == "beforeMCPExecution":
        name = _name(payload, "tool_name")
        server = _name(payload, "mcp_server_name")
        full = _mcp(name)
        if server and full.count("__") < 2:
            full = f"mcp__{server}__{name.split(':')[-1]}"
        return [_make(full, _obj(payload.get("tool_input"), "tool_input"), cwd)]
    if event == "preToolUse":
        tool = _name(payload, "tool_name")
        ti = _obj(payload.get("tool_input"), "tool_input")
        low = tool.lower()
        if low in SHELL_NAMES:
            return _shell(ti, cwd)
        if low == "read":
            return _read(ti, cwd)
        if low in ("write", "delete", "edit", "strreplace", "multiedit"):
            return _write(ti, cwd)
        if low == "grep":
            return _search(ti, cwd)
        if tool.startswith("MCP:") or tool.startswith("mcp__"):
            return [_make(_mcp(tool), ti, cwd)]
        return []
    raise ValueError(f"unsupported Cursor hook event: {str(event)[:40]}")


_COPILOT = {"powershell": "PowerShell", "create": "Write", "write": "Write", "edit": "Edit", "str_replace_editor": "Edit", "str_replace": "Edit",
            "multiedit": "Edit", "view": "Read", "read": "Read", "grep": "Grep", "glob": "Grep"}


def _copilot(payload, cwd):
    tool = payload.get("toolName") if "toolName" in payload else payload.get("tool_name")
    args = _obj(payload.get("toolArgs") if "toolArgs" in payload else payload.get("tool_input"), "tool arguments")
    if not isinstance(tool, str):
        raise ValueError("tool name is missing")
    low = tool.lower()
    if low in SHELL_NAMES and low != "powershell":
        return _shell(args, cwd)
    name = _COPILOT.get(low, "")
    if name == "PowerShell":
        return _shell(args, cwd, windows=True)
    if name in ("Write", "Edit"):
        return _write(args, cwd, name)
    if name == "Read":
        return _read(args, cwd)
    if name == "Grep":
        return _search(args, cwd, ("glob", "include", "pattern") if low == "glob" else ("glob", "include"))
    if tool.startswith("mcp__"):
        return [_make(tool, args, cwd)]
    if tool in ("NotebookEdit", "NotebookRead"):  # Claude-compatible names (VS Code form) pass through
        return [_make(tool, args, cwd)]
    return []


def _windsurf(payload, cwd):
    action = payload.get("agent_action_name")
    info = _obj(payload.get("tool_info"), "tool_info")
    if action == "pre_run_command":
        return _shell(info, cwd)
    if action == "pre_write_code":
        return _write(info, cwd)
    if action == "pre_read_code":
        return _read(info, cwd)
    if action == "pre_mcp_tool_use":
        server, tool = _pick(info, "mcp_server_name"), _pick(info, "mcp_tool_name")
        if not server or not tool:
            raise ValueError("MCP call without server and tool name")
        return [_make(f"mcp__{server}__{tool}", _obj(info.get("mcp_tool_arguments"), "mcp_tool_arguments"), cwd)]
    raise ValueError(f"unsupported Windsurf action: {str(action)[:40]}")


_OPENCODE_PLAIN = {"task", "todowrite", "todoread", "skill", "lsp", "webfetch", "websearch", "question", "batch", "subagent"}


def _opencode(payload, cwd):
    tool = _name(payload, "tool_name")
    ti = _obj(payload.get("tool_input"), "tool_input")
    if not tool:
        raise ValueError("tool name is missing")
    low = tool.lower()
    if low in SHELL_NAMES:
        return _shell(ti, cwd)
    if low == "edit":
        return _write(ti, cwd, "Edit")
    if low in _PATCH_NAMES:
        return _patch(ti, cwd)
    if low in ("write", "multiedit"):
        return _write(ti, cwd)
    if low == "read":
        return _read(ti, cwd)
    if low == "glob":
        return _search(ti, cwd, ("pattern",))
    if low == "grep":
        return _search(ti, cwd, ("include", "glob"))
    if low in _OPENCODE_PLAIN:
        return []
    return [_make(_mcp(tool.replace("_", "__", 1)) if "_" in tool else tool, ti, cwd)]  # "<server>_<tool>"


_TO_CLAUDE = {"codex": _codex, "gemini": _gemini, "cursor": _cursor, "copilot": _copilot, "windsurf": _windsurf, "opencode": _opencode}


def to_claude(shell, payload):
    """Claude-shaped payloads for one shell payload (a list: apply_patch can touch several files; [] means a tool the hook does not judge)."""
    if shell not in SHELLS:
        raise ValueError(f"unknown agent shell: {str(shell)[:40]}")
    if not isinstance(payload, dict):
        raise ValueError("hook input is not a JSON object")
    if shell == "claude":
        return [payload]
    return _TO_CLAUDE[shell](payload, _cwd(payload))


def _reason(out):
    try:
        return json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    except (ValueError, KeyError, TypeError):
        return "Tier 2 (needs a human)"


def render(shell, code, out, err):
    """The hook's answer (exit code, ask-JSON on stdout, stderr text) in the form `shell` expects."""
    if shell == "claude":
        return code, out, err
    if shell == "copilot":  # the camelCase event answers with top-level fields, the VS Code form with hookSpecificOutput: send both
        if out:
            reason = _reason(out)
            both = json.loads(out)
            both.update({"permissionDecision": "ask", "permissionDecisionReason": reason})
            return code, json.dumps(both), err
        return code, out, err
    if shell == "cursor":
        if code == 2:
            return 0, json.dumps({"permission": "deny", "user_message": err.strip(), "agent_message": err.strip()}), ""
        if out:
            reason = _reason(out)
            return 0, json.dumps({"permission": "ask", "user_message": reason, "agent_message": reason}), ""
        return 0, json.dumps({"permission": "allow"}), ""
    if out:  # no documented "ask": a call that needs a human is blocked
        return 2, None, f"{_reason(out)} (blocked: {shell} cannot ask a human)"
    return code, out, err
