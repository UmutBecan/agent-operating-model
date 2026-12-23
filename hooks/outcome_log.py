#!/usr/bin/env python3
"""Claude Code PostToolUse and PostToolUseFailure hook: record how a judged call ended, and keep the count the loop brake reads.

It never blocks and never speaks: every path ends with exit code 0 and no output, also on bad input, a held lock or a damaged file.
Without AUDIT_LOG it does nothing, so there is no outcome record and no loop brake.

Two results, both next to the log the PreToolUse hook writes:
  AUDIT_LOG                  one chain entry, "outcome ok|failed (exit N)|failed (error)|interrupted|started|unclear tool:NAME id:TOOL_USE_ID", for every
                             call whose decision is recorded too (tiers 1 to 3, tier 0 in observe mode) or that the brake had stopped. No command output, no
                             error text, no command text: the decision entry with the same id holds the redacted command.
  AUDIT_LOG.outcomes.json    per session and agent: a hash of the last call, how it failed and how often in a row. Hashes and counters only.

The loop brake itself is in pretooluse_tiers.py: it calls streak() and can only raise a decision to "ask".

Event names and fields follow https://code.claude.com/docs/en/hooks (read 2026-12-23). PostToolUse runs after success and, for hooks in managed settings,
also after some failed calls: tool_response is then the error text. PostToolUseFailure carries `error`, whose first line is "Exit code N" for a shell
command that ran, and `is_interrupt`. Neither event fires for a call that was denied or rejected before it started. A shell command in the background
returns when it starts, with `backgroundTaskId` in its result (https://code.claude.com/docs/en/agent-sdk/typescript, Bash output): how it ends is not
reported to these events, so it is "started", never "ok".
"""
import contextlib
import hashlib
import json
import os
import re
import stat
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LIMIT = 3  # equal failures in a row after which the next identical call asks
MAX_SESSIONS = 64  # the oldest go first
MAX_IDS = 8  # tool use ids remembered per session, to count a failure once when two events report it
MAX_STATE_BYTES = 256 * 1024
LOCK_S = 2.0
JUDGE_S = 8.0
EXIT_LINE = re.compile(r"Exit code (-?\d{1,10})\s*(?:\r?\n|$)")
FAILURE = re.compile(r"exit -?\d{1,10}|error")


def state_path(log):
    return log + ".outcomes.json"


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode("ascii")).hexdigest()[:32]


def session_key(payload):
    """One key per session and agent (parallel subagents share the session id), or None when the payload names no session."""
    sid, agent = payload.get("session_id"), payload.get("agent_id")
    return _hash([sid, agent if isinstance(agent, str) else ""]) if isinstance(sid, str) and sid else None


def call_key(payload):
    """The call's identity: tool and input. A shell call's `description` is free text for the reader, so it does not make a call different."""
    tool, ti = payload.get("tool_name"), payload.get("tool_input") or {}
    if tool in ("Bash", "PowerShell") and isinstance(ti, dict):
        ti = {k: v for k, v in ti.items() if k != "description"}
    return _hash([tool, ti])


def _failure(text):
    m = EXIT_LINE.match(text) if isinstance(text, str) else None
    return f"exit {m.group(1)}" if m else "error"


def _in_background(payload, response):
    """A shell call that returned before its command ended: started in the background, or moved there at its timeout."""
    ti = payload.get("tool_input")
    return payload.get("tool_name") in ("Bash", "PowerShell") and (
        isinstance(response, dict) and bool(response.get("backgroundTaskId")) or isinstance(ti, dict) and ti.get("run_in_background") is True)


def outcome(payload):
    """(word, how it failed or "") for a payload of one of the two events, else None."""
    event = payload.get("hook_event_name")
    if event == "PostToolUseFailure":
        return ("interrupted", "") if payload.get("is_interrupt") is True else ("failed", _failure(payload.get("error")))
    if event != "PostToolUse":
        return None
    response = payload.get("tool_response")
    if not isinstance(response, str):
        return ("started" if _in_background(payload, response) else "ok"), ""
    if str(payload.get("tool_name")).startswith("mcp__"):  # an MCP tool may answer with plain text: the event alone does not say which it was
        return "unclear", ""
    return "failed", _failure(response)


def read_state(log):
    """{session key: entry}; {} when there is no file yet. Raises on a file that cannot be read or does not have the expected shape."""
    path = state_path(log)
    for attempt in range(5):
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
            break
        except FileNotFoundError:
            return {}
        except PermissionError:  # Windows, while a writer swaps the file in
            if attempt == 4:
                raise
            time.sleep(0.02)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        raw = f.read(MAX_STATE_BYTES + 1)
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError("too large")
    data = json.loads(raw.decode("utf-8"))
    sessions = data.get("sessions") if isinstance(data, dict) and data.get("v") == 1 else None
    if not isinstance(sessions, dict) or not all(_valid(e) for e in sessions.values()):
        raise ValueError("unexpected shape")
    return sessions


def _valid(e):
    return (isinstance(e, dict) and type(e.get("n")) is int and isinstance(e.get("t"), (int, float)) and isinstance(e.get("call"), str)
            and isinstance(e.get("how"), str) and isinstance(e.get("ids"), list) and all(isinstance(i, str) for i in e["ids"])
            and (e.get("undo") is None or (isinstance(e["undo"], list) and len(e["undo"]) == 4 and type(e["undo"][3]) is int)))


def _write_state(log, sessions):
    keep = sorted(sessions.items(), key=lambda kv: kv[1]["t"], reverse=True)[:MAX_SESSIONS]
    path = state_path(log)
    with open(os.open(path + ".tmp", os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w", encoding="ascii") as f:
        json.dump({"v": 1, "sessions": dict(keep)}, f)
    for attempt in range(20):
        try:
            os.replace(path + ".tmp", path)
            return
        except PermissionError:  # Windows, while a reader has the old file open
            if attempt == 19:
                raise
            time.sleep(0.02)


def _advance(e, call, word, how, use):
    """Apply one outcome to a session entry."""
    if use and use in e["ids"]:
        return
    undo, e["undo"] = e.get("undo"), None
    if word == "failed" and undo and undo[0] == use:  # the text answer just seen as a success was this failure
        e["call"], e["how"], e["n"] = undo[1:]
    if word == "failed":
        e["n"] = min(e["n"] + 1, 999) if (e["call"], e["how"]) == (call, how) else 1
        e["call"], e["how"] = call, how
    elif word not in ("interrupted", "started") or e["call"] != call:  # success, or a different call: start over
        if word == "unclear" and use:
            e["undo"] = [use, e["call"], e["how"], e["n"]]
        e["call"], e["how"], e["n"] = "", "", 0
    if use and word != "unclear":
        e["ids"] = (e["ids"] + [use])[-MAX_IDS:]


def update(log, payload):
    """Record the outcome in the state file. Returns True when the brake was on for this call before it ran."""
    key, result = session_key(payload), outcome(payload)
    if key is None or result is None:
        return False
    call, use = call_key(payload), payload.get("tool_use_id")
    use = _hash(use) if isinstance(use, str) and use else ""
    with _audit_chain()._log_lock(state_path(log), LOCK_S):
        try:
            sessions = read_state(log)
        except (ValueError, RecursionError):  # damaged: start again (an I/O error is not damage, and ends the update)
            sessions = {}
        e = sessions.setdefault(key, {"t": 0, "call": "", "how": "", "n": 0, "ids": [], "undo": None})
        braked = e["call"] == call and e["n"] >= LIMIT
        _advance(e, call, *result, use)
        e["t"] = time.time()
        _write_state(log, sessions)
    return braked


def streak(log, payload):
    """(times, how) when this exact call has failed the same way LIMIT times or more in a row in this session, else None."""
    key = session_key(payload)
    e = read_state(log).get(key) if key else None
    if not e or e["n"] < LIMIT or e["call"] != call_key(payload) or not FAILURE.fullmatch(e["how"]):
        return None
    return e["n"], e["how"]


def _audit_chain():
    path = os.path.join(HERE, "..", "scripts")
    if path not in sys.path:
        sys.path.insert(0, path)
    import audit_chain
    return audit_chain


def main():
    log = os.environ.get("AUDIT_LOG")
    if not log:
        return
    payload = json.load(sys.stdin)
    result = outcome(payload)
    if result is None:
        return
    sys.path.insert(0, HERE)
    import pretooluse_tiers as hook
    timer = threading.Timer(JUDGE_S, os._exit, (0,))  # the same pattern work as before the call; nothing has been written yet
    timer.daemon = True
    timer.start()
    judged = hook.judge(payload, hook.load_policy())
    timer.cancel()
    if judged is None:
        return
    braked = False
    with contextlib.suppress(Exception):  # the count may be lost; the record below is still written
        braked = update(log, payload)
    if judged[0] == 0 and not braked and not hook.observe_enabled():
        return
    word, how = result
    tool = re.sub(r"[^A-Za-z0-9_.-]", "_", str(payload.get("tool_name")))[:80]
    action = f"outcome {word}{f' ({how})' if how else ''} tool:{tool}{hook.call_id(payload)}"
    chain = _audit_chain()
    try:
        chain.append(log, "agent", action, "", timeout=LOCK_S)
    except OSError:  # lock timeout or I/O error: the next append drains the buffer
        chain.buffer_pending(log, "agent", action, "")


if __name__ == "__main__":
    try:
        main()
    except BaseException:  # an outcome that cannot be recorded must never disturb the session
        pass
    os._exit(0)
