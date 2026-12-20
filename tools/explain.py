#!/usr/bin/env python3
"""Show how the hook would judge a command or a file action, with the rules that decided it.

    python tools/explain.py "git push --force origin main"
    python tools/explain.py --tool PowerShell "Remove-Item -Recurse -Force C:\\x"
    python tools/explain.py --tool Write --path .claude/settings.json
    python tools/explain.py --file cmd.txt      # command read from a file (no shell quoting needed)

Nothing is run; the command is only classified. Exit code: the tier (0 free, 1 logged, 2 ask, 3 block),
or 4 when the input could not be judged (the hook itself would block it).

Python standard library only.
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "hooks"))
import pretooluse_tiers as hook  # noqa: E402

NAMES = {0: "free (runs)", 1: "logged (runs, audit entry)", 2: "ask (needs a human)", 3: "block (never runs)"}


def rationale_index(policy_arg):
    """Rule id -> rationale, read from the raw policy file (the loaded policy is a compiled form)."""
    idx = {}
    try:
        with open(hook._policy_path(policy_arg), encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return idx

    def walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("id"), str) and isinstance(node.get("rationale"), str):
                idx[node["id"]] = node["rationale"]
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(raw)
    return idx


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", nargs="?", default="", help="shell command (Bash or PowerShell tool)")
    ap.add_argument("--tool", default="Bash", help="tool name: Bash, PowerShell, Write, Edit, Read ...")
    ap.add_argument("--path", help="file path for Write, Edit or Read")
    ap.add_argument("--file", help="read the command from this file (UTF-8; a trailing newline is dropped)")
    ap.add_argument("--policy", help="policy file (default: the hook's default)")
    args = ap.parse_args(argv)
    try:
        pol = hook.load_policy(args.policy)
        if args.file:
            with open(args.file, encoding="utf-8") as f:
                args.command = f.read().rstrip("\r\n")
        if args.path:
            ti = {"file_path": args.path}
        else:
            ti = {"command": args.command}
        judged = hook.judge({"tool_name": args.tool, "tool_input": ti}, pol)
    except Exception as exc:  # the hook fails closed on the same error
        hint = f" in {os.path.basename(exc.file)}" if getattr(exc, "file", None) else ""
        print(f"cannot judge ({type(exc).__name__}{hint}: {exc}); the hook would block this call. Check the policy with tools/lint_policy.py")
        return 4
    if judged is None:
        print(f"tool {args.tool!r} is not judged by the hook; Claude Code's own permissions apply")
        return 0
    tier, _, display, rule_ids = judged
    print(f"tier {tier}: {NAMES.get(tier, tier)}")
    print(f"subject: {display}")
    why = rationale_index(args.policy)
    for rid in rule_ids or []:
        print(f"  {rid}: {why.get(rid) or 'policy default for commands no rule names'}")
    if not rule_ids:
        print("  no rule matched: default tier of the policy")
    return tier


if __name__ == "__main__":
    sys.exit(main())
