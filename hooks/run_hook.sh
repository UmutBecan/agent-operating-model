#!/bin/sh
# Start the policy hook with the first Python 3.10+ found, and turn every failure into a block.
# Claude Code blocks a call only on exit code 2; any other non-zero code (Python missing, a Windows
# Store alias, an old version, a crash on import, a signal) would let the call through. So the hook's
# result passes through only when it is 0 (allow or ask, decided by its JSON output) or 2 (block);
# anything else becomes a block. A hook that runs past the timeout in hooks/hooks.json is stopped by
# Claude Code itself, which this script cannot turn into a block.
# $0 may mix / and \ on Windows (a Git Bash path from Claude Code), so cut at the last of either.
here=${0%[/\\]*}
[ "$here" = "$0" ] && here=.
for py in python3 python py; do
  if command -v "$py" >/dev/null 2>&1 &&
     "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    "$py" "$here/pretooluse_tiers.py"
    rc=$?
    case $rc in
      0|2) exit "$rc" ;;
      *) echo "Blocked: the policy hook failed (exit code $rc, interpreter $py); failing closed" >&2
         exit 2 ;;
    esac
  fi
done
echo "Blocked: no Python 3.10 or later found to run the policy hook (tried python3, python, py); failing closed" >&2
exit 2
