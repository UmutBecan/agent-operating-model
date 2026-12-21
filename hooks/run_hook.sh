#!/bin/sh
# Start the policy hook with the first Python 3.10+ found, and turn every failure into a block.
# Claude Code blocks a call only on exit code 2; any other non-zero code (Python missing, a Windows
# Store alias, an old version, a crash on import, a signal) would let the call through. So the hook's
# result passes through only when it is 0 (allow or ask, decided by its JSON output) or 2 (block);
# anything else becomes a block. A hook that runs past the timeout in hooks/hooks.json is stopped by
# Claude Code itself, which this script cannot turn into a block; so where GNU `timeout` (or `gtimeout`)
# exists the hook runs under it with a shorter limit (AOM_LAUNCHER_TIMEOUT_S, default 25 s; the plugin's
# timeout is 30 s), and its exit code 124 becomes a block. Without it, only the in-process watchdog applies.
# What this script cannot cover (no `sh`, this file missing, a host timeout, the process killed) is covered by
# "onFailure": "block" in hooks/hooks.json, which Claude Code 2.1.295 or later honours; older versions ignore it.
# $0 may mix / and \ on Windows (a Git Bash path from Claude Code), so cut at the last of either.
here=${0%[/\\]*}
[ "$here" = "$0" ] && here=.
limit=${AOM_LAUNCHER_TIMEOUT_S:-25}
guard=
for t in timeout gtimeout; do
  # GNU timeout only: on Windows a different timeout.exe (a pause command) may come first in PATH.
  if command -v "$t" >/dev/null 2>&1 && "$t" 5 true >/dev/null 2>&1; then guard=$t; break; fi
done
for py in python3 python py; do
  if command -v "$py" >/dev/null 2>&1 &&
     "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    if [ -n "$guard" ]; then "$guard" "$limit" "$py" "$here/pretooluse_tiers.py" "$@"; else "$py" "$here/pretooluse_tiers.py" "$@"; fi
    rc=$?
    case $rc in
      0|2) exit "$rc" ;;
      124) echo "Blocked: the policy hook ran longer than ${limit}s (command too complex to judge); failing closed" >&2
         exit 2 ;;
      *) echo "Blocked: the policy hook failed (exit code $rc, interpreter $py); failing closed" >&2
         exit 2 ;;
    esac
  fi
done
echo "Blocked: no Python 3.10 or later found to run the policy hook (tried python3, python, py); failing closed" >&2
exit 2
