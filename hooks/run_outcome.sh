#!/bin/sh
# Start the outcome hook (PostToolUse, PostToolUseFailure) with the first Python 3.10+ found. The opposite of run_hook.sh:
# the call has already run, so nothing here may block or speak. Every path ends with exit code 0 and no output.
# $0 may mix / and \ on Windows (a Git Bash path from Claude Code), so cut at the last of either.
here=${0%[/\\]*}
[ "$here" = "$0" ] && here=.
[ -n "$AUDIT_LOG" ] || exit 0
for py in python3 python py; do
  if command -v "$py" >/dev/null 2>&1 &&
     "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    "$py" "$here/outcome_log.py" >/dev/null 2>&1
    exit 0
  fi
done
exit 0
