---
name: decisions
description: Print the open decisions of the project's decision register with their age in days and status, so nothing unanswered is forgotten. Use when the user asks for open decisions, the decision register, or what is waiting on them.
---

# Open decisions with their age

The plugin root is two folders above this file (`<this skill's folder>/../..`); call it PLUGIN.

1. Find the register: `docs/operating-model/decision-register.md`, then `decision-register.md` anywhere in the project. If there is none, say so and offer the `setup` skill.
2. Run `PY "PLUGIN/scripts/decision_age.py" <register>` (PY is the first of `python3`, `python`, `py -3` that reports Python 3.10 or later; quote the path) and show its output unchanged.
3. Below it, list the items older than 7 days first. Do not change the register unless the user answers a decision; then update that row's status and date only.
