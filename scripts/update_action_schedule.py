#!/usr/bin/env python3
"""Rewrite the Actions schedule cron from next-update.txt."""

from __future__ import annotations

import datetime
import re
import sys
from pathlib import Path

CRON_RE = re.compile(r"^(\s*-\s*cron:\s*)'([^']*)'", re.MULTILINE)


def update_schedule(workflow_path: Path, target: datetime.date) -> str:
    text = workflow_path.read_text(encoding="utf-8")
    matches = list(CRON_RE.finditer(text))
    if not matches:
        raise ValueError(f"could not find a schedule cron line in {workflow_path}")
    first = matches[0]
    cron = f"4 16 {target.day} {target.month} *"
    updated = text[: first.start(2)] + cron + text[first.end(2) :]
    if updated == text and first.group(2) != cron:
        raise ValueError(f"failed to rewrite the schedule cron in {workflow_path}")
    workflow_path.write_text(updated, encoding="utf-8")
    return cron


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: update_action_schedule.py <next-update.txt> <workflow.yml>", file=sys.stderr)
        return 2
    target = datetime.date.fromisoformat(Path(argv[1]).read_text(encoding="utf-8").strip())
    cron = update_schedule(Path(argv[2]), target)
    print(f"next update: {target.isoformat()} -> cron '{cron}'")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
