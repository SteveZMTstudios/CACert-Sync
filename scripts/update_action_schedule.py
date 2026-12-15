#!/usr/bin/env python3
"""Rewrite the Actions schedule cron from next-update.txt.

GitHub's ``schedule`` trigger has no year field, so a month/day that has
already passed does not fail: the job silently waits for the same date next
year.  Every target is therefore validated against the real fire time before
the cron is written.
"""

from __future__ import annotations

import datetime
import re
import sys
from pathlib import Path

CRON_RE = re.compile(r"^(\s*-\s*cron:\s*)'([^']*)'", re.MULTILINE)
CRON_HOUR = 16
CRON_MINUTE = 4
# GitHub can delay a scheduled run by a few minutes; never write a cron that is
# already due, or the trigger may have been evaluated before the commit lands.
MIN_LEAD = datetime.timedelta(minutes=10)


def cron_for(target: datetime.date) -> str:
    return f"{CRON_MINUTE} {CRON_HOUR} {target.day} {target.month} *"


def fires_at(target: datetime.date) -> datetime.datetime:
    return datetime.datetime(
        target.year,
        target.month,
        target.day,
        CRON_HOUR,
        CRON_MINUTE,
        tzinfo=datetime.timezone.utc,
    )


def validate_target(
    target: datetime.date, now: datetime.datetime | None = None
) -> None:
    now = now or datetime.datetime.now(datetime.timezone.utc)
    fire_at = fires_at(target)
    if fire_at <= now + MIN_LEAD:
        raise ValueError(
            f"refusing to schedule {target.isoformat()}: the next cron fire time "
            f"{fire_at.isoformat()} is not in the future. The cron has no year "
            "field, so GitHub would not trigger again until the same month/day "
            "next year"
        )


def update_schedule(
    workflow_path: Path,
    target: datetime.date,
    now: datetime.datetime | None = None,
) -> str:
    validate_target(target, now=now)
    text = workflow_path.read_text(encoding="utf-8")
    matches = list(CRON_RE.finditer(text))
    if not matches:
        raise ValueError(f"could not find a schedule cron line in {workflow_path}")
    first = matches[0]
    cron = cron_for(target)
    updated = text[: first.start(2)] + cron + text[first.end(2) :]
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
