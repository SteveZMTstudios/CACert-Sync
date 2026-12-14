#!/usr/bin/env python3
"""One-shot retry state for degraded certificate builds.

A degraded build is still a successful build, so it cannot be retried by the
failure path alone.  The first degraded run writes a state file and rewrites a
single dormant cron entry to the exact retry minute.  The retry cron fires
once; success clears both, a second degraded result opens an issue.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Optional

SCHEMA = "cacert-sync/degraded-retry/v1"
STATE_RELATIVE = Path(".github/degraded-retry.json")
RETRY_DELAY = datetime.timedelta(hours=6)
RETRY_TOLERANCE = datetime.timedelta(minutes=1)
CRON_RE = re.compile(r"^(\s*-\s*cron:\s*)'([^']*)'", re.MULTILINE)


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _format_time(value: datetime.datetime) -> str:
    return value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value: str) -> datetime.datetime:
    return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc
    )


def _round_up_minute(value: datetime.datetime) -> datetime.datetime:
    truncated = value.replace(second=0, microsecond=0)
    return truncated if value == truncated else truncated + datetime.timedelta(minutes=1)


def _state_path(root: Path) -> Path:
    return root / STATE_RELATIVE


def _cron_for(value: datetime.datetime) -> str:
    return f"{value.minute} {value.hour} {value.day} {value.month} *"


def set_retry_cron(workflow_path: Optional[Path], retry_at: datetime.datetime) -> bool:
    """Rewrite the single schedule cron to the exact retry minute."""
    if workflow_path is None or not workflow_path.is_file():
        return False
    text = workflow_path.read_text(encoding="utf-8")
    matches = list(CRON_RE.finditer(text))
    if not matches:
        raise ValueError(f"could not find a schedule cron line in {workflow_path}")
    match = matches[0]
    cron = _cron_for(retry_at)
    updated = text[: match.start(2)] + cron + text[match.end(2) :]
    if updated != text:
        workflow_path.write_text(updated, encoding="utf-8")
    return updated != text


def load_state(root: Path) -> Optional[Dict[str, Any]]:
    path = _state_path(root)
    if not path.is_file():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"schema": SCHEMA, "attempt": 0, "retry_at": _format_time(_utc_now())}
    if not isinstance(state, dict):
        return {"schema": SCHEMA, "attempt": 0, "retry_at": _format_time(_utc_now())}
    return state


def clear_state(root: Path) -> bool:
    path = _state_path(root)
    if path.exists():
        path.unlink()
        return True
    return False


def due(root: Path, force: bool) -> Dict[str, Any]:
    state = load_state(root)
    if not state:
        return {"retry": False, "state": False, "retry_at": None}
    retry_at = state.get("retry_at")
    try:
        retry_due = _utc_now() + RETRY_TOLERANCE >= _parse_time(str(retry_at))
    except Exception:
        retry_due = True
    return {
        "retry": bool(force or retry_due),
        "state": True,
        "retry_at": retry_at,
        "attempt": state.get("attempt", 1),
    }


def after_build(
    root: Path,
    retry: bool,
    evidence_path: Path,
    workflow_path: Optional[Path] = None,
) -> Dict[str, Any]:
    degraded = False
    evidence: Dict[str, Any] = {}
    if evidence_path.is_file():
        try:
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
            degraded = bool((evidence.get("build") or {}).get("revocation_degraded"))
        except Exception:
            degraded = True

    state = load_state(root)
    common = {
        "degraded": degraded,
        "retry": retry,
        "create_issue": False,
        "scheduled": False,
        "attempt": state.get("attempt", 1) if state else 1,
        "errors": list((evidence.get("build") or {}).get("revocation_errors") or []),
        "run_url": (evidence.get("build") or {}).get("run_url", ""),
    }

    if not degraded:
        common["cleared"] = clear_state(root)
        return common

    if state and retry:
        clear_state(root)
        common["create_issue"] = True
        common["attempt"] = int(state.get("attempt", 1)) + 1
        return common

    if state:
        # A degraded state exists but this run was not the retry (for example,
        # the next-update cron fired first).  Keep the existing deadline.
        common["scheduled"] = True
        return common

    now = _utc_now()
    retry_at = _round_up_minute(now + RETRY_DELAY)
    state = {
        "schema": SCHEMA,
        "attempt": 1,
        "retry_at": _format_time(retry_at),
        "created_at": _format_time(now),
        "run_url": (evidence.get("build") or {}).get("run_url", ""),
        "source_commit": (evidence.get("build") or {}).get("source_commit", ""),
        "errors": common["errors"],
    }
    path = _state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    set_retry_cron(workflow_path, retry_at)
    common["scheduled"] = True
    common["retry_at"] = state["retry_at"]
    return common


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", default=".", help="repository root")
    common.add_argument(
        "--workflow",
        default="",
        help="workflow file whose degraded-retry cron should be rewritten",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    due_parser = sub.add_parser("due", parents=[common])
    due_parser.add_argument("--force", action="store_true", help="treat a manual run as the retry")

    after_parser = sub.add_parser("after-build", parents=[common])
    after_parser.add_argument("--retry", choices=("true", "false"), required=True)
    after_parser.add_argument(
        "--evidence",
        default="certs/provenance/evidence.json",
        help="evidence.json written by the build",
    )

    sub.add_parser("clear", parents=[common])

    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    workflow = (root / args.workflow).resolve() if args.workflow else None

    if args.command == "due":
        result = due(root, force=args.force)
    elif args.command == "after-build":
        result = after_build(
            root,
            retry=args.retry == "true",
            evidence_path=(root / args.evidence).resolve(),
            workflow_path=workflow,
        )
    else:
        result = {"cleared": clear_state(root)}

    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
