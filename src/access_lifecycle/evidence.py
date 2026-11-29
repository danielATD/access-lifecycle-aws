"""Append-only evidence log, one JSON object per line.

Each record describes one change: when, who made it (the STS caller identity),
what was done, to which user, the state before and after, and the ticket.

The tool never reads or creates secrets, but the log is evidence that leaves the
machine, so every record is checked before it is written. A record that has a
field named like a secret, or a value shaped like an AWS secret access key, is
refused with an error instead of being written.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SECRET_FIELD_NAMES = {
    "secretaccesskey",
    "secret_access_key",
    "password",
    "sessiontoken",
    "session_token",
    "servicepassword",
    "privatekey",
    "private_key",
}
# AWS secret access keys are 40 characters of base64. Nothing this tool logs
# (names, ARNs, key IDs, dates, tickets) has that shape.
_SECRET_VALUE = re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")


class SecretInEvidenceError(ValueError):
    pass


def check_no_secret(value: Any, path: str = "record") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in _SECRET_FIELD_NAMES:
                raise SecretInEvidenceError(f"{path}.{key} looks like a secret field")
            check_no_secret(item, f"{path}.{key}")
    elif isinstance(value, list | tuple):
        for index, item in enumerate(value):
            check_no_secret(item, f"{path}[{index}]")
    elif isinstance(value, str) and _SECRET_VALUE.search(value):
        raise SecretInEvidenceError(f"{path} contains a value shaped like a secret key")


class EvidenceLog:
    def __init__(self, path: str | Path, actor: str):
        self.path = Path(path)
        self.actor = actor
        self.written = 0

    def record(
        self,
        action: str,
        target: str,
        before: Any,
        after: Any,
        ticket: str | None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        entry = {
            "time": datetime.now(UTC).isoformat(timespec="seconds"),
            "actor": self.actor,
            "action": action,
            "target": target,
            "before": before,
            "after": after,
            "ticket": ticket,
        }
        if reason:
            entry["reason"] = reason
        check_no_secret(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=False, default=str) + "\n")
        self.written += 1
        return entry


def read_log(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
