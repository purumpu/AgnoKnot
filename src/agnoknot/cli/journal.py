"""Operation journal: JSON Lines, every record chained to the previous one by SHA-256."""

from __future__ import annotations

import fcntl
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


class JournalError(Exception):
    """The journal file is missing or has a line that is not a JSON object."""


def canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(record: dict) -> str:
    """hash = SHA-256 of the canonical record without its hash field (prev_hash included)."""
    return hashlib.sha256(canonical({k: v for k, v in record.items() if k != "hash"})).hexdigest()


def _parse(lines: list[str]) -> list[dict]:
    records = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            raise JournalError(f"line {number} is not JSON") from None
        if not isinstance(record, dict):
            raise JournalError(f"line {number} is not a record")
        records.append(record)
    return records


def append(path: str | Path, record: dict) -> dict:
    """Add time, prev_hash and hash to record and append it under an exclusive lock."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        previous = _parse(f.read().splitlines())
        full = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), **record,
                "prev_hash": previous[-1]["hash"] if previous else GENESIS}
        full["hash"] = digest(full)
        f.write(json.dumps(full, ensure_ascii=False, sort_keys=True) + "\n")
        f.flush()
    return full


def read(path: str | Path) -> list[dict]:
    try:
        return _parse(Path(path).read_text(encoding="utf-8").splitlines())
    except OSError as exc:
        raise JournalError(f"cannot read {path}: {exc.strerror}") from None


def verify(records: list[dict]) -> tuple[int, str] | None:
    """The 1-based number of the first broken record and the reason, or None for an intact chain.

    A changed record fails its own hash; a removed or reordered record breaks prev_hash of the next.
    """
    previous = GENESIS
    for number, record in enumerate(records, 1):
        if record.get("hash") != digest(record):
            return number, "the record was changed: its hash does not match"
        if record.get("prev_hash") != previous:
            return number, "the chain is broken: prev_hash does not match the previous record"
        previous = record["hash"]
    return None


def last_deployed_commit(records: list[dict]) -> str | None:
    """Commit of the last deployment with the status deployed: the base of the incremental check."""
    for record in reversed(records):
        if record.get("operation") == "deploy" and record.get("result") == "deployed":
            return record.get("commit")
    return None
