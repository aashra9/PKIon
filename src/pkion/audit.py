"""Append-only, hash-chained JSON Lines audit log for demo CA operations.

Each event carries the previous event's hash, so edits, deletions, or
reordering are detectable with :func:`verify_audit_log`. This is
tamper-evident, not tamper-proof: an attacker with write access can rewrite
the whole chain. A production CA should ship events to a write-once store.
"""
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

try:  # POSIX advisory locking; Windows appends are best-effort.
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

_READ_CHUNK = 64 * 1024


def audit_log_path(pki_dir: Path) -> Path:
    return pki_dir / "audit.log"


def _last_hash(handle) -> str | None:
    handle.seek(0, os.SEEK_END)
    size = handle.tell()
    if size == 0:
        return None
    handle.seek(max(0, size - _READ_CHUNK))
    last_line = handle.read().strip().splitlines()[-1]
    return json.loads(last_line).get("hash")


def record_event(pki_dir: Path, action: str, **fields: object) -> None:
    """Append one hash-chained JSON event to the audit log and fsync it."""
    path = audit_log_path(pki_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+", encoding="utf-8") as handle:
        if fcntl is not None:
            fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            event = {
                "timestamp": datetime.now(UTC).isoformat(),
                "action": action,
                **fields,
                "prev_hash": _last_hash(handle),
            }
            canonical = json.dumps(event, sort_keys=True, default=str)
            event["hash"] = hashlib.sha256(canonical.encode()).hexdigest()
            handle.write(json.dumps(event, sort_keys=True, default=str) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        finally:
            if fcntl is not None:
                fcntl.flock(handle, fcntl.LOCK_UN)


def verify_audit_log(pki_dir: Path) -> list[str]:
    """Return a list of problems; an empty list means the chain is intact.

    Detects edits, reordering, and removal of events that are followed by
    another event. Truncating the newest events is not detectable without an
    external checkpoint. Logs written before hash chaining existed will report
    mismatches; there is no migration for them.
    """
    path = audit_log_path(pki_dir)
    if not path.exists():
        raise FileNotFoundError(f"no audit log at {path}")
    problems: list[str] = []
    previous: str | None = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"line {number}: not valid JSON")
            continue
        recorded = event.pop("hash", None)
        expected = hashlib.sha256(
            json.dumps(event, sort_keys=True, default=str).encode()
        ).hexdigest()
        if recorded != expected:
            problems.append(f"line {number}: hash mismatch (content changed)")
        if event.get("prev_hash") != previous:
            problems.append(f"line {number}: chain broken (event removed or reordered)")
        previous = recorded
    return problems
