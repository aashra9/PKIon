"""Append-only JSON Lines audit log for demo CA operations.

The log is append-only by convention, not tamper-evident: anyone with write
access to the PKI directory can edit or truncate it. A production CA should
ship events to a write-once, integrity-protected store.
"""
import json
import os
from datetime import UTC, datetime
from pathlib import Path


def audit_log_path(pki_dir: Path) -> Path:
    return pki_dir / "audit.log"


def record_event(pki_dir: Path, action: str, **fields: object) -> None:
    """Append one JSON event to the audit log and fsync it to disk."""
    path = audit_log_path(pki_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    event = {"timestamp": datetime.now(UTC).isoformat(), "action": action, **fields}
    line = json.dumps(event, sort_keys=True, default=str)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()
        os.fsync(handle.fileno())
