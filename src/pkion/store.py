"""SQLite metadata store for issued certificates, revocations, and CRL numbers."""
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509

_SCHEMA = """
CREATE TABLE IF NOT EXISTS certificates (
    serial TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    kind TEXT NOT NULL,
    sans TEXT NOT NULL,
    not_valid_before TEXT NOT NULL,
    not_valid_after TEXT NOT NULL,
    issued_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocations (
    serial TEXT PRIMARY KEY REFERENCES certificates(serial),
    revoked_at TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_JOIN_QUERY = """
SELECT c.serial, c.subject, c.kind, c.sans, c.not_valid_before, c.not_valid_after,
       c.issued_at, r.revoked_at, r.reason
FROM certificates c
LEFT JOIN revocations r ON r.serial = c.serial
"""


def store_path(pki_dir: Path) -> Path:
    return pki_dir / "metadata.sqlite3"


@contextmanager
def _connect(pki_dir: Path) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(store_path(pki_dir), timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript(_SCHEMA)
        with conn:
            yield conn
    finally:
        conn.close()


def initialize(pki_dir: Path) -> None:
    """Create the database and schema if they do not exist."""
    with _connect(pki_dir):
        pass


def record_certificate(pki_dir: Path, cert: x509.Certificate, kind: str,
                       sans: list[str]) -> None:
    with _connect(pki_dir) as conn:
        conn.execute(
            "INSERT INTO certificates"
            "(serial, subject, kind, sans, not_valid_before, not_valid_after, issued_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                str(cert.serial_number),
                cert.subject.rfc4514_string(),
                kind,
                json.dumps(sans),
                cert.not_valid_before_utc.isoformat(),
                cert.not_valid_after_utc.isoformat(),
                datetime.now(UTC).isoformat(),
            ),
        )


def _row_to_dict(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["sans"] = json.loads(data["sans"])
    data["revoked"] = data["revoked_at"] is not None
    return data


def list_certificates(pki_dir: Path) -> list[dict]:
    if not store_path(pki_dir).exists():
        return []
    with _connect(pki_dir) as conn:
        rows = conn.execute(_JOIN_QUERY + " ORDER BY c.issued_at, c.serial").fetchall()
    return [_row_to_dict(row) for row in rows]


def get_certificate(pki_dir: Path, serial: int) -> dict | None:
    if not store_path(pki_dir).exists():
        return None
    with _connect(pki_dir) as conn:
        row = conn.execute(_JOIN_QUERY + " WHERE c.serial = ?", (str(serial),)).fetchone()
    return _row_to_dict(row) if row else None


def revoke_certificate(pki_dir: Path, serial: int, reason: str) -> dict | None:
    """Revoke an issued serial. Returns the stored entry, keeping the first one.

    Returns None when the serial is unknown. Concurrent calls are safe:
    SQLite serializes the write and INSERT OR IGNORE keeps the first entry.
    """
    with _connect(pki_dir) as conn:
        exists = conn.execute(
            "SELECT 1 FROM certificates WHERE serial = ?", (str(serial),)
        ).fetchone()
        if exists is None:
            return None
        conn.execute(
            "INSERT OR IGNORE INTO revocations(serial, revoked_at, reason) VALUES (?, ?, ?)",
            (str(serial), datetime.now(UTC).isoformat(), reason),
        )
        row = conn.execute(
            "SELECT revoked_at, reason FROM revocations WHERE serial = ?", (str(serial),)
        ).fetchone()
    return dict(row)


def revocations(pki_dir: Path) -> dict[str, dict]:
    if not store_path(pki_dir).exists():
        return {}
    with _connect(pki_dir) as conn:
        rows = conn.execute(
            "SELECT serial, revoked_at, reason FROM revocations ORDER BY revoked_at"
        ).fetchall()
    return {
        row["serial"]: {"revoked_at": row["revoked_at"], "reason": row["reason"]}
        for row in rows
    }


def revoked_serials(pki_dir: Path) -> set[int]:
    return {int(serial) for serial in revocations(pki_dir)}


def is_revoked(pki_dir: Path, serial: int) -> bool:
    return str(serial) in revocations(pki_dir)


def next_crl_number(pki_dir: Path) -> int:
    """Increment and return the CRL number inside a single transaction."""
    with _connect(pki_dir) as conn:
        row = conn.execute("SELECT value FROM metadata WHERE key = 'crl_number'").fetchone()
        number = int(row["value"]) + 1 if row else 1
        conn.execute(
            "INSERT INTO metadata(key, value) VALUES ('crl_number', ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(number),),
        )
    return number
