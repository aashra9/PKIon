"""Revocation registry (SQLite-backed) and CRL generation for the demo."""
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from . import store
from .audit import record_event
from .ca import load_certificate, load_private_key

REASONS: dict[str, x509.ReasonFlags] = {
    "unspecified": x509.ReasonFlags.unspecified,
    "key_compromise": x509.ReasonFlags.key_compromise,
    "ca_compromise": x509.ReasonFlags.ca_compromise,
    "affiliation_changed": x509.ReasonFlags.affiliation_changed,
    "superseded": x509.ReasonFlags.superseded,
    "cessation_of_operation": x509.ReasonFlags.cessation_of_operation,
    "certificate_hold": x509.ReasonFlags.certificate_hold,
    "privilege_withdrawn": x509.ReasonFlags.privilege_withdrawn,
    "aa_compromise": x509.ReasonFlags.aa_compromise,
}


def revoke(pki_dir: Path, serial: int, reason: str = "unspecified") -> dict:
    """Revoke an issued certificate and return the stored entry.

    Repeated calls are no-ops that keep the first revocation date and reason.
    """
    if reason not in REASONS:
        raise ValueError(f"unknown reason {reason!r}; choose from {', '.join(sorted(REASONS))}")
    entry = store.revoke_certificate(pki_dir, serial, reason)
    if entry is None:
        raise ValueError(f"certificate serial {serial} was not issued by this PKI")
    record_event(pki_dir, "revoke", serial=str(serial), reason=entry["reason"])
    return entry


def is_revoked(pki_dir: Path, serial: int) -> bool:
    return store.is_revoked(pki_dir, serial)


def revoked_serials(pki_dir: Path) -> set[int]:
    return store.revoked_serials(pki_dir)


def generate_crl(pki_dir: Path,
                 encoding: serialization.Encoding = serialization.Encoding.PEM) -> bytes:
    """Build a CRL signed by the issuing CA, with a persisted CRL number and AKI."""
    ca_key = load_private_key(pki_dir / "issuing" / "ca.key")
    ca_cert = load_certificate(pki_dir / "issuing" / "ca.crt")
    now = datetime.now(UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(now + timedelta(days=1))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(x509.CRLNumber(store.next_crl_number(pki_dir)), critical=False)
    )
    for serial, details in store.revocations(pki_dir).items():
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(serial))
            .revocation_date(datetime.fromisoformat(details["revoked_at"]))
        )
        reason = REASONS.get(details.get("reason", "unspecified"))
        if reason is not None:
            entry = entry.add_extension(x509.CRLReason(reason), critical=False)
        builder = builder.add_revoked_certificate(entry.build())
    crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    return crl.public_bytes(encoding)
