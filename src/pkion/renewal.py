"""Certificate renewal: re-issue from a fresh key with identity continuity checks."""
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from . import store
from .audit import record_event
from .ca import load_certificate
from .issuance import issue_certificate


def _public_key_bytes(cert_or_csr) -> bytes:
    return cert_or_csr.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _san_markers(san: x509.SubjectAlternativeName) -> set[tuple[str, str]]:
    return {(type(name).__name__, str(name)) for name in san}


def _old_sans(cert: x509.Certificate) -> set[tuple[str, str]]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return set()
    return _san_markers(san)


def renew_certificate(pki_dir: Path, serial: int, csr_pem: bytes,
                      days: int | None = None, vault_client=None) -> x509.Certificate:
    """Renew an issued certificate from a new CSR carrying a new key.

    Continuity rules: the old certificate must exist, be unrevoked, and not
    already renewed. The CSR must use a different key, keep the original
    common name (when the old certificate has one), and request a SAN set that
    is a subset of the original. The issuance profile (kind, validity, and
    optional extension URLs) is carried over from the stored metadata.
    """
    entry = store.get_certificate(pki_dir, serial)
    if entry is None:
        raise ValueError(f"certificate serial {serial} not found")
    if entry["revoked"]:
        raise ValueError(f"certificate serial {serial} is revoked; refusing to renew")
    if entry["renewed_by"]:
        raise ValueError(
            f"certificate serial {serial} was already renewed by {entry['renewed_by']}"
        )
    try:
        old_cert = load_certificate(pki_dir / "issued" / f"{serial}.crt")
    except FileNotFoundError:
        raise ValueError(f"issued certificate file for serial {serial} is missing") from None

    csr = x509.load_pem_x509_csr(csr_pem)
    if _public_key_bytes(csr) == _public_key_bytes(old_cert):
        raise ValueError("renewal requires a new key; the CSR reuses the old certificate's key")

    try:
        csr_san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise ValueError("renewal CSR must include at least one SAN") from None
    new_markers = _san_markers(csr_san)
    old_markers = _old_sans(old_cert)
    if not new_markers <= old_markers:
        extra = ", ".join(f"{kind}:{value}" for kind, value in sorted(new_markers - old_markers))
        raise ValueError(f"renewal CSR adds SANs outside the original profile: {extra}")

    old_cn = old_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    new_cn = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if old_cn and (not new_cn or new_cn[0].value != old_cn[0].value):
        raise ValueError("renewal CSR must keep the original common name")

    profile = entry["profile"]
    cert = issue_certificate(
        pki_dir,
        csr_pem,
        kind=entry["kind"],
        days=days if days is not None else int(profile.get("days", 90)),
        crl_url=profile.get("crl_url"),
        ca_url=profile.get("ca_url"),
        policy_oid=profile.get("policy_oid"),
        vault_client=vault_client,
    )
    store.mark_renewed(pki_dir, serial, cert.serial_number)
    record_event(pki_dir, "renew", old_serial=str(serial), new_serial=str(cert.serial_number))
    return cert
