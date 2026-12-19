"""Minimal OCSP responder backed by the SQLite inventory."""
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp

from . import store
from .ca import load_certificate, load_private_key
from .revocation import REASONS


def build_ocsp_response(pki_dir: Path, request_der: bytes) -> bytes:
    """Answer the first certificate in an OCSP request from the local inventory.

    Unknown serials get an unsuccessful ``UNAUTHORIZED`` response: the
    ``cryptography`` builder cannot emit a definitive ``UNKNOWN`` status
    without the certificate itself.
    """
    request = ocsp.load_der_ocsp_request(request_der)
    ca_key = load_private_key(pki_dir / "issuing" / "ca.key")
    ca_cert = load_certificate(pki_dir / "issuing" / "ca.crt")

    serial = request.serial_number
    entry = store.get_certificate(pki_dir, serial)
    cert_path = pki_dir / "issued" / f"{serial}.crt"
    if entry is None or not cert_path.exists():
        response = ocsp.OCSPResponseBuilder.build_unsuccessful(
            ocsp.OCSPResponseStatus.UNAUTHORIZED
        )
        return response.public_bytes(serialization.Encoding.DER)

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    now = datetime.now(UTC)
    if entry["revoked"]:
        status = ocsp.OCSPCertStatus.REVOKED
        revocation_time = datetime.fromisoformat(entry["revoked_at"])
        revocation_reason = REASONS.get(entry["reason"])
    else:
        status = ocsp.OCSPCertStatus.GOOD
        revocation_time = None
        revocation_reason = None

    response = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert=cert,
            issuer=ca_cert,
            algorithm=request.hash_algorithm,
            cert_status=status,
            this_update=now - timedelta(minutes=1),
            next_update=now + timedelta(hours=1),
            revocation_time=revocation_time,
            revocation_reason=revocation_reason,
        )
        .responder_id(ocsp.OCSPResponderEncoding.NAME, ca_cert)
        .certificates([ca_cert])
        .sign(ca_key, hashes.SHA256())
    )
    return response.public_bytes(serialization.Encoding.DER)
