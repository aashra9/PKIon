"""X.509 chain validation built on cryptography's RFC 5280 verifier, plus CRL checks."""
from datetime import UTC, datetime
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509 import verification

from .ca import SupportedPublicKey


class RevokedCertificateError(ValueError):
    """Raised when a certificate appears on the supplied CRL."""


def _server_subject(hostname: str) -> verification.Subject:
    try:
        return verification.IPAddress(ip_address(hostname))
    except ValueError:
        return verification.DNSName(hostname)


def _supported_public_key(cert: x509.Certificate) -> SupportedPublicKey:
    public_key = cert.public_key()
    if not isinstance(public_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey,
                                   ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        raise ValueError(f"unsupported certificate public key type: {type(public_key).__name__}")
    return public_key


def _check_crl(cert: x509.Certificate, crl: x509.CertificateRevocationList,
               issuer: x509.Certificate) -> None:
    if cert.issuer != crl.issuer:
        raise ValueError("CRL was not issued by the certificate's issuer")
    if not crl.is_signature_valid(_supported_public_key(issuer)):
        raise ValueError("CRL signature is invalid")
    now = datetime.now(UTC)
    if crl.last_update_utc > now:
        raise ValueError("CRL is not yet valid")
    if crl.next_update_utc is not None and crl.next_update_utc < now:
        raise ValueError("CRL has expired")
    entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    if entry is not None:
        raise RevokedCertificateError(f"certificate {cert.serial_number} is revoked")


def verify_chain_or_raise(leaf: x509.Certificate, intermediate: x509.Certificate,
                          root: x509.Certificate, *, hostname: str | None = None,
                          mode: str = "server",
                          crl: x509.CertificateRevocationList | None = None,
                          intermediate_crl: x509.CertificateRevocationList | None = None) -> None:
    """Validate a chain and raise on failure.

    Path validation (signatures, validity dates, CA constraints, EKU, name
    matching) is delegated to cryptography's RFC 5280 verifier with ``root``
    as the trust anchor. ``mode`` selects serverAuth or clientAuth policy;
    server mode requires ``hostname`` so identity is never silently skipped.
    ``crl`` checks the leaf and ``intermediate_crl`` checks the intermediate
    (a root-issued CRL).
    """
    if mode not in {"server", "client"}:
        raise ValueError("mode must be 'server' or 'client'")
    builder = verification.PolicyBuilder().store(verification.Store([root]))
    verifier: verification.ServerVerifier | verification.ClientVerifier
    if mode == "server":
        if hostname is None:
            raise ValueError("hostname is required for server-mode validation")
        verifier = builder.build_server_verifier(_server_subject(hostname))
    else:
        verifier = builder.build_client_verifier()
    verifier.verify(leaf, [intermediate])
    if crl is not None:
        _check_crl(leaf, crl, intermediate)
    if intermediate_crl is not None:
        _check_crl(intermediate, intermediate_crl, root)


def verify_chain(leaf: x509.Certificate, intermediate: x509.Certificate,
                 root: x509.Certificate, *, hostname: str | None = None,
                 mode: str = "server",
                 crl: x509.CertificateRevocationList | None = None,
                 intermediate_crl: x509.CertificateRevocationList | None = None) -> bool:
    """Return True when the chain validates; see :func:`verify_chain_or_raise`."""
    try:
        verify_chain_or_raise(leaf, intermediate, root, hostname=hostname, mode=mode,
                              crl=crl, intermediate_crl=intermediate_crl)
    except (verification.VerificationError, ValueError):
        # RevokedCertificateError is a ValueError subclass.
        return False
    return True
