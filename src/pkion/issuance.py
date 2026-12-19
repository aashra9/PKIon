"""CSR policy checks and end-entity certificate issuance."""
from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import store
from .audit import record_event
from .ca import load_certificate, load_private_key

if TYPE_CHECKING:
    from .vault import VaultPkiClient

MIN_RSA_KEY_SIZE = 2048
MIN_EC_KEY_SIZE = 256
MAX_VALIDITY_DAYS = 3650


def _check_public_key(public_key: PublicKeyTypes) -> None:
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < MIN_RSA_KEY_SIZE:
            raise ValueError(f"RSA keys must be at least {MIN_RSA_KEY_SIZE} bits")
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.key_size < MIN_EC_KEY_SIZE:
            raise ValueError(f"EC keys must be at least {MIN_EC_KEY_SIZE} bits")
    elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return
    elif isinstance(public_key, dsa.DSAPublicKey):
        raise ValueError("DSA keys are not supported")
    else:
        raise ValueError(f"Unsupported public key type: {type(public_key).__name__}")


def _check_csr_policy(csr: x509.CertificateSigningRequest) -> None:
    algorithm = csr.signature_hash_algorithm
    if algorithm is not None and algorithm.name in {"md5", "sha1"}:
        raise ValueError(f"CSR signature hash {algorithm.name} is too weak")
    if not csr.is_signature_valid:
        raise ValueError("CSR signature is invalid")
    _check_public_key(csr.public_key())
    try:
        basic = csr.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return
    if basic.ca:
        raise ValueError(
            "CSR requests a CA certificate; this demo CA only issues end-entity certificates"
        )


def _collect_sans(csr: x509.CertificateSigningRequest, dns_names: Sequence[str],
                  ip_addresses: Sequence[str]) -> list[x509.GeneralName]:
    """Choose SANs from explicit request values, falling back to CSR SANs.

    Explicit names win outright: merging CSR SANs would let a CSR smuggle in
    names the operator never approved. Duplicates are removed.
    """
    try:
        csr_san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        csr_san = None
    explicit: list[x509.GeneralName] = [x509.DNSName(name) for name in dns_names]
    explicit.extend(x509.IPAddress(ip_address(ip)) for ip in ip_addresses)
    items: list[x509.GeneralName] = explicit if explicit else list(csr_san or [])

    seen: set[tuple[str, str]] = set()
    unique: list[x509.GeneralName] = []
    for item in items:
        marker = (type(item).__name__, str(item))
        if marker not in seen:
            seen.add(marker)
            unique.append(item)
    return unique


def _subject(csr: x509.CertificateSigningRequest, common_name: str | None) -> x509.Name:
    if common_name is None:
        return csr.subject
    attributes = [attr for attr in csr.subject if attr.oid != NameOID.COMMON_NAME]
    attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    return x509.Name(attributes)


def issue_certificate(pki_dir: Path, csr_pem: bytes, kind: str = "server",
                      common_name: str | None = None, dns_names: Sequence[str] | None = None,
                      ip_addresses: Sequence[str] | None = None, days: int = 90,
                      crl_url: str | None = None, ca_url: str | None = None,
                      policy_oid: str | None = None,
                      vault_client: VaultPkiClient | None = None) -> x509.Certificate:
    """Apply the demo issuance policy to a CSR and sign an end-entity certificate.

    Signing is local unless ``vault_client`` is given, in which case the
    certificate is issued through Vault's PKI secrets engine instead.
    """
    if kind not in {"server", "client"}:
        raise ValueError("kind must be 'server' or 'client'")
    if not 1 <= days <= MAX_VALIDITY_DAYS:
        raise ValueError(f"days must be between 1 and {MAX_VALIDITY_DAYS}")
    csr = x509.load_pem_x509_csr(csr_pem)
    _check_csr_policy(csr)
    public_key = csr.public_key()

    san_items = _collect_sans(csr, dns_names or [], ip_addresses or [])
    if not san_items:
        # Modern TLS stacks and cryptography's verifier ignore CN and require
        # SAN, so a certificate without one would be unusable.
        raise ValueError("certificates require at least one DNS or IP SAN")

    if vault_client is not None:
        cert = vault_client.sign(
            csr_pem,
            common_name=common_name,
            dns_names=[name.value for name in san_items if isinstance(name, x509.DNSName)],
            ip_addresses=[str(name.value) for name in san_items
                          if isinstance(name, x509.IPAddress)],
            ttl=f"{days * 24}h",
        )
    else:
        ca_key = load_private_key(pki_dir / "issuing" / "ca.key")
        ca_cert = load_certificate(pki_dir / "issuing" / "ca.crt")
        now = datetime.now(UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(_subject(csr, common_name))
            .issuer_name(ca_cert.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=(kind == "server" and isinstance(public_key, rsa.RSAPublicKey)),
                data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False
            ), critical=True)
            .add_extension(x509.ExtendedKeyUsage([
                ExtendedKeyUsageOID.SERVER_AUTH if kind == "server"
                else ExtendedKeyUsageOID.CLIENT_AUTH
            ]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
        )
        if san_items:
            builder = builder.add_extension(x509.SubjectAlternativeName(san_items), critical=False)
        if crl_url:
            builder = builder.add_extension(
                x509.CRLDistributionPoints([
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier(crl_url)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]),
                critical=False,
            )
        if ca_url:
            builder = builder.add_extension(
                x509.AuthorityInformationAccess([
                    x509.AccessDescription(
                        x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                        x509.UniformResourceIdentifier(ca_url),
                    )
                ]),
                critical=False,
            )
        if policy_oid:
            builder = builder.add_extension(
                x509.CertificatePolicies([
                    x509.PolicyInformation(x509.ObjectIdentifier(policy_oid), None)
                ]),
                critical=False,
            )
        cert = builder.sign(ca_key, hashes.SHA256())

    issued_dir = pki_dir / "issued"
    issued_dir.mkdir(parents=True, exist_ok=True)
    (issued_dir / f"{cert.serial_number}.crt").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
    )
    store.record_certificate(
        pki_dir, cert, kind, [str(name) for name in san_items],
        profile={"days": days, "crl_url": crl_url, "ca_url": ca_url, "policy_oid": policy_oid},
    )
    record_event(pki_dir, "issue", serial=str(cert.serial_number), kind=kind,
                 subject=cert.subject.rfc4514_string(),
                 sans=[str(name) for name in san_items])
    return cert
