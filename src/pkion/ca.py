"""Local educational CA primitives. Not suitable for production use."""
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.x509.oid import NameOID

from . import store
from .audit import record_event

SupportedPrivateKey = (
    rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
    | ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey
)
SupportedPublicKey = (
    rsa.RSAPublicKey | ec.EllipticCurvePublicKey
    | ed25519.Ed25519PublicKey | ed448.Ed448PublicKey
)
_SUPPORTED_PRIVATE_KEYS = (
    rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey,
    ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey,
)


def _key_password() -> bytes | None:
    """Optional CA key passphrase from the environment (demo key protection)."""
    password = os.environ.get("PKION_CA_KEY_PASSWORD")
    return password.encode() if password else None


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _write_private_key(path: Path, key: PrivateKeyTypes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    password = _key_password()
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()  # Demo only: use protected key storage in production.
    )
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption,
    ))
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _write_cert(path: Path, cert: x509.Certificate) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def create_ca(subject: str, key_path: Path, cert_path: Path,
              issuer_key: SupportedPrivateKey | None = None,
              issuer_cert: x509.Certificate | None = None,
              days: int = 3650) -> x509.Certificate:
    """Create a self-signed root if issuer is omitted; otherwise create an intermediate."""
    if (issuer_key is None) != (issuer_cert is None):
        raise ValueError("issuer_key and issuer_cert must be provided together")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    signing_key = issuer_key or key
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer_cert.subject if issuer_cert else _name(subject))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=1 if issuer_cert is None else 0),
            critical=True,
        )
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        # For a self-signed root this makes AKI equal SKI, which strict path
        # builders expect; for an intermediate it links to the root.
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()),
            critical=False,
        )
    )
    cert = builder.sign(signing_key, hashes.SHA256())
    _write_private_key(key_path, key)
    _write_cert(cert_path, cert)
    return cert


def load_private_key(path: Path) -> SupportedPrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=_key_password())
    if not isinstance(key, _SUPPORTED_PRIVATE_KEYS):
        raise TypeError(f"unsupported CA private key type: {type(key).__name__}")
    return key


def load_certificate(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def initialize_pki(out: Path, *, overwrite: bool = False) -> None:
    """Create a demo root + issuing CA and the working directories.

    Refuses to touch a non-empty directory unless ``overwrite`` is set, since
    regenerating the CAs silently invalidates every issued certificate.
    """
    if out.exists() and (not out.is_dir() or any(out.iterdir())) and not overwrite:
        raise FileExistsError(f"{out} is not empty; pass overwrite=True to reinitialize")
    root = out / "root"
    issuing = out / "issuing"
    root_cert = create_ca("PKIon Demo Root CA", root / "ca.key", root / "ca.crt", days=3650)
    root_key = load_private_key(root / "ca.key")
    issuing_cert = create_ca("PKIon Demo Issuing CA", issuing / "ca.key", issuing / "ca.crt",
                             issuer_key=root_key, issuer_cert=root_cert, days=1825)
    (out / "issued").mkdir(parents=True, exist_ok=True)
    (out / "revoked").mkdir(parents=True, exist_ok=True)
    store.initialize(out)
    (out / "chain.pem").write_bytes(
        issuing_cert.public_bytes(serialization.Encoding.PEM)
        + root_cert.public_bytes(serialization.Encoding.PEM)
    )
    record_event(out, "initialize")
