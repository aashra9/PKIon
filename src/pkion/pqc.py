"""Post-quantum experiments: ML-DSA, ML-KEM, and traditional comparisons.

These helpers are deliberately isolated from the CA path. ML-KEM is a key
encapsulation mechanism used for key establishment; it cannot sign
certificates. ML-DSA is the signature scheme relevant to X.509.

ML-DSA/ML-KEM use `cryptography` when the installed version provides them,
with optional cross-checks through liboqs-python (install extra: `pqc`).
"""
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    padding,
    rsa,
    x25519,
)
from cryptography.x509.oid import NameOID

try:  # depends on the installed cryptography version
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover
    mldsa = None  # type: ignore[assignment]

try:  # depends on the installed cryptography version
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:  # pragma: no cover
    mlkem = None  # type: ignore[assignment]

try:  # optional native dependency
    import oqs
except ImportError:  # pragma: no cover
    oqs = None


MESSAGE = b"PKIon PQC experiment"

SIGNATURE_ALGORITHMS = ("Ed25519", "ECDSA-P256", "RSA-3072",
                        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
KEM_ALGORITHMS = ("X25519", "ML-KEM-768", "ML-KEM-1024")


class PqcUnavailableError(RuntimeError):
    """Raised when no available backend supports the requested algorithm."""


def _mldsa_key_class(algorithm: str):
    if mldsa is None:
        return None
    return getattr(mldsa, algorithm.replace("-", "") + "PrivateKey", None)


def _mlkem_key_class(algorithm: str):
    if mlkem is None:
        return None
    return getattr(mlkem, algorithm.replace("-", "") + "PrivateKey", None)


def _mldsa_algorithms() -> list[str]:
    algorithms = [name for name in SIGNATURE_ALGORITHMS if _mldsa_key_class(name) is not None]
    if oqs is not None:
        algorithms += [m for m in oqs.get_enabled_sig_mechanisms() if "ML-DSA" in m]
    return sorted(set(algorithms))


def _mlkem_algorithms() -> list[str]:
    algorithms = [name for name in KEM_ALGORITHMS if _mlkem_key_class(name) is not None]
    if oqs is not None:
        algorithms += [m for m in oqs.get_enabled_kem_mechanisms() if "ML-KEM" in m]
    return sorted(set(algorithms))


def capabilities() -> dict:
    """Describe which PQC backends and algorithms are available."""
    return {
        "cryptography_mldsa": mldsa is not None,
        "cryptography_mlkem": mlkem is not None,
        "liboqs_python": oqs is not None,
        "liboqs_version": oqs.oqs_version() if oqs else None,
        "mldsa_algorithms": _mldsa_algorithms(),
        "mlkem_algorithms": _mlkem_algorithms(),
    }


def mldsa_sign_verify(algorithm: str = "ML-DSA-65", message: bytes = MESSAGE,
                      backend: str = "auto") -> bool:
    """Sign and verify a message, returning True when verification succeeds."""
    if backend in {"auto", "cryptography"}:
        key_class = _mldsa_key_class(algorithm)
        if key_class is not None:
            key = key_class.generate()
            signature = key.sign(message)
            key.public_key().verify(signature, message)
            return True
    if backend in {"auto", "liboqs"} and oqs is not None:
        with oqs.Signature(algorithm) as signer:
            public_key = signer.generate_keypair()
            signature = signer.sign(message)
        with oqs.Signature(algorithm) as verifier:
            return verifier.verify(message, signature, public_key)
    raise PqcUnavailableError(
        f"{algorithm} is unavailable; upgrade cryptography or install the 'pqc' extra (liboqs)"
    )


def mlkem_roundtrip(algorithm: str = "ML-KEM-768", backend: str = "auto") -> bool:
    """Encapsulate and decapsulate a shared secret, checking both sides match."""
    if backend in {"auto", "cryptography"}:
        key_class = _mlkem_key_class(algorithm)
        if key_class is not None:
            key = key_class.generate()
            shared_secret, ciphertext = key.public_key().encapsulate()
            return key.decapsulate(ciphertext) == shared_secret
    if backend in {"auto", "liboqs"} and oqs is not None:
        with oqs.KeyEncapsulation(algorithm) as kem:
            public_key = kem.generate_keypair()
            ciphertext, shared_secret = kem.encap_secret(public_key)
            return kem.decap_secret(ciphertext) == shared_secret
    raise PqcUnavailableError(
        f"{algorithm} is unavailable; upgrade cryptography or install the 'pqc' extra (liboqs)"
    )


def mldsa_certificate_experiment(algorithm: str = "ML-DSA-65") -> dict:
    """Create and verify a self-signed ML-DSA X.509 certificate."""
    key_class = _mldsa_key_class(algorithm)
    if key_class is None:
        raise PqcUnavailableError(
            f"{algorithm} X.509 experiments need a cryptography version with ML-DSA"
        )
    key = key_class.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"PKIon {algorithm} experiment")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, None)
    )
    try:
        cert.verify_directly_issued_by(cert)
        verified = True
    except (InvalidSignature, ValueError):
        verified = False
    return {
        "algorithm": algorithm,
        "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
        "certificate_bytes": len(cert.public_bytes(serialization.Encoding.DER)),
        "self_signature_valid": verified,
    }


@dataclass(frozen=True)
class SignatureBenchmark:
    algorithm: str
    backend: str
    public_key_bytes: int | None
    signature_bytes: int
    sign_ms: float
    verify_ms: float
    sign_ops_per_second: float
    verify_ops_per_second: float


@dataclass(frozen=True)
class KemBenchmark:
    algorithm: str
    backend: str
    public_key_bytes: int | None
    ciphertext_bytes: int
    encaps_ms: float
    decaps_ms: float
    encaps_ops_per_second: float
    decaps_ops_per_second: float


def _time(function, iterations: int):
    """Return (average seconds per call, last result)."""
    start = time.perf_counter()
    result = None
    for _ in range(iterations):
        result = function()
    return (time.perf_counter() - start) / iterations, result


def _signature_functions(algorithm: str):
    """Return (backend, public_key_bytes, sign, verify) for an algorithm."""
    if algorithm == "RSA-3072":
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        rsa_public = rsa_key.public_key()
        public_bytes = len(rsa_public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        return ("cryptography", public_bytes,
                lambda: rsa_key.sign(MESSAGE, padding.PKCS1v15(), hashes.SHA256()),
                lambda sig: rsa_public.verify(
                    sig, MESSAGE, padding.PKCS1v15(), hashes.SHA256()))
    if algorithm == "ECDSA-P256":
        ec_key = ec.generate_private_key(ec.SECP256R1())
        ec_public = ec_key.public_key()
        public_bytes = len(ec_public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ))
        return ("cryptography", public_bytes,
                lambda: ec_key.sign(MESSAGE, ec.ECDSA(hashes.SHA256())),
                lambda sig: ec_public.verify(sig, MESSAGE, ec.ECDSA(hashes.SHA256())))
    if algorithm == "Ed25519":
        ed_key = ed25519.Ed25519PrivateKey.generate()
        ed_public = ed_key.public_key()
        public_bytes = len(ed_public.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ))
        return ("cryptography", public_bytes,
                lambda: ed_key.sign(MESSAGE),
                lambda sig: ed_public.verify(sig, MESSAGE))
    key_class = _mldsa_key_class(algorithm)
    if key_class is not None:
        mldsa_key = key_class.generate()
        mldsa_public = mldsa_key.public_key()
        return ("cryptography", len(mldsa_public.public_bytes_raw()),
                lambda: mldsa_key.sign(MESSAGE),
                lambda sig: mldsa_public.verify(sig, MESSAGE))
    if oqs is not None:
        signer = oqs.Signature(algorithm)
        public_key = signer.generate_keypair()
        verifier = oqs.Signature(algorithm)
        return ("liboqs", len(public_key),
                lambda: signer.sign(MESSAGE),
                lambda sig: verifier.verify(MESSAGE, sig, public_key))
    raise PqcUnavailableError(f"{algorithm} is unavailable in this environment")


def _benchmark_signature(algorithm: str, iterations: int) -> SignatureBenchmark:
    backend, public_bytes, sign, verify = _signature_functions(algorithm)
    sign_seconds, signature = _time(sign, iterations)
    verify_seconds, _ = _time(lambda: verify(signature), iterations)
    return SignatureBenchmark(
        algorithm=algorithm,
        backend=backend,
        public_key_bytes=public_bytes,
        signature_bytes=len(signature),
        sign_ms=sign_seconds * 1000,
        verify_ms=verify_seconds * 1000,
        sign_ops_per_second=1 / sign_seconds,
        verify_ops_per_second=1 / verify_seconds,
    )


def _kem_functions(algorithm: str):
    """Return (backend, public_key_bytes, ciphertext_bytes, encaps, decaps)."""
    if algorithm == "X25519":
        private = x25519.X25519PrivateKey.generate()
        peer = x25519.X25519PrivateKey.generate().public_key()
        # X25519 is a Diffie-Hellman agreement, not a KEM: both directions
        # cost one exchange and the "ciphertext" is the 32-byte peer key.
        return ("cryptography", 32, 32,
                lambda: private.exchange(peer),
                lambda ciphertext: private.exchange(peer))
    key_class = _mlkem_key_class(algorithm)
    if key_class is not None:
        key = key_class.generate()
        public = key.public_key()
        return ("cryptography", len(public.public_bytes_raw()), None,
                public.encapsulate,
                key.decapsulate)
    if oqs is not None:
        kem = oqs.KeyEncapsulation(algorithm)
        public_key = kem.generate_keypair()
        return ("liboqs", len(public_key), None,
                lambda: kem.encap_secret(public_key),
                kem.decap_secret)
    raise PqcUnavailableError(f"{algorithm} is unavailable in this environment")


def _benchmark_kem(algorithm: str, iterations: int) -> KemBenchmark:
    backend, public_bytes, ciphertext_bytes, encaps, decaps = _kem_functions(algorithm)
    encaps_seconds, result = _time(encaps, iterations)
    # KEMs return (shared_secret, ciphertext); X25519 returns just the secret.
    secret, ciphertext = result if isinstance(result, tuple) else (result, result)
    decaps_seconds, recovered = _time(lambda: decaps(ciphertext), iterations)
    if recovered != secret:
        raise RuntimeError(f"{algorithm} failed its encapsulation round-trip")
    return KemBenchmark(
        algorithm=algorithm,
        backend=backend,
        public_key_bytes=public_bytes,
        ciphertext_bytes=ciphertext_bytes if ciphertext_bytes is not None else len(ciphertext),
        encaps_ms=encaps_seconds * 1000,
        decaps_ms=decaps_seconds * 1000,
        encaps_ops_per_second=1 / encaps_seconds,
        decaps_ops_per_second=1 / decaps_seconds,
    )


def benchmark_signatures(iterations: int = 25) -> list[SignatureBenchmark]:
    """Time signing and verification for traditional and ML-DSA algorithms."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    results = []
    for algorithm in SIGNATURE_ALGORITHMS:
        try:
            results.append(_benchmark_signature(algorithm, iterations))
        except PqcUnavailableError:
            continue
    return results


def benchmark_kems(iterations: int = 25) -> list[KemBenchmark]:
    """Time encapsulation and decapsulation for X25519 and ML-KEM."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    results = []
    for algorithm in KEM_ALGORITHMS:
        try:
            results.append(_benchmark_kem(algorithm, iterations))
        except PqcUnavailableError:
            continue
    return results


def as_dicts(rows) -> list[dict]:
    """Convert benchmark dataclasses to plain dicts (for JSON output)."""
    return [asdict(row) for row in rows]
