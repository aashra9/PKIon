import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from pkion import pqc


def test_capabilities_shape():
    caps = pqc.capabilities()
    assert {"cryptography_mldsa", "cryptography_mlkem", "liboqs_python",
            "mldsa_algorithms", "mlkem_algorithms"} <= set(caps)


@pytest.mark.skipif(pqc.mldsa is None, reason="cryptography without ML-DSA")
@pytest.mark.parametrize("algorithm", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_mldsa_sign_verify(algorithm):
    assert pqc.mldsa_sign_verify(algorithm)


@pytest.mark.skipif(pqc.mldsa is None, reason="cryptography without ML-DSA")
def test_mldsa_rejects_tampered_signature():
    key = mldsa.MLDSA65PrivateKey.generate()
    signature = key.sign(b"message")
    with pytest.raises(InvalidSignature):
        key.public_key().verify(signature, b"tampered")


@pytest.mark.skipif(pqc.mlkem is None, reason="cryptography without ML-KEM")
@pytest.mark.parametrize("algorithm", ["ML-KEM-768", "ML-KEM-1024"])
def test_mlkem_roundtrip(algorithm):
    assert pqc.mlkem_roundtrip(algorithm)


@pytest.mark.skipif(pqc.oqs is None, reason="liboqs-python not installed")
def test_liboqs_mldsa():  # pragma: no cover - needs liboqs
    assert pqc.mldsa_sign_verify("ML-DSA-65", backend="liboqs")


@pytest.mark.skipif(pqc.oqs is None, reason="liboqs-python not installed")
def test_liboqs_mlkem():  # pragma: no cover - needs liboqs
    assert pqc.mlkem_roundtrip("ML-KEM-768", backend="liboqs")


@pytest.mark.skipif(pqc.mldsa is None, reason="cryptography without ML-DSA")
def test_mldsa_certificate_experiment():
    result = pqc.mldsa_certificate_experiment()
    assert result["self_signature_valid"] is True
    assert result["certificate_bytes"] > 1000


def test_signature_benchmark_includes_pqc():
    rows = pqc.benchmark_signatures(iterations=2)
    algorithms = {row.algorithm for row in rows}
    assert {"RSA-3072", "ECDSA-P256", "Ed25519"} <= algorithms
    assert all(row.sign_ms > 0 and row.verify_ms > 0 for row in rows)
    if pqc.mldsa is not None:
        assert "ML-DSA-65" in algorithms


def test_kem_benchmark():
    rows = pqc.benchmark_kems(iterations=2)
    algorithms = {row.algorithm for row in rows}
    assert "X25519" in algorithms
    assert all(row.encaps_ms > 0 and row.decaps_ms > 0 for row in rows)


def test_benchmark_rejects_bad_iterations():
    with pytest.raises(ValueError):
        pqc.benchmark_signatures(0)
    with pytest.raises(ValueError):
        pqc.benchmark_kems(0)
