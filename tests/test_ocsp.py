from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509 import ocsp

from pkion.ca import initialize_pki, load_certificate
from pkion.issuance import issue_certificate
from pkion.ocsp import build_ocsp_response
from pkion.revocation import revoke


def _request(cert: x509.Certificate, issuer: x509.Certificate) -> bytes:
    return (
        ocsp.OCSPRequestBuilder()
        .add_certificate(cert, issuer, hashes.SHA1())
        .build()
        .public_bytes(serialization.Encoding.DER)
    )


def _response(pki_dir, cert, issuer):
    return ocsp.load_der_ocsp_response(build_ocsp_response(pki_dir, _request(cert, issuer)))


def test_ocsp_good_revoked_and_unknown(pki_dir, make_csr, tmp_path):
    issuer = load_certificate(pki_dir / "issuing" / "ca.crt")
    leaf = issue_certificate(pki_dir, make_csr())

    response = _response(pki_dir, leaf, issuer)
    assert response.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert response.certificate_status == ocsp.OCSPCertStatus.GOOD
    assert response.serial_number == leaf.serial_number
    assert response.responder_name == issuer.subject
    assert response.this_update_utc <= datetime.now(UTC)

    revoke(pki_dir, leaf.serial_number, reason="key_compromise")
    response = _response(pki_dir, leaf, issuer)
    assert response.certificate_status == ocsp.OCSPCertStatus.REVOKED
    assert response.revocation_reason == x509.ReasonFlags.key_compromise

    other = tmp_path / "other"
    initialize_pki(other)
    stranger = issue_certificate(other, make_csr())
    response = _response(pki_dir, stranger, load_certificate(other / "issuing" / "ca.crt"))
    assert response.response_status == ocsp.OCSPResponseStatus.UNAUTHORIZED


def test_ocsp_response_is_signed_by_the_issuing_ca(pki_dir, make_csr):
    issuer = load_certificate(pki_dir / "issuing" / "ca.crt")
    leaf = issue_certificate(pki_dir, make_csr())
    response = ocsp.load_der_ocsp_response(build_ocsp_response(pki_dir, _request(leaf, issuer)))
    responder_cert = response.certificates[0]
    responder_cert.public_key().verify(
        response.signature,
        response.tbs_response_bytes,
        padding.PKCS1v15(),
        response.signature_hash_algorithm,
    )
