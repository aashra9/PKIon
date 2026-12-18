from ipaddress import ip_address

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pkion.ca import initialize_pki


@pytest.fixture()
def pki_dir(tmp_path):
    pki = tmp_path / "pki"
    initialize_pki(pki)
    return pki


@pytest.fixture()
def make_csr():
    def _make_csr(
        common_name: str = "test.local",
        dns_names: tuple[str, ...] = ("test.local",),
        ip_addresses: tuple[str, ...] = (),
        key_size: int = 2048,
        organization: str | None = None,
        ca: bool = False,
    ) -> bytes:
        key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
        if organization:
            attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
        builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attributes))
        san = [x509.DNSName(name) for name in dns_names]
        san += [x509.IPAddress(ip_address(ip)) for ip in ip_addresses]
        if san:
            builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
        if ca:
            builder = builder.add_extension(
                x509.BasicConstraints(ca=True, path_length=None), critical=True
            )
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    return _make_csr
