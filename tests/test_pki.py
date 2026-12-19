import json
import sqlite3
import time
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pkion import store
from pkion.audit import audit_log_path, verify_audit_log
from pkion.ca import initialize_pki, load_certificate, load_private_key
from pkion.issuance import issue_certificate
from pkion.renewal import renew_certificate
from pkion.revocation import generate_crl, generate_root_crl, revoke, revoke_intermediate
from pkion.validation import RevokedCertificateError, verify_chain, verify_chain_or_raise


def _cas(pki_dir):
    return (
        load_certificate(pki_dir / "issuing" / "ca.crt"),
        load_certificate(pki_dir / "root" / "ca.crt"),
    )


def test_issue_and_validate_chain(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr(), dns_names=["test.local"])
    intermediate, root = _cas(pki_dir)
    assert verify_chain(leaf, intermediate, root, hostname="test.local")
    assert (pki_dir / "issued" / f"{leaf.serial_number}.crt").exists()


def test_chain_rejects_unrelated_root(pki_dir, make_csr, tmp_path):
    other = tmp_path / "other"
    initialize_pki(other)
    leaf = issue_certificate(pki_dir, make_csr())
    intermediate, _ = _cas(pki_dir)
    wrong_root = load_certificate(other / "root" / "ca.crt")
    assert not verify_chain(leaf, intermediate, wrong_root, hostname="test.local")


def test_chain_rejects_wrong_hostname(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    intermediate, root = _cas(pki_dir)
    assert not verify_chain(leaf, intermediate, root, hostname="other.local")


def test_chain_rejects_expired_leaf(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    intermediate, root = _cas(pki_dir)
    now = datetime.now(UTC)
    expired = (
        x509.CertificateBuilder()
        .subject_name(leaf.subject)
        .issuer_name(intermediate.subject)
        .public_key(leaf.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now - timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("test.local")]), critical=False)
        .sign(load_private_key(pki_dir / "issuing" / "ca.key"), hashes.SHA256())
    )
    assert not verify_chain(expired, intermediate, root, hostname="test.local")


def test_chain_rejects_revoked_certificate(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    intermediate, root = _cas(pki_dir)
    assert verify_chain(leaf, intermediate, root, hostname="test.local")
    revoke(pki_dir, leaf.serial_number)
    crl = x509.load_pem_x509_crl(generate_crl(pki_dir))
    assert not verify_chain(leaf, intermediate, root, hostname="test.local", crl=crl)
    with pytest.raises(RevokedCertificateError):
        verify_chain_or_raise(leaf, intermediate, root, hostname="test.local", crl=crl)


def test_server_mode_requires_hostname(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    intermediate, root = _cas(pki_dir)
    assert not verify_chain(leaf, intermediate, root)
    with pytest.raises(ValueError, match="hostname"):
        verify_chain_or_raise(leaf, intermediate, root)


def test_chain_rejects_revoked_intermediate(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    intermediate, root = _cas(pki_dir)
    root_key = load_private_key(pki_dir / "root" / "ca.key")
    now = datetime.now(UTC)
    intermediate_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(root.subject)
        .last_update(now)
        .next_update(now + timedelta(days=1))
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(intermediate.serial_number)
            .revocation_date(now)
            .build()
        )
        .sign(root_key, hashes.SHA256())
    )
    assert verify_chain(leaf, intermediate, root, hostname="test.local")
    assert not verify_chain(leaf, intermediate, root, hostname="test.local",
                            intermediate_crl=intermediate_crl)


def test_client_certificate_uses_client_policy(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr(dns_names=("client.local",)), kind="client")
    intermediate, root = _cas(pki_dir)
    assert verify_chain(leaf, intermediate, root, mode="client")
    assert not verify_chain(leaf, intermediate, root, hostname="client.local", mode="server")


def test_ca_request_rejected(pki_dir, make_csr):
    with pytest.raises(ValueError, match="CA certificate"):
        issue_certificate(pki_dir, make_csr(ca=True))


def test_weak_rsa_key_rejected(pki_dir, make_csr):
    with pytest.raises(ValueError, match="at least 2048"):
        issue_certificate(pki_dir, make_csr(key_size=1024))


@pytest.mark.parametrize("kind", ["server", "client"])
def test_certificate_requires_san(pki_dir, make_csr, kind):
    with pytest.raises(ValueError, match="SAN"):
        issue_certificate(pki_dir, make_csr(dns_names=()), kind=kind)


def test_explicit_sans_win_over_csr_sans(pki_dir, make_csr):
    leaf = issue_certificate(
        pki_dir,
        make_csr(dns_names=("csr.local", "evil.local")),
        dns_names=["b.local", "c.local"],
    )
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["b.local", "c.local"]


def test_csr_sans_used_and_deduplicated_when_nothing_explicit(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr(dns_names=("a.local", "a.local")))
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["a.local"]


def test_weak_csr_hash_rejected(pki_dir):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "weak.local")]))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("weak.local")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    # cryptography refuses to *create* SHA-1 CSRs, so rewrite the
    # signatureAlgorithm OID (sha256WithRSAEncryption -> sha1WithRSAEncryption)
    # in the DER encoding to simulate an imported legacy CSR.
    der = csr.public_bytes(serialization.Encoding.DER)
    sha256_rsa = bytes.fromhex("2a864886f70d01010b")
    sha1_rsa = bytes.fromhex("2a864886f70d010105")
    assert sha256_rsa in der
    weak = x509.load_der_x509_csr(der.replace(sha256_rsa, sha1_rsa))
    assert weak.signature_hash_algorithm.name == "sha1"
    with pytest.raises(ValueError, match="too weak"):
        issue_certificate(pki_dir, weak.public_bytes(serialization.Encoding.PEM))


def test_common_name_override_preserves_other_subject_fields(pki_dir, make_csr):
    leaf = issue_certificate(
        pki_dir,
        make_csr(common_name="csr.local", organization="Example Org"),
        common_name="override.local",
    )
    attributes = {attr.oid: attr.value for attr in leaf.subject}
    assert attributes[NameOID.COMMON_NAME] == "override.local"
    assert attributes[NameOID.ORGANIZATION_NAME] == "Example Org"


def test_leaf_has_discovery_urls_and_key_identifiers(pki_dir, make_csr):
    leaf = issue_certificate(
        pki_dir,
        make_csr(),
        crl_url="http://127.0.0.1:8000/crl.pem",
        ca_url="http://127.0.0.1:8000/ca.pem",
    )
    crldp = leaf.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    assert crldp[0].full_name[0].value == "http://127.0.0.1:8000/crl.pem"
    aia = leaf.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    assert aia[0].access_location.value == "http://127.0.0.1:8000/ca.pem"
    leaf.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)


def test_invalid_kind_and_days_rejected(pki_dir, make_csr):
    with pytest.raises(ValueError, match="kind"):
        issue_certificate(pki_dir, make_csr(), kind="ca")
    with pytest.raises(ValueError, match="days"):
        issue_certificate(pki_dir, make_csr(), days=0)


def test_revocation_is_idempotent(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    first = revoke(pki_dir, leaf.serial_number, reason="key_compromise")
    time.sleep(0.01)
    second = revoke(pki_dir, leaf.serial_number, reason="superseded")
    assert second == first
    assert second["reason"] == "key_compromise"


def test_revoke_rejects_unknown_serial_and_reason(pki_dir, make_csr):
    with pytest.raises(ValueError, match="was not issued"):
        revoke(pki_dir, 123456789)
    leaf = issue_certificate(pki_dir, make_csr())
    with pytest.raises(ValueError, match="unknown reason"):
        revoke(pki_dir, leaf.serial_number, reason="because")


def test_crl_metadata(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    revoke(pki_dir, leaf.serial_number, reason="key_compromise")
    crl = x509.load_pem_x509_crl(generate_crl(pki_dir))
    crl.extensions.get_extension_for_class(x509.CRLNumber)
    crl.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    entry = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
    assert entry is not None
    reason = entry.extensions.get_extension_for_class(x509.CRLReason).value
    assert reason.reason == x509.ReasonFlags.key_compromise


def test_crl_der_encoding(pki_dir):
    crl = x509.load_der_x509_crl(generate_crl(pki_dir, serialization.Encoding.DER))
    assert crl.issuer == load_certificate(pki_dir / "issuing" / "ca.crt").subject


def test_store_tracks_issued_certificates(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr(), kind="server")
    entries = store.list_certificates(pki_dir)
    assert [entry["serial"] for entry in entries] == [str(leaf.serial_number)]
    assert entries[0]["kind"] == "server"
    assert entries[0]["revoked"] is False
    revoke(pki_dir, leaf.serial_number)
    assert store.list_certificates(pki_dir)[0]["revoked"] is True


def test_crl_numbers_increase(pki_dir):
    def crl_number() -> int:
        crl = x509.load_pem_x509_crl(generate_crl(pki_dir))
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number

    first = crl_number()
    assert crl_number() == first + 1


def test_policy_oid_extension(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr(), policy_oid="1.3.6.1.4.1.99999.1.1")
    policies = leaf.extensions.get_extension_for_class(x509.CertificatePolicies).value
    assert policies[0].policy_identifier == x509.ObjectIdentifier("1.3.6.1.4.1.99999.1.1")


def test_ca_keys_can_be_password_protected(tmp_path, monkeypatch, make_csr):
    monkeypatch.setenv("PKION_CA_KEY_PASSWORD", "correct horse")
    pki = tmp_path / "pki"
    initialize_pki(pki)
    assert b"ENCRYPTED" in (pki / "root" / "ca.key").read_bytes()
    assert issue_certificate(pki, make_csr()) is not None
    monkeypatch.delenv("PKION_CA_KEY_PASSWORD")
    with pytest.raises((TypeError, ValueError)):
        load_private_key(pki / "root" / "ca.key")


def test_audit_log_records_operations(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    revoke(pki_dir, leaf.serial_number)
    events = [json.loads(line) for line in audit_log_path(pki_dir).read_text().splitlines()]
    actions = [event["action"] for event in events]
    assert actions[0] == "initialize"
    assert "issue" in actions
    assert "revoke" in actions
    assert verify_audit_log(pki_dir) == []


def test_audit_log_detects_tampering(pki_dir, make_csr):
    issue_certificate(pki_dir, make_csr())
    lines = audit_log_path(pki_dir).read_text().splitlines()
    tampered = lines[1].replace('"kind": "server"', '"kind": "client"')
    assert tampered != lines[1]
    lines[1] = tampered
    audit_log_path(pki_dir).write_text("\n".join(lines) + "\n")
    problems = verify_audit_log(pki_dir)
    assert any("hash mismatch" in problem for problem in problems)


def test_audit_log_detects_removed_event(pki_dir, make_csr):
    issue_certificate(pki_dir, make_csr())
    issue_certificate(pki_dir, make_csr())
    lines = audit_log_path(pki_dir).read_text().splitlines()
    audit_log_path(pki_dir).write_text("\n".join([lines[0], *lines[2:]]) + "\n")
    problems = verify_audit_log(pki_dir)
    assert any("chain broken" in problem for problem in problems)


def test_renewal_links_serials_and_validates(pki_dir, make_csr):
    old = issue_certificate(pki_dir, make_csr(dns_names=("a.local",)))
    new = renew_certificate(pki_dir, old.serial_number, make_csr(dns_names=("a.local",)))
    assert new.serial_number != old.serial_number
    assert store.get_certificate(pki_dir, old.serial_number)["renewed_by"] == str(new.serial_number)
    intermediate, root = _cas(pki_dir)
    assert verify_chain(new, intermediate, root, hostname="a.local")
    with pytest.raises(ValueError, match="already renewed"):
        renew_certificate(pki_dir, old.serial_number, make_csr(dns_names=("a.local",)))


def test_renewal_allows_san_subset_but_rejects_new_sans(pki_dir, make_csr):
    old = issue_certificate(pki_dir, make_csr(dns_names=("a.local", "b.local")))
    renew_certificate(pki_dir, old.serial_number, make_csr(dns_names=("a.local",)))
    other = issue_certificate(pki_dir, make_csr(dns_names=("a.local",)))
    with pytest.raises(ValueError, match="outside the original profile"):
        renew_certificate(pki_dir, other.serial_number,
                          make_csr(dns_names=("a.local", "evil.local")))


def test_renewal_rejects_changed_common_name(pki_dir, make_csr):
    old = issue_certificate(pki_dir, make_csr(common_name="a.local", dns_names=("a.local",)))
    with pytest.raises(ValueError, match="common name"):
        renew_certificate(pki_dir, old.serial_number,
                          make_csr(common_name="b.local", dns_names=("a.local",)))


def test_renewal_rejects_reused_key(pki_dir, make_csr):
    csr = make_csr()
    old = issue_certificate(pki_dir, csr)
    with pytest.raises(ValueError, match="new key"):
        renew_certificate(pki_dir, old.serial_number, csr)


def test_renewal_rejects_revoked_certificate(pki_dir, make_csr):
    old = issue_certificate(pki_dir, make_csr())
    revoke(pki_dir, old.serial_number)
    with pytest.raises(ValueError, match="revoked"):
        renew_certificate(pki_dir, old.serial_number, make_csr())


def test_renewal_unknown_serial(pki_dir, make_csr):
    with pytest.raises(ValueError, match="not found"):
        renew_certificate(pki_dir, 424242, make_csr())


def test_expiring_scan(pki_dir, make_csr):
    short = issue_certificate(pki_dir, make_csr(dns_names=("short.local",)), days=1)
    issue_certificate(pki_dir, make_csr(dns_names=("long.local",)), days=90)
    assert [entry["serial"] for entry in store.expiring(pki_dir, 30)] == [
        str(short.serial_number)
    ]
    assert store.expiring(pki_dir, 0) == []


def test_store_migrates_legacy_schema(tmp_path):
    pki = tmp_path / "pki"
    pki.mkdir()
    conn = sqlite3.connect(store.store_path(pki))
    conn.executescript("""
        CREATE TABLE certificates (
            serial TEXT PRIMARY KEY, subject TEXT NOT NULL, kind TEXT NOT NULL,
            sans TEXT NOT NULL, not_valid_before TEXT NOT NULL,
            not_valid_after TEXT NOT NULL, issued_at TEXT NOT NULL
        );
        CREATE TABLE revocations (
            serial TEXT PRIMARY KEY, revoked_at TEXT NOT NULL, reason TEXT NOT NULL
        );
        CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO certificates VALUES
            ('7', 'CN=legacy', 'server', '[]', '2026-01-01T00:00:00+00:00',
             '2027-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00');
    """)
    conn.commit()
    conn.close()

    entries = store.list_certificates(pki)
    assert entries[0]["serial"] == "7"
    assert entries[0]["renewed_by"] is None
    assert entries[0]["profile"] == {}
    conn = sqlite3.connect(store.store_path(pki))
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 4
    conn.close()


def test_store_records_algorithm_metadata(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    entry = store.get_certificate(pki_dir, leaf.serial_number)
    assert entry["public_key_algorithm"] == "RSA-2048"
    assert entry["signature_algorithm"] == "RSA-SHA256"


def test_root_crl_revokes_intermediate(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    intermediate, root = _cas(pki_dir)
    root_crl = x509.load_pem_x509_crl(generate_root_crl(pki_dir))
    assert verify_chain(leaf, intermediate, root, hostname="test.local",
                        intermediate_crl=root_crl)

    entry = revoke_intermediate(pki_dir, reason="key_compromise")
    assert entry["reason"] == "key_compromise"
    root_crl = x509.load_pem_x509_crl(generate_root_crl(pki_dir))
    assert not verify_chain(leaf, intermediate, root, hostname="test.local",
                            intermediate_crl=root_crl)

    # Idempotent: the first reason wins.
    assert revoke_intermediate(pki_dir, reason="superseded")["reason"] == "key_compromise"


def test_root_crl_numbers_increase(pki_dir):
    def root_crl_number() -> int:
        crl = x509.load_pem_x509_crl(generate_root_crl(pki_dir))
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number

    first = root_crl_number()
    assert root_crl_number() == first + 1
