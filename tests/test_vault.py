import json

import httpx
import pytest
from cryptography.hazmat.primitives import serialization

from pkion import store
from pkion.ca import initialize_pki
from pkion.issuance import issue_certificate
from pkion.revocation import generate_crl, revoke
from pkion.vault import VaultConfig, VaultError, VaultPkiClient


def _client(handler) -> VaultPkiClient:
    return VaultPkiClient(
        VaultConfig(address="http://vault.test", token="test-token"),
        transport=httpx.MockTransport(handler),
    )


def test_config_from_env(monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", "http://127.0.0.1:8200/")
    monkeypatch.setenv("VAULT_TOKEN", "token")
    monkeypatch.setenv("VAULT_PKI_MOUNT", "pki-demo")
    config = VaultConfig.from_env()
    assert config.address == "http://127.0.0.1:8200"
    assert config.mount == "pki-demo"
    assert config.role == "pkion"


def test_config_requires_address_and_token(monkeypatch):
    monkeypatch.delenv("VAULT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    with pytest.raises(ValueError, match="VAULT_ADDR"):
        VaultConfig.from_env()


def test_sign_posts_csr_and_returns_certificate(pki_dir, make_csr, tmp_path):
    # Mint a real certificate with a separate PKI to feed the mock Vault response.
    other = tmp_path / "other"
    initialize_pki(other)
    minted = issue_certificate(other, make_csr(dns_names=("vault.local",)))
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["headers"] = dict(request.headers)
        seen["payload"] = json.loads(request.content)
        return httpx.Response(200, json={
            "data": {"certificate": minted.public_bytes(serialization.Encoding.PEM).decode()}
        })

    client = _client(handler)
    try:
        cert = issue_certificate(
            pki_dir,
            make_csr(dns_names=("vault.local",), ip_addresses=("127.0.0.1",)),
            vault_client=client,
        )
    finally:
        client.close()
    assert cert.serial_number == minted.serial_number
    assert seen["path"] == "/v1/pki/sign/pkion"
    assert seen["headers"]["x-vault-token"] == "test-token"
    assert seen["payload"]["alt_names"] == "vault.local"
    assert seen["payload"]["ip_sans"] == "127.0.0.1"
    assert store.get_certificate(pki_dir, cert.serial_number) is not None


def test_error_response_maps_to_vault_error():
    client = _client(lambda request: httpx.Response(403, json={"errors": ["permission denied"]}))
    try:
        with pytest.raises(VaultError, match="permission denied"):
            client.sign(b"csr")
    finally:
        client.close()


def test_revoke_and_crl_proxy(pki_dir, make_csr):
    leaf = issue_certificate(pki_dir, make_csr())
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/v1/pki/revoke":
            return httpx.Response(200, json={"data": {}})
        return httpx.Response(
            200, content=b"-----BEGIN X509 CRL-----\ndemo\n-----END X509 CRL-----\n"
        )

    client = _client(handler)
    try:
        revoke(pki_dir, leaf.serial_number, vault_client=client)
        assert generate_crl(pki_dir, vault_client=client).startswith(b"-----BEGIN X509 CRL")
    finally:
        client.close()
    assert store.is_revoked(pki_dir, leaf.serial_number)
    assert ("POST", "/v1/pki/revoke") in calls
    assert ("GET", "/v1/pki/crl/pem") in calls
