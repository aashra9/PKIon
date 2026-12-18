import pytest
from fastapi.testclient import TestClient

from pkion.api import app
from pkion.ca import initialize_pki


@pytest.fixture()
def api_client(tmp_path, monkeypatch):
    pki = tmp_path / "pki"
    initialize_pki(pki)
    monkeypatch.setenv("PKION_HOME", str(pki))
    with TestClient(app) as client:
        yield client


def test_health(api_client):
    body = api_client.get("/health").json()
    assert body["status"] == "ok"
    assert body["pki_initialized"] is True
    assert body["auth_enabled"] is False


def test_issue_list_revoke_flow(api_client, make_csr):
    response = api_client.post("/certificates", json={"csr_pem": make_csr().decode()})
    assert response.status_code == 200, response.text
    serial = response.json()["serial"]

    listing = api_client.get("/certificates").json()
    assert [item["serial"] for item in listing] == [serial]
    assert listing[0]["revoked"] is False

    revoked = api_client.post(f"/certificates/{serial}/revoke", json={"reason": "key_compromise"})
    assert revoked.status_code == 200
    listing = api_client.get("/certificates").json()
    assert listing[0]["revoked"] is True

    pem = api_client.get("/crl.pem")
    assert pem.status_code == 200
    assert b"BEGIN X509 CRL" in pem.content
    der = api_client.get("/crl")
    assert der.status_code == 200
    assert der.headers["content-type"].startswith("application/pkix-crl")


def test_issue_rejects_bad_csr(api_client):
    response = api_client.post("/certificates", json={"csr_pem": "not a csr"})
    assert response.status_code == 400


def test_revoke_rejects_bad_input(api_client):
    assert api_client.post("/certificates/abc/revoke", json={}).status_code == 400
    assert api_client.post("/certificates/999/revoke", json={}).status_code == 400


def test_pem_endpoints(api_client):
    assert b"BEGIN CERTIFICATE" in api_client.get("/ca.pem").content
    assert b"BEGIN CERTIFICATE" in api_client.get("/root.pem").content
    assert b"BEGIN CERTIFICATE" in api_client.get("/chain.pem").content


def test_crl_returns_404_without_initialized_pki(tmp_path, monkeypatch):
    monkeypatch.setenv("PKION_HOME", str(tmp_path / "missing"))
    client = TestClient(app)
    assert client.get("/crl.pem").status_code == 404
    assert client.get("/crl").status_code == 404


def test_get_certificate_by_serial(api_client, make_csr):
    serial = api_client.post(
        "/certificates", json={"csr_pem": make_csr().decode()}
    ).json()["serial"]
    response = api_client.get(f"/certificates/{serial}")
    assert response.status_code == 200
    body = response.json()
    assert body["serial"] == serial
    assert b"BEGIN CERTIFICATE" in body["certificate_pem"].encode()
    assert api_client.get("/certificates/999").status_code == 404
    assert api_client.get("/certificates/abc").status_code == 400


def test_bearer_token_when_configured(api_client, make_csr, monkeypatch):
    monkeypatch.setenv("PKION_API_TOKEN", "secret-token")
    payload = {"csr_pem": make_csr().decode()}
    assert api_client.post("/certificates", json=payload).status_code == 401
    bad = api_client.post("/certificates", json=payload,
                          headers={"Authorization": "Bearer wrong"})
    assert bad.status_code == 401
    ok = api_client.post("/certificates", json=payload,
                         headers={"Authorization": "Bearer secret-token"})
    assert ok.status_code == 200
    # Reads stay open; only state-changing endpoints are guarded.
    assert api_client.get("/certificates").status_code == 200


def test_csr_size_limit(api_client, make_csr, monkeypatch):
    monkeypatch.setenv("PKION_MAX_CSR_BYTES", "16")
    response = api_client.post("/certificates", json={"csr_pem": make_csr().decode()})
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "csr_too_large"


def test_structured_error_details(api_client):
    detail = api_client.post("/certificates", json={"csr_pem": "nope"}).json()["detail"]
    assert detail["code"] == "issuance_failed"
    assert "message" in detail


def test_revoke_returns_stored_reason(api_client, make_csr):
    serial = api_client.post(
        "/certificates", json={"csr_pem": make_csr().decode()}
    ).json()["serial"]
    first = api_client.post(
        f"/certificates/{serial}/revoke", json={"reason": "key_compromise"}
    ).json()
    second = api_client.post(
        f"/certificates/{serial}/revoke", json={"reason": "superseded"}
    ).json()
    assert first["reason"] == "key_compromise"
    assert second["reason"] == "key_compromise"
    assert second["revoked_at"] == first["revoked_at"]
