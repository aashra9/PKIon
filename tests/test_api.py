import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from fastapi.testclient import TestClient

from pkion.api import app
from pkion.ca import initialize_pki
from pkion.issuance import issue_certificate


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


@pytest.fixture()
def fake_vault():
    """A tiny HTTP server that speaks the Vault PKI endpoints used by the client."""
    state = {"requests": [], "certificate": ""}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - stdlib naming
            length = int(self.headers.get("content-length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
            state["requests"].append({
                "path": self.path,
                "token": self.headers.get("X-Vault-Token"),
                "payload": payload,
            })
            body = json.dumps({"data": {"certificate": state["certificate"]}}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):  # noqa: A002 - stdlib signature
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{server.server_address[1]}", state=state
        )
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_api_uses_vault_over_http(api_client, make_csr, monkeypatch, tmp_path, fake_vault):
    other = tmp_path / "other"
    initialize_pki(other)
    minted = issue_certificate(other, make_csr())
    fake_vault.state["certificate"] = minted.public_bytes(
        serialization.Encoding.PEM
    ).decode()

    monkeypatch.setenv("PKION_ISSUER", "vault")
    monkeypatch.setenv("VAULT_ADDR", fake_vault.url)
    monkeypatch.setenv("VAULT_TOKEN", "test-token")

    response = api_client.post("/certificates", json={"csr_pem": make_csr().decode()})
    assert response.status_code == 200, response.text
    assert response.json()["serial"] == str(minted.serial_number)
    request = fake_vault.state["requests"][0]
    assert request["path"] == "/v1/pki/sign/pkion"
    assert request["token"] == "test-token"
    assert api_client.get("/health").json()["issuer"] == "vault"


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


def test_renew_endpoint(api_client, make_csr):
    old = api_client.post(
        "/certificates", json={"csr_pem": make_csr(dns_names=("a.local",)).decode()}
    ).json()["serial"]
    response = api_client.post(
        f"/certificates/{old}/renew",
        json={"csr_pem": make_csr(dns_names=("a.local",)).decode()},
    )
    assert response.status_code == 200, response.text
    new = response.json()["serial"]
    assert new != old
    assert api_client.get(f"/certificates/{old}").json()["renewed_by"] == new
    again = api_client.post(
        f"/certificates/{old}/renew",
        json={"csr_pem": make_csr(dns_names=("a.local",)).decode()},
    )
    assert again.status_code == 400
    assert again.json()["detail"]["code"] == "renewal_failed"


def test_ca_metrics_and_options(api_client, make_csr):
    ca = api_client.get("/ca").json()
    assert ca["root"]["key_algorithm"] == "RSA-3072"
    assert ca["issuing"]["role"] == "issuing"
    assert ca["root"]["sha256_fingerprint"]

    serial = api_client.post(
        "/certificates", json={"csr_pem": make_csr().decode()}
    ).json()["serial"]
    metrics = api_client.get("/metrics").json()
    assert metrics["total"] == 1
    assert metrics["valid"] == 1
    assert metrics["revoked"] == 0

    options = api_client.get("/issuance/options").json()
    assert options["kinds"] == ["server", "client"]
    assert "key_compromise" in options["revocation_reasons"]
    assert options["max_validity_days"] == 3650

    api_client.post(f"/certificates/{serial}/revoke", json={"reason": "key_compromise"})
    assert api_client.get("/metrics").json()["revoked"] == 1


def test_pqc_report(api_client):
    report = api_client.get("/pqc/report", params={"iterations": 1}).json()
    assert report["capabilities"]["cryptography_mldsa"] is True
    assert report["signatures"]
    assert report["recommendations"]
    markdown = api_client.get(
        "/pqc/report", params={"iterations": 1, "format": "markdown"}
    )
    assert markdown.status_code == 200
    assert "# PQC migration report" in markdown.text
    assert api_client.get("/pqc/report", params={"iterations": 0}).status_code == 422


def test_index_without_dashboard():
    client = TestClient(app)
    response = client.get("/", follow_redirects=False)
    assert response.status_code in {200, 307}


def test_dashboard_is_served_when_built():
    dist = Path(__file__).resolve().parent.parent / "dashboard" / "dist"
    if not dist.is_dir():
        pytest.skip("dashboard not built")
    client = TestClient(app)
    response = client.get("/dashboard/")
    assert response.status_code == 200
    assert "PKIon security dashboard" in response.text
    assert client.get("/", follow_redirects=False).status_code in {302, 307}


def test_ocsp_endpoints(api_client, make_csr):
    ca = x509.load_pem_x509_certificate(api_client.get("/ca.pem").content)
    cert_pem = api_client.post(
        "/certificates", json={"csr_pem": make_csr().decode()}
    ).json()["certificate_pem"]
    leaf = x509.load_pem_x509_certificate(cert_pem.encode())
    request = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(leaf, ca, hashes.SHA1())
        .build()
        .public_bytes(serialization.Encoding.DER)
    )
    posted = api_client.post("/ocsp", content=request)
    assert posted.status_code == 200
    parsed = ocsp.load_der_ocsp_response(posted.content)
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD

    encoded = base64.urlsafe_b64encode(request).rstrip(b"=").decode()
    assert api_client.get(f"/ocsp/{encoded}").status_code == 200
    assert api_client.post("/ocsp", content=b"garbage").status_code == 400
