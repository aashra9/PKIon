"""Local demo API. Unauthenticated by default; never expose it publicly."""
import base64
import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, pqc, store
from .algorithms import describe_public_key, describe_signature
from .issuance import MAX_VALIDITY_DAYS, issue_certificate
from .ocsp import build_ocsp_response
from .renewal import renew_certificate
from .revocation import REASONS, generate_crl, revoke
from .vault import VaultConfig, VaultPkiClient

DEFAULT_MAX_CSR_BYTES = 64 * 1024

app = FastAPI(title="PKIon Demo API", version=__version__)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.environ.get(
            "PKION_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)

_DASHBOARD_DIR = Path(
    os.environ.get("PKION_DASHBOARD_DIR", "dashboard/dist")
).expanduser().resolve()
if _DASHBOARD_DIR.is_dir():
    app.mount("/dashboard", StaticFiles(directory=_DASHBOARD_DIR, html=True), name="dashboard")


@dataclass(frozen=True)
class Settings:
    home: Path
    api_token: str | None
    max_csr_bytes: int
    issuer: str


def get_settings() -> Settings:
    """Read configuration per request so tests and deployments can override it."""
    return Settings(
        home=Path(os.environ.get("PKION_HOME", "./var/pki")).expanduser().resolve(),
        api_token=os.environ.get("PKION_API_TOKEN") or None,
        max_csr_bytes=int(os.environ.get("PKION_MAX_CSR_BYTES", DEFAULT_MAX_CSR_BYTES)),
        issuer=os.environ.get("PKION_ISSUER", "local"),
    )


def _error(status_code: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"code": code, "message": message})


SettingsDep = Annotated[Settings, Depends(get_settings)]
AuthorizationHeader = Annotated[str | None, Header()]


def require_token(settings: SettingsDep,
                  authorization: AuthorizationHeader = None) -> None:
    """Bearer-token guard for state-changing endpoints when PKION_API_TOKEN is set."""
    if settings.api_token is None:
        return
    if authorization != f"Bearer {settings.api_token}":
        raise HTTPException(
            status_code=401,
            detail={"code": "unauthorized", "message": "missing or invalid bearer token"},
            headers={"WWW-Authenticate": "Bearer"},
        )


def get_vault() -> Iterator[VaultPkiClient | None]:
    """Yield a Vault PKI client when PKION_ISSUER=vault, otherwise None."""
    if os.environ.get("PKION_ISSUER", "local") != "vault":
        yield None
        return
    try:
        client = VaultPkiClient(VaultConfig.from_env())
    except ValueError as exc:
        raise _error(503, "vault_not_configured", str(exc)) from exc
    try:
        yield client
    finally:
        client.close()


VaultDep = Annotated[VaultPkiClient | None, Depends(get_vault)]


class IssueRequest(BaseModel):
    csr_pem: str
    kind: str = Field(default="server", pattern="^(server|client)$")
    common_name: str | None = None
    dns_names: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list)
    days: int = Field(default=90, ge=1, le=MAX_VALIDITY_DAYS)
    crl_url: str | None = None
    ca_url: str | None = None
    policy_oid: str | None = None


class RevokeRequest(BaseModel):
    reason: str = "unspecified"


class RenewRequest(BaseModel):
    csr_pem: str
    days: int | None = Field(default=None, ge=1, le=MAX_VALIDITY_DAYS)


class IssuedCertificate(BaseModel):
    serial: str
    certificate_pem: str


class CertificateSummary(BaseModel):
    serial: str
    subject: str
    kind: str
    sans: list[str]
    not_valid_after: str
    revoked: bool
    revoked_at: str | None = None
    reason: str | None = None
    renewed_by: str | None = None
    public_key_algorithm: str | None = None
    signature_algorithm: str | None = None


class CertificateDetail(CertificateSummary):
    certificate_pem: str


class RevokedCertificate(BaseModel):
    serial: str
    revoked: bool
    reason: str
    revoked_at: str


class CaCertificateInfo(BaseModel):
    role: str
    subject: str
    key_algorithm: str
    signature_algorithm: str
    not_valid_before: str
    not_valid_after: str
    sha256_fingerprint: str


class CaResponse(BaseModel):
    issuer: str
    root: CaCertificateInfo
    issuing: CaCertificateInfo


class DashboardMetrics(BaseModel):
    total: int
    valid: int
    expiring_30d: int
    expired: int
    revoked: int
    renewed: int


class IssuanceOptions(BaseModel):
    kinds: list[str]
    revocation_reasons: list[str]
    max_validity_days: int


def _parse_serial(serial: str) -> int:
    try:
        return int(serial)
    except ValueError as exc:
        raise _error(400, "invalid_serial", "serial must be a decimal integer") from exc


def _pem_response(path: Path) -> Response:
    if not path.exists():
        raise _error(404, "not_found", f"{path.name} not found; initialize the PKI first")
    return Response(path.read_bytes(), media_type="application/x-pem-file")


def _ocsp_response(settings: Settings, request_der: bytes) -> Response:
    if settings.issuer == "vault":
        raise _error(501, "ocsp_not_supported", "OCSP is not provided in Vault issuer mode")
    try:
        der = build_ocsp_response(settings.home, request_der)
    except ValueError as exc:
        raise _error(400, "ocsp_failed", str(exc)) from exc
    return Response(der, media_type="application/ocsp-response")


@app.get("/", include_in_schema=False)
def index():
    if _DASHBOARD_DIR.is_dir():
        return RedirectResponse("/dashboard/")
    return {"name": "PKIon Demo API", "docs": "/docs"}


@app.get("/health")
def health(settings: SettingsDep):
    return {
        "status": "ok",
        "mode": "development-only",
        "pki_initialized": (settings.home / "issuing" / "ca.crt").exists(),
        "auth_enabled": settings.api_token is not None,
        "issuer": settings.issuer,
    }


def _ca_info(path: Path, role: str) -> CaCertificateInfo:
    if not path.exists():
        raise _error(404, "pki_not_initialized", "PKI not initialized")
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    return CaCertificateInfo(
        role=role,
        subject=cert.subject.rfc4514_string(),
        key_algorithm=describe_public_key(cert.public_key()),
        signature_algorithm=describe_signature(cert),
        not_valid_before=cert.not_valid_before_utc.isoformat(),
        not_valid_after=cert.not_valid_after_utc.isoformat(),
        sha256_fingerprint=cert.fingerprint(hashes.SHA256()).hex(":"),
    )


@app.get("/ca", response_model=CaResponse)
def ca_details(settings: SettingsDep):
    return CaResponse(
        issuer=settings.issuer,
        root=_ca_info(settings.home / "root" / "ca.crt", "root"),
        issuing=_ca_info(settings.home / "issuing" / "ca.crt", "issuing"),
    )


@app.get("/metrics", response_model=DashboardMetrics)
def metrics(settings: SettingsDep):
    now = datetime.now(UTC)
    soon = now + timedelta(days=30)
    entries = store.list_certificates(settings.home)

    def not_after(entry: dict) -> datetime:
        return datetime.fromisoformat(entry["not_valid_after"])

    expired = sum(1 for e in entries if not e["revoked"] and not_after(e) < now)
    valid = sum(1 for e in entries if not e["revoked"] and not_after(e) >= now)
    expiring = sum(1 for e in entries if not e["revoked"] and now <= not_after(e) <= soon)
    return DashboardMetrics(
        total=len(entries),
        valid=valid,
        expiring_30d=expiring,
        expired=expired,
        revoked=sum(1 for e in entries if e["revoked"]),
        renewed=sum(1 for e in entries if e["renewed_by"]),
    )


@app.get("/issuance/options", response_model=IssuanceOptions)
def issuance_options():
    return IssuanceOptions(
        kinds=["server", "client"],
        revocation_reasons=sorted(REASONS),
        max_validity_days=MAX_VALIDITY_DAYS,
    )


def _pqc_recommendations(capabilities: dict) -> list[str]:
    recommendations = [
        "Protect key establishment first: deploy hybrid X25519+ML-KEM in TLS "
        "against harvest-now-decrypt-later.",
        "ML-KEM is a KEM and cannot sign certificates; use ML-DSA for X.509 signatures.",
        "Budget for size: ML-DSA-65 signatures are ~3.3 KB and certificates several KB.",
        "Migrate leaves first, then the issuing CA, and rotate the root last.",
        "Test every relying party for ML-DSA support before changing CA algorithms.",
    ]
    if not capabilities["liboqs_python"]:
        recommendations.append(
            "liboqs is not installed; results use the cryptography backend only."
        )
    return recommendations


def _pqc_markdown(capabilities: dict, signatures: list[dict], kems: list[dict],
                  recommendations: list[str]) -> str:
    lines = [
        "# PQC migration report",
        "",
        f"Generated: {datetime.now(UTC).isoformat()}",
        "",
        "## Capabilities",
        "",
    ]
    lines += [f"- **{key}:** {value}" for key, value in capabilities.items()]
    lines += [
        "", "## Signature benchmark", "",
        "| algorithm | backend | pk bytes | sig bytes | sign ms | verify ms |",
        "|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {row['algorithm']} | {row['backend']} | {row['public_key_bytes']} "
        f"| {row['signature_bytes']} | {row['sign_ms']:.3f} | {row['verify_ms']:.3f} |"
        for row in signatures
    ]
    lines += [
        "", "## KEM benchmark", "",
        "| algorithm | backend | pk bytes | ct bytes | encaps ms | decaps ms |",
        "|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {row['algorithm']} | {row['backend']} | {row['public_key_bytes']} "
        f"| {row['ciphertext_bytes']} | {row['encaps_ms']:.3f} | {row['decaps_ms']:.3f} |"
        for row in kems
    ]
    lines += ["", "## Recommendations", ""]
    lines += [f"- {item}" for item in recommendations]
    return "\n".join(lines) + "\n"


@app.get("/pqc/report")
def pqc_report(iterations: int = Query(default=3, ge=1, le=25),
               format: str = Query(default="json", pattern="^(json|markdown)$")):
    """Run the PQC benchmarks live and return a migration report."""
    capabilities = pqc.capabilities()
    signatures = pqc.as_dicts(pqc.benchmark_signatures(iterations))
    kems = pqc.as_dicts(pqc.benchmark_kems(iterations))
    recommendations = _pqc_recommendations(capabilities)
    if format == "markdown":
        return PlainTextResponse(
            _pqc_markdown(capabilities, signatures, kems, recommendations),
            media_type="text/markdown",
        )
    return {
        "capabilities": capabilities,
        "signatures": signatures,
        "kems": kems,
        "recommendations": recommendations,
    }


@app.post("/certificates", response_model=IssuedCertificate,
          dependencies=[Depends(require_token)])
def issue(request: IssueRequest, settings: SettingsDep, vault: VaultDep):
    if len(request.csr_pem.encode()) > settings.max_csr_bytes:
        raise _error(413, "csr_too_large", f"CSR exceeds {settings.max_csr_bytes} bytes")
    try:
        cert = issue_certificate(
            settings.home, request.csr_pem.encode(), request.kind, request.common_name,
            request.dns_names, request.ip_addresses, request.days,
            request.crl_url, request.ca_url, request.policy_oid, vault_client=vault,
        )
    except ValueError as exc:
        raise _error(400, "issuance_failed", str(exc)) from exc
    return IssuedCertificate(
        serial=str(cert.serial_number),
        certificate_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


@app.get("/certificates", response_model=list[CertificateSummary])
def list_certificates(settings: SettingsDep):
    return [CertificateSummary(**entry) for entry in store.list_certificates(settings.home)]


@app.get("/certificates/{serial}", response_model=CertificateDetail)
def get_certificate(serial: str, settings: SettingsDep):
    serial_number = _parse_serial(serial)
    entry = store.get_certificate(settings.home, serial_number)
    if entry is None:
        raise _error(404, "not_found", f"certificate serial {serial_number} not found")
    path = settings.home / "issued" / f"{serial_number}.crt"
    try:
        pem = path.read_text(encoding="ascii")
        x509.load_pem_x509_certificate(pem.encode())
    except (OSError, ValueError) as exc:
        raise _error(500, "certificate_file_error",
                     f"issued file for serial {serial_number} is missing or corrupt") from exc
    return CertificateDetail(**entry, certificate_pem=pem)


@app.post("/certificates/{serial}/revoke", response_model=RevokedCertificate,
          dependencies=[Depends(require_token)])
def revoke_certificate(serial: str, request: RevokeRequest, settings: SettingsDep,
                       vault: VaultDep):
    serial_number = _parse_serial(serial)
    try:
        entry = revoke(settings.home, serial_number, request.reason, vault_client=vault)
    except ValueError as exc:
        raise _error(400, "revocation_failed", str(exc)) from exc
    return RevokedCertificate(serial=str(serial_number), revoked=True,
                              reason=entry["reason"], revoked_at=entry["revoked_at"])


@app.post("/certificates/{serial}/renew", response_model=IssuedCertificate,
          dependencies=[Depends(require_token)])
def renew_certificate_api(serial: str, request: RenewRequest, settings: SettingsDep,
                          vault: VaultDep):
    serial_number = _parse_serial(serial)
    if len(request.csr_pem.encode()) > settings.max_csr_bytes:
        raise _error(413, "csr_too_large", f"CSR exceeds {settings.max_csr_bytes} bytes")
    try:
        cert = renew_certificate(
            settings.home, serial_number, request.csr_pem.encode(), request.days,
            vault_client=vault,
        )
    except ValueError as exc:
        raise _error(400, "renewal_failed", str(exc)) from exc
    return IssuedCertificate(
        serial=str(cert.serial_number),
        certificate_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
    )


@app.get("/crl.pem")
def crl_pem(settings: SettingsDep, vault: VaultDep):
    """PEM-encoded CRL for people and tools that expect PEM."""
    try:
        return Response(generate_crl(settings.home, vault_client=vault),
                        media_type="application/x-pem-file")
    except FileNotFoundError as exc:
        raise _error(404, "pki_not_initialized", "PKI not initialized") from exc


@app.get("/crl")
def crl_der(settings: SettingsDep, vault: VaultDep):
    """DER-encoded CRL, the encoding implied by application/pkix-crl."""
    try:
        der = generate_crl(settings.home, serialization.Encoding.DER, vault_client=vault)
    except FileNotFoundError as exc:
        raise _error(404, "pki_not_initialized", "PKI not initialized") from exc
    return Response(der, media_type="application/pkix-crl")


@app.post("/ocsp")
async def ocsp_post(request: Request, settings: SettingsDep):
    """RFC 6960 OCSP request (DER body) answered from the local inventory."""
    return _ocsp_response(settings, await request.body())


@app.get("/ocsp/{request_b64}")
def ocsp_get(request_b64: str, settings: SettingsDep):
    """Convenience GET form: base64url-encoded (unpadded) OCSP request."""
    try:
        request_der = base64.urlsafe_b64decode(request_b64 + "=" * (-len(request_b64) % 4))
    except ValueError as exc:
        raise _error(400, "invalid_ocsp_request", "request must be base64url-encoded") from exc
    return _ocsp_response(settings, request_der)


@app.get("/ca.pem")
def ca_certificate(settings: SettingsDep):
    return _pem_response(settings.home / "issuing" / "ca.crt")


@app.get("/root.pem")
def root_certificate(settings: SettingsDep):
    return _pem_response(settings.home / "root" / "ca.crt")


@app.get("/chain.pem")
def chain(settings: SettingsDep):
    return _pem_response(settings.home / "chain.pem")
