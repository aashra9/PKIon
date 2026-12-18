"""Local demo API. Unauthenticated by default; never expose it publicly."""
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

from . import __version__, store
from .issuance import MAX_VALIDITY_DAYS, issue_certificate
from .revocation import generate_crl, revoke

DEFAULT_MAX_CSR_BYTES = 64 * 1024

app = FastAPI(title="PKIon Demo API", version=__version__)


@dataclass(frozen=True)
class Settings:
    home: Path
    api_token: str | None
    max_csr_bytes: int


def get_settings() -> Settings:
    """Read configuration per request so tests and deployments can override it."""
    return Settings(
        home=Path(os.environ.get("PKION_HOME", "./var/pki")).expanduser().resolve(),
        api_token=os.environ.get("PKION_API_TOKEN") or None,
        max_csr_bytes=int(os.environ.get("PKION_MAX_CSR_BYTES", DEFAULT_MAX_CSR_BYTES)),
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


class CertificateDetail(CertificateSummary):
    certificate_pem: str


class RevokedCertificate(BaseModel):
    serial: str
    revoked: bool
    reason: str
    revoked_at: str


def _parse_serial(serial: str) -> int:
    try:
        return int(serial)
    except ValueError as exc:
        raise _error(400, "invalid_serial", "serial must be a decimal integer") from exc


def _pem_response(path: Path) -> Response:
    if not path.exists():
        raise _error(404, "not_found", f"{path.name} not found; initialize the PKI first")
    return Response(path.read_bytes(), media_type="application/x-pem-file")


@app.get("/health")
def health(settings: SettingsDep):
    return {
        "status": "ok",
        "mode": "development-only",
        "pki_initialized": (settings.home / "issuing" / "ca.crt").exists(),
        "auth_enabled": settings.api_token is not None,
    }


@app.post("/certificates", response_model=IssuedCertificate,
          dependencies=[Depends(require_token)])
def issue(request: IssueRequest, settings: SettingsDep):
    if len(request.csr_pem.encode()) > settings.max_csr_bytes:
        raise _error(413, "csr_too_large", f"CSR exceeds {settings.max_csr_bytes} bytes")
    try:
        cert = issue_certificate(
            settings.home, request.csr_pem.encode(), request.kind, request.common_name,
            request.dns_names, request.ip_addresses, request.days,
            request.crl_url, request.ca_url, request.policy_oid,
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
def revoke_certificate(serial: str, request: RevokeRequest, settings: SettingsDep):
    serial_number = _parse_serial(serial)
    try:
        entry = revoke(settings.home, serial_number, request.reason)
    except ValueError as exc:
        raise _error(400, "revocation_failed", str(exc)) from exc
    return RevokedCertificate(serial=str(serial_number), revoked=True,
                              reason=entry["reason"], revoked_at=entry["revoked_at"])


@app.get("/crl.pem")
def crl_pem(settings: SettingsDep):
    """PEM-encoded CRL for people and tools that expect PEM."""
    try:
        return Response(generate_crl(settings.home), media_type="application/x-pem-file")
    except FileNotFoundError as exc:
        raise _error(404, "pki_not_initialized", "PKI not initialized") from exc


@app.get("/crl")
def crl_der(settings: SettingsDep):
    """DER-encoded CRL, the encoding implied by application/pkix-crl."""
    try:
        der = generate_crl(settings.home, serialization.Encoding.DER)
    except FileNotFoundError as exc:
        raise _error(404, "pki_not_initialized", "PKI not initialized") from exc
    return Response(der, media_type="application/pkix-crl")


@app.get("/ca.pem")
def ca_certificate(settings: SettingsDep):
    return _pem_response(settings.home / "issuing" / "ca.crt")


@app.get("/root.pem")
def root_certificate(settings: SettingsDep):
    return _pem_response(settings.home / "root" / "ca.crt")


@app.get("/chain.pem")
def chain(settings: SettingsDep):
    return _pem_response(settings.home / "chain.pem")
