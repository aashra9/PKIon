# Changelog

Notable changes to this project. Versions follow semantic versioning for the
demo API; `0.x` releases may break compatibility without migrations.

## [0.7.0] - 2026-12-18

### Added

- React + TypeScript security dashboard (`dashboard/`) served at `/dashboard`:
  overview, certificate lifecycle, cryptographic inventory, and live PQC
  migration reports, with issue/revoke actions.
- Dashboard API endpoints: `GET /ca`, `GET /metrics`,
  `GET /issuance/options`, and `GET /pqc/report` (JSON or Markdown).
- Certificate summaries expose the subject key and signature algorithms
  (SQLite schema v4).
- Docker image builds the dashboard in a Node stage and serves it from the API.
- `docs/dashboard.md` and updated architecture/threat-model notes.

## [0.6.0] - 2026-12-18

### Added

- OCSP responder (`pkion/ocsp.py`, `POST /ocsp`, `GET /ocsp/{request_b64}`).
- Root-signed CRL for intermediate revocation (`pkion revoke-ca`,
  `pkion crl --root`) and CA revocation storage.
- Hash-chained audit log with `pkion audit verify` (detects edits and
  reordering; truncation needs an external checkpoint).
- `pkion verify` and `pkion inspect` CLI commands.
- Dev-mode Vault service behind the Docker Compose `vault` profile and a
  `.env.example`.
- A Vault integration test against a real local HTTP server.

## [0.5.0] - 2026-12-18

### Added

- PQC experiments (`pkion/pqc.py`): ML-DSA sign/verify, ML-KEM round-trip,
  an ML-DSA X.509 certificate experiment, and traditional-vs-PQC benchmarks.
- `pkion pqc info` and `pkion pqc benchmark [--kem] [--json]`.
- Optional `pqc` extra for `liboqs-python`; tests skip when it is absent.
- `docs/pqc-migration.md` migration recommendations and an updated PQC
  roadmap.

## [0.4.0] - 2026-12-18

### Added

- Certificate renewal with mandatory new keys: `POST /certificates/{serial}/renew`,
  `pkion renew` (single and batch), and `pkion expiring`. Renewals are linked
  with a `renewed_by` column and carry over the stored issuance profile.
- SQLite schema migrations via `PRAGMA user_version`.
- Docker deployment (`Dockerfile`, `docker-compose.yml`, `.dockerignore`).
- Terraform modules for AWS, GCP, and Azure (`terraform/`), with a shared
  cloud-init template.
- Optional HashiCorp Vault PKI integration (`PKION_ISSUER=vault`,
  `VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_PKI_MOUNT`, `VAULT_PKI_ROLE`,
  `VAULT_NAMESPACE`) for issuance, revocation, and CRL proxying.
- Vault-backed tests using `httpx.MockTransport`.

## [0.3.0] - 2026-12-18

### Changed

- Renamed the project, package, CLI, and environment variable from OpenPKI to
  PKIon (`pkion`, `PKION_HOME`).
- Chain validation now uses `cryptography.x509.verification`; `hostname` is
  required for server-mode validation and is never silently skipped.
- Explicit request SANs take precedence over CSR SANs; CSR SANs are no longer
  merged in, so a CSR cannot smuggle extra names.
- Revocation is idempotent and returns the stored entry (first reason wins).
- CRL numbers are persisted monotonically instead of derived from timestamps.

### Added

- SQLite metadata store for issued certificates, revocations, and CRL numbers.
- Structured API errors, response models, `GET /certificates/{serial}`,
  `/crl` (DER), `/ca.pem`, `/root.pem`, and `/chain.pem`.
- Optional bearer-token auth (`PKION_API_TOKEN`) and a CSR size limit
  (`PKION_MAX_CSR_BYTES`).
- Optional CA key passphrase (`PKION_CA_KEY_PASSWORD`).
- Certificate policies OID, CRL distribution point, and AIA extensions.
- Intermediate revocation checking via `intermediate_crl`.
- JSON Lines audit log for initialize/issue/revoke events.
- Runnable mTLS example, `scripts/make_csr.py` (no OpenSSL needed), and
  `scripts/export_openapi.py`.
- CI across Python 3.11–3.13 and Linux/macOS/Windows with ruff, mypy, coverage,
  bandit, and pip-audit.

### Fixed

- Weak CSR signature hashes (MD5/SHA-1) are rejected.
- Certificate serial numbers are consistent between filenames and the API.
- The API reports the actually stored revocation reason.
- The `/crl.pem` media type matches PEM, and DER is served under
  `application/pkix-crl`.
- `init` refuses to overwrite an existing PKI without `--force`.

## [0.1.0] - 2026-12-18

Initial demo: root/intermediate CAs, CSR issuance, chain validation, CRL
revocation, FastAPI management API, CLI, tests, and design docs.
