# Documentation reference

Reference material for the CLI, HTTP API, Python library, and on-disk formats.
For a tutorial see [`usage-guide.md`](usage-guide.md); for design see
[`architecture.md`](architecture.md). The generated OpenAPI schema lives in
[`openapi.json`](openapi.json).

## CLI

Installed as the `pkion` script; also available as `python -m pkion`.

```text
pkion init   [--out PATH] [--force]
pkion issue  [--pki PATH] --csr PATH --out PATH [--kind server|client]
               [--common-name CN] [--dns NAME]... [--ip ADDR]... [--days N]
               [--crl-url URL] [--ca-url URL] [--policy-oid OID]
pkion renew  [--pki PATH] --serial INT --csr PATH --out PATH [--days N]
pkion renew  [--pki PATH] --expiring-within DAYS --csr-dir DIR --out-dir DIR [--days N]
pkion expiring [--pki PATH] [--within DAYS]
pkion revoke [--pki PATH] --serial INT [--reason REASON]
pkion revoke-ca [--pki PATH] [--reason REASON]
pkion crl    [--pki PATH] [--out PATH] [--der] [--root]
pkion verify [--pki PATH] --leaf PATH [--intermediate PATH] [--root PATH]
             [--crl PATH] [--intermediate-crl PATH] [--hostname NAME] [--client]
pkion inspect CERT [--pki PATH]
pkion audit  verify [--pki PATH]
pkion pqc    info
pkion pqc    benchmark [--iterations N] [--kem] [--json]
```

| Command | Behavior |
|---|---|
| `init` | Creates root + issuing CA, working directories, `metadata.sqlite3`, `chain.pem`, and the audit log. Fails on a non-empty directory unless `--force`. |
| `issue` | Applies CSR policy and signs an end-entity certificate. Writes the certificate to `--out`, indexes it, and prints its serial. |
| `renew` | Re-issues a certificate from a new-key CSR and links the serials. Batch mode renews expiring certificates that have `<serial>.csr` files. |
| `expiring` | Lists unrevoked, unrenewed certificates expiring within `--within` days. |
| `revoke` | Records a revocation for an issued serial and prints the stored reason. Idempotent. |
| `revoke-ca` | Revokes the issuing intermediate in the root registry. Idempotent. |
| `crl` | Writes the current CRL as PEM (default) or DER (`--der`); `--root` writes the root-signed CRL for intermediates. |
| `verify` | Validates a chain with the RFC 5280 verifier (and optional CRLs); exits 1 with the reason on failure. |
| `inspect` | Prints serial, subject, issuer, validity, SANs, EKU, CA flag, and store status. |
| `audit verify` | Checks the hash chain of `audit.log`; exits 1 on problems. |
| `crl` | Writes the current CRL as PEM (default) or DER (`--der`). |
| `pqc info` | Shows the available PQC backends, algorithms, and liboqs version. |
| `pqc benchmark` | Times sign/verify (or encaps/decaps with `--kem`) for traditional and PQC algorithms; `--json` emits raw results. |

`--pki` defaults to `$PKION_HOME` or `./var/pki`. Exit status is 0 on success
and 1 on validation or I/O errors (message on stderr).

### CSR helper

`scripts/make_csr.py` generates a key and CSR without OpenSSL:

```text
python scripts/make_csr.py [--out DIR] [--common-name CN]
                           [--dns NAME]... [--ip ADDR]... [--key-size BITS]
```

Writes `<out>/key.pem` (mode 0600 where supported) and `<out>/request.csr`.
When no `--dns`/`--ip` is given, the common name is added as a DNS SAN.

### OpenAPI export

`scripts/export_openapi.py` regenerates `docs/openapi.json` from the FastAPI app.

## HTTP API

Run with `uvicorn pkion.api:app`. The app is unauthenticated by default and
intended for localhost only. `PKION_HOME` selects the PKI directory, resolved
per request. When `PKION_API_TOKEN` is set, state-changing endpoints (issue,
renew, revoke) require `Authorization: Bearer <token>`; reads stay open.
`PKION_ISSUER=vault` delegates signing, revocation, and CRL serving to Vault.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness, PKI initialization, and whether auth is enabled |
| POST | `/certificates` | Issue a certificate from a PEM CSR |
| GET | `/certificates` | List issued certificates |
| GET | `/certificates/{serial}` | Fetch one certificate and its metadata |
| POST | `/certificates/{serial}/renew` | Renew from a new-key CSR |
| POST | `/certificates/{serial}/revoke` | Revoke by decimal serial |
| GET | `/crl.pem` | CRL as PEM |
| GET | `/crl` | CRL as DER (`application/pkix-crl`) |
| GET | `/ca.pem` | Issuing CA certificate |
| GET | `/root.pem` | Root CA certificate |
| GET | `/chain.pem` | Issuing CA + root |
| GET | `/ca` | CA algorithms, validity, and fingerprints |
| GET | `/metrics` | Lifecycle counters |
| GET | `/issuance/options` | Kinds, revocation reasons, max validity |
| GET | `/pqc/report` | Live PQC benchmark and migration report |
| GET | `/dashboard/` | Static React dashboard (when built) |
| POST | `/ocsp` | OCSP request (DER) answered from the inventory |
| GET | `/ocsp/{request_b64}` | base64url-encoded OCSP request |

### Errors

Application errors use a structured detail object:

```json
{ "detail": { "code": "issuance_failed", "message": "CSR signature is invalid" } }
```

FastAPI's own schema validation errors (`422`) keep the framework's default
shape. Codes include `invalid_serial`, `issuance_failed`, `revocation_failed`,
`csr_too_large`, `not_found`, `certificate_file_error`, `unauthorized`, and
`pki_not_initialized`.

### `POST /certificates`

Request body:

```json
{
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n...",
  "kind": "server",
  "common_name": "demo",
  "dns_names": ["demo.local"],
  "ip_addresses": ["127.0.0.1"],
  "days": 90,
  "crl_url": "http://127.0.0.1:8000/crl.pem",
  "ca_url": "http://127.0.0.1:8000/ca.pem",
  "policy_oid": "1.3.6.1.4.1.99999.1.1"
}
```

Only `csr_pem` is required. `kind` is `server` (default) or `client`; `days`
is 1–3650; `crl_url`, `ca_url`, and `policy_oid` add the corresponding
extensions. At least one SAN must be available. Explicit `dns_names` /
`ip_addresses` win; CSR SANs are used only when neither is given.

Response `200`:

```json
{ "serial": "1234567890", "certificate_pem": "-----BEGIN CERTIFICATE-----\n..." }
```

Errors: `400` for an unparsable CSR, weak hash, invalid signature, policy
violation, or bad IP address; `401` without a valid token when auth is on;
`413` when the CSR exceeds `PKION_MAX_CSR_BYTES`; `422` for schema violations
(e.g. `kind: "ca"`).

### `GET /certificates`

```json
[
  {
    "serial": "1234567890",
    "subject": "CN=demo",
    "kind": "server",
    "sans": ["DNSName('demo.local')"],
    "not_valid_after": "2026-03-18T12:00:00+00:00",
    "revoked": false,
    "revoked_at": null,
    "reason": null,
    "renewed_by": null
  }
]
```

Ordered by issuance time. Metadata comes from SQLite, not from parsing files.

### `GET /certificates/{serial}`

Returns the fields above plus `certificate_pem`. `400` for a non-numeric
serial; `404` when the serial is unknown; `500` (`certificate_file_error`)
when the database row exists but the issued PEM is missing or corrupt.

### `POST /certificates/{serial}/renew`

Body:

```json
{ "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n...", "days": 90 }
```

`days` is optional and overrides the stored issuance profile. The CSR must use
a new key, keep the original common name, and request SANs that are a subset of
the original. The response has the same shape as issuance (`serial`,
`certificate_pem`). Errors: `400` (`renewal_failed`), `401`, `413`.

### `POST /certificates/{serial}/revoke`

Body: `{"reason": "key_compromise"}` (default `unspecified`).

Response:

```json
{
  "serial": "1234567890",
  "revoked": true,
  "reason": "key_compromise",
  "revoked_at": "2026-12-18T12:00:00+00:00"
}
```

The response always reports the stored entry, so revoking twice keeps the
first reason and date. Errors: `400` for a non-integer serial, an unknown
serial, or an unknown reason.

### CRL endpoints

`/crl.pem` returns `application/x-pem-file`; `/crl` returns DER as
`application/pkix-crl`. Both are `404` when the PKI has not been initialized.
Generating a CRL increments the persisted CRL number.

### Dashboard and reporting endpoints

- `GET /ca` → `{issuer, root, issuing}`; each CA entry has `role`, `subject`,
  `key_algorithm`, `signature_algorithm`, `not_valid_before`,
  `not_valid_after`, and `sha256_fingerprint`.
- `GET /metrics` → `{total, valid, expiring_30d, expired, revoked, renewed}`.
  `valid` excludes revoked and expired certificates; `expiring_30d` is a
  subset of `valid`.
- `GET /issuance/options` → `{kinds, revocation_reasons, max_validity_days}`.
- `GET /pqc/report?iterations=3&format=json|markdown` → runs the benchmark
  live (iterations 1–25) and returns capabilities, signature/KEM results, and
  recommendations; `format=markdown` returns a downloadable report.
- `GET /dashboard/` serves the built SPA; `/` redirects there when present.

### OCSP endpoints

`POST /ocsp` takes a DER-encoded OCSP request as the raw body and returns
`application/ocsp-response`. `GET /ocsp/{request_b64}` accepts the same
request as unpadded base64url. Certificates in the store answer GOOD or
REVOKED (with reason and revocation time); unknown serials get an
unsuccessful `UNAUTHORIZED` response because the builder cannot emit a
definitive UNKNOWN without the certificate. OCSP is not available with
`PKION_ISSUER=vault` (`501`).

## Python library

### `pkion.ca`

- `initialize_pki(out: Path, *, overwrite: bool = False) -> None` — create the
  CA hierarchy, directories, SQLite store, and chain bundle; raises
  `FileExistsError` for a non-empty target unless `overwrite` is set.
- `create_ca(subject, key_path, cert_path, issuer_key=None, issuer_cert=None, days=3650)`
  — returns the created `x509.Certificate`; a self-signed root when no issuer
  is given, otherwise an intermediate.
- `load_private_key(path) -> SupportedPrivateKey` — honors
  `PKION_CA_KEY_PASSWORD`; rejects unsupported key types.
- `load_certificate(path) -> x509.Certificate`

### `pkion.issuance`

- `issue_certificate(pki_dir, csr_pem, kind="server", common_name=None, dns_names=None,
  ip_addresses=None, days=90, crl_url=None, ca_url=None, policy_oid=None,
  vault_client=None) -> x509.Certificate` — applies policy, signs locally (or via
  Vault when `vault_client` is given), persists to `issued/` and SQLite, audits.
  Raises `ValueError` for policy violations.
- Constants: `MIN_RSA_KEY_SIZE` (2048), `MIN_EC_KEY_SIZE` (256),
  `MAX_VALIDITY_DAYS` (3650).

### `pkion.validation`

- `verify_chain(leaf, intermediate, root, *, hostname=None, mode="server", crl=None,
  intermediate_crl=None) -> bool`
- `verify_chain_or_raise(...) -> None` — same arguments; raises
  `cryptography.x509.verification.VerificationError` for path failures or
  `RevokedCertificateError` when a certificate is on a supplied CRL.
- `mode` is `server` or `client`; server mode requires `hostname`.
- `crl` must be issued by the leaf's issuer and `intermediate_crl` by the root;
  signatures and update windows are checked.

### `pkion.revocation`

- `revoke(pki_dir, serial, reason="unspecified", vault_client=None) -> dict` —
  returns the stored entry; raises `ValueError` for unknown reasons or
  unissued serials. Vault mode revokes there first.
- `is_revoked(pki_dir, serial) -> bool`
- `revoked_serials(pki_dir) -> set[int]`
- `generate_crl(pki_dir, encoding=serialization.Encoding.PEM, vault_client=None) -> bytes`
- `revoke_intermediate(pki_dir, reason="unspecified") -> dict` — revoke the
  issuing CA in the root registry.
- `generate_root_crl(pki_dir, encoding=serialization.Encoding.PEM) -> bytes`
- `REASONS` — mapping of accepted reason strings to `x509.ReasonFlags`.

### `pkion.renewal`

- `renew_certificate(pki_dir, serial, csr_pem, days=None, vault_client=None) -> x509.Certificate`
  — enforces a new key, common-name continuity, and a SAN subset of the
  original; carries over the stored profile; links `renewed_by`; audits.

### `pkion.vault`

- `VaultConfig(address, token, mount="pki", role="pkion", namespace=None)` with
  `from_env()` reading `VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_PKI_MOUNT`,
  `VAULT_PKI_ROLE`, and `VAULT_NAMESPACE`.
- `VaultPkiClient(config, transport=None)`:
  `sign(csr_pem, *, common_name=None, dns_names=None, ip_addresses=None, ttl=None)`,
  `revoke(serial)`, `crl(encoding=PEM)`, `close()`.
- `VaultError` (a `ValueError`) for Vault errors and unusable responses.

### `pkion.pqc`

Experimental post-quantum helpers. ML-KEM is a KEM for key establishment, not
a signature scheme.

- `capabilities() -> dict` — available backends and algorithms.
- `mldsa_sign_verify(algorithm="ML-DSA-65", message=..., backend="auto") -> bool`
- `mlkem_roundtrip(algorithm="ML-KEM-768", backend="auto") -> bool`
- `mldsa_certificate_experiment(algorithm="ML-DSA-65") -> dict`
- `benchmark_signatures(iterations=25) -> list[SignatureBenchmark]`
- `benchmark_kems(iterations=25) -> list[KemBenchmark]`
- `as_dicts(rows) -> list[dict]`
- `PqcUnavailableError` when neither backend supports an algorithm.

ML-DSA/ML-KEM need a recent `cryptography`; `liboqs-python` (extra `pqc`) is
an optional alternative backend.

### `pkion.store`

SQLite metadata store (`<pki>/metadata.sqlite3`).

- `initialize(pki_dir) -> None`
- `record_certificate(pki_dir, cert, kind, sans, profile=None) -> None`
- `list_certificates(pki_dir) -> list[dict]`
- `get_certificate(pki_dir, serial) -> dict | None`
- `revoke_certificate(pki_dir, serial, reason) -> dict | None`
- `revocations(pki_dir) -> dict[str, dict]`
- `revoked_serials(pki_dir) -> set[int]`
- `is_revoked(pki_dir, serial) -> bool`
- `next_crl_number(pki_dir) -> int`
- `mark_renewed(pki_dir, old_serial, new_serial) -> None`
- `expiring(pki_dir, within_days) -> list[dict]`

### `pkion.audit`

- `record_event(pki_dir, action, **fields) -> None` — append, hash-chain, and
  fsync one JSON event.
- `verify_audit_log(pki_dir) -> list[str]` — problems detected in the chain
  (empty means intact); detects edits and reordering, not truncation.
- `audit_log_path(pki_dir) -> Path`

### `pkion.ocsp`

- `build_ocsp_response(pki_dir, request_der) -> bytes` — DER OCSP response for
  the first certificate in the request (GOOD/REVOKED from the inventory, or an
  unsuccessful response for unknown serials).

## On-disk formats

### PKI directory

```text
var/pki/
├── root/
│   ├── ca.key            # RSA-3072, PKCS#8 PEM, mode 0600, optionally encrypted
│   └── ca.crt
├── issuing/
│   ├── ca.key
│   └── ca.crt
├── issued/
│   └── <serial>.crt      # decimal serial, PEM
├── revoked/              # reserved working directory
├── metadata.sqlite3      # certificates, revocations, CRL counter (+ -wal/-shm)
├── chain.pem             # issuing CA then root CA
└── audit.log
```

### `metadata.sqlite3`

| Table | Columns |
|---|---|
| `certificates` | `serial` (PK, text), `subject`, `kind`, `sans` (JSON array), `not_valid_before`, `not_valid_after`, `issued_at`, `renewed_by` (serial text or NULL), `profile` (JSON: days/crl_url/ca_url/policy_oid) |
| `revocations` | `serial` (PK, FK to certificates), `revoked_at`, `reason` |
| `metadata` | `key` (PK), `value` — holds the persisted `crl_number` and `root_crl_number` |
| `ca_revocations` | `serial` (PK), `revoked_at`, `reason` — revoked intermediate CA certificates |

Timestamps are ISO-8601 UTC strings. SQLite's WAL mode serializes writers
across processes and platforms. Schema changes are additive and tracked with
`PRAGMA user_version`; there are no downgrade migrations.

### `audit.log`

One JSON object per line:

```json
{"action": "issue", "kind": "server", "sans": ["DNSName('demo.local')"], "serial": "1234567890", "subject": "CN=demo", "timestamp": "2026-12-18T12:00:00+00:00"}
```

Actions: `initialize`, `issue`, `revoke`. The log is append-only by
convention, not tamper-evident.

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `PKION_HOME` | API and all CLI commands | PKI directory (default `./var/pki`) |
| `PKION_API_TOKEN` | API | If set, require `Authorization: Bearer <token>` on issue/revoke |
| `PKION_MAX_CSR_BYTES` | API | Maximum accepted CSR size (default 65536) |
| `PKION_CA_KEY_PASSWORD` | CA key load/save | Passphrase for encrypting/decrypting CA private keys |
| `PKION_ISSUER` | API, CLI | `local` (default) or `vault` |
| `VAULT_ADDR` | API, CLI | Vault base URL (required when `PKION_ISSUER=vault`) |
| `VAULT_TOKEN` | API, CLI | Vault token |
| `VAULT_PKI_MOUNT` | API, CLI | PKI secrets mount (default `pki`) |
| `VAULT_PKI_ROLE` | API, CLI | PKI role used for signing (default `pkion`) |
| `VAULT_NAMESPACE` | API, CLI | Optional Vault Enterprise namespace |
| `PKION_CORS_ORIGINS` | API | Comma-separated allowed origins (default `http://localhost:5173,http://127.0.0.1:5173`) |
| `PKION_DASHBOARD_DIR` | API | Directory of the built dashboard (default `dashboard/dist`) |

## Deployment

- **Docker:** `Dockerfile` plus `docker-compose.yml` (localhost port, `pki-data`
  volume, healthcheck, and an optional dev-mode Vault service behind the
  `vault` profile). See the usage guide.
- **Dashboard:** `cd dashboard && npm ci && npm run build` (or `npm run dev`
  for the Vite dev server on port 5173 with API proxying). FastAPI serves the
  built files from `dashboard/dist` unless `PKION_DASHBOARD_DIR` points
  elsewhere.
- **Terraform:** `terraform/{aws,gcp,azure}` provision a VM, firewall, and
  static IP; cloud-init installs Docker and optionally runs the container.
  See `terraform/README.md`.

## Versioning

The package follows semantic versioning for its demo API: `0.x` releases may
change function signatures and file formats without migration support.
`pkion.__version__` is the single source of truth; `pyproject.toml` reads it
dynamically.
