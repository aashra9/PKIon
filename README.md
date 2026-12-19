# PKIon — Enterprise PKI for practice

A (demo-level) certificate authority. It demonstrates a small X.509 PKI consisting of:
1. an offline-style root, 
2. an issuing intermediate, 
3. CSR-based issuance,
4. certificate-chain validation,
5. CRL revocation,
6. a FastAPI management API, and 
7. a mutual-TLS example.

## What is included

1. RSA root and intermediate CA generation using `cryptography`
2. CSR policy checks (signature hash, key strength, no CA requests) and server/client certificate issuance
3. RFC 5280 chain validation via `cryptography.x509.verification`, plus CRL revocation checks
4. CRL generation with a persisted CRL number, authority key identifier, revocation reasons, and a root-signed CRL for intermediate revocation
5. FastAPI endpoints for health, issuing, listing, fetching, renewing, revoking, publishing the CRL and CA certificates, and an OCSP responder, with optional bearer-token auth
6. Certificate renewal with mandatory new keys, a bulk expiring scan, and a `renewed_by` inventory link
7. SQLite metadata store for issued certificates, revocations, and CRL numbers, with schema migrations
8. Hash-chained JSON Lines audit log of issuance, renewal, and revocation (`pkion audit verify` detects edits and reordering)
9. Optional HashiCorp Vault PKI backend (`PKION_ISSUER=vault`)
10. Docker image + compose file, and Terraform modules for AWS, GCP, and Azure
11. Unit, API, and CLI tests with coverage, mypy, ruff, and GitHub Actions CI across Python 3.11–3.13 on Linux, macOS, and Windows
12. Design notes, usage guide, API/CLI reference, threat model, and PQC roadmap
13. Runnable mutual-TLS client/server example in `examples/mtls`
14. PQC experiments (ML-DSA, ML-KEM, traditional vs PQC benchmarks) with a migration guide in `docs/pqc-migration.md`
15. `pkion verify`, `pkion inspect`, and `pkion audit verify` CLI helpers
16. React security dashboard (`dashboard/`) with certificate lifecycle, cryptographic inventory, issue/revoke actions, and live PQC migration reports

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

Initialize a local demo PKI:

```bash
pkion init --out ./var/pki
```

Issue a server certificate from a CSR:

```bash
# Create a private key and CSR with SANs (no OpenSSL needed)
python scripts/make_csr.py --out ./var/csr \
  --common-name localhost --dns localhost --ip 127.0.0.1

pkion issue \
  --pki ./var/pki \
  --csr ./var/csr/request.csr \
  --out server.crt \
  --kind server \
  --dns localhost \
  --ip 127.0.0.1
```

<details>
<summary>Using OpenSSL instead</summary>

```bash
# Some openssl builds cannot find their config file; prefix with
# OPENSSL_CONF=/dev/null or put a working openssl first on PATH.
openssl req -new -newkey rsa:2048 -nodes \
  -keyout server.key -out server.csr \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

`-addext` requires OpenSSL 1.1.1+ (it is unavailable in LibreSSL).

</details>

Renew it with a fresh key before expiry:

```bash
python scripts/make_csr.py --out ./var/csr-new \
  --common-name localhost --dns localhost --ip 127.0.0.1
pkion renew --pki ./var/pki --serial <serial> \
  --csr ./var/csr-new/request.csr --out server-new.crt
pkion expiring --pki ./var/pki --within 30   # what needs attention
```

Revoke it later and publish a CRL:

```bash
pkion revoke --pki ./var/pki --serial <serial> --reason key_compromise
pkion crl --pki ./var/pki --out ./var/crl.pem
```

Check it from the shell:

```bash
pkion inspect server.crt --pki ./var/pki
pkion verify --leaf server.crt --hostname localhost --crl ./var/crl.pem --pki ./var/pki
pkion audit verify --pki ./var/pki
```

Start the API:

```bash
PKION_HOME=./var/pki uvicorn pkion.api:app --reload
```

Build the dashboard and open <http://127.0.0.1:8000/dashboard/>:

```bash
cd dashboard && npm ci && npm run build && cd ..
```

The API is intentionally a local demonstration. Do not expose it to the internet.

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness check |
| POST | `/certificates` | Issue from PEM CSR |
| GET | `/certificates` | List issued certificate metadata |
| GET | `/certificates/{serial}` | Fetch one certificate and its metadata |
| POST | `/certificates/{serial}/renew` | Renew with a new-key CSR |
| POST | `/certificates/{serial}/revoke` | Revoke a certificate |
| GET | `/crl.pem` | Download the CRL as PEM |
| GET | `/crl` | Download the CRL as DER (`application/pkix-crl`) |
| GET | `/ca.pem` | Download the issuing CA certificate |
| GET | `/root.pem` | Download the root CA certificate |
| GET | `/chain.pem` | Download the issuing + root chain |
| GET | `/ca` | CA algorithms, validity, and fingerprints |
| GET | `/metrics` | Lifecycle counters for the dashboard |
| GET | `/issuance/options` | Accepted kinds, reasons, and validity limits |
| GET | `/pqc/report` | Live PQC benchmark and migration report (`format=markdown` for download) |
| GET | `/dashboard/` | The React security dashboard (when built) |
| POST | `/ocsp` | OCSP request (DER) → OCSP response |
| GET | `/ocsp/{request_b64}` | OCSP request as base64url path segment |

Example issuance request:

```json
{
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----",
  "kind": "client",
  "common_name": "demo-client",
  "dns_names": ["demo-client.local"],
  "ip_addresses": [],
  "days": 90,
  "crl_url": "http://127.0.0.1:8000/crl.pem",
  "ca_url": "http://127.0.0.1:8000/ca.pem"
}
```

Every certificate must end up with at least one DNS or IP SAN. Explicit request SANs take precedence; CSR SANs are used only when none are given. CN-only certificates are rejected.

## Repository layout

```text
PKIon/
├── docs/                 # architecture, usage guide, reference, lifecycle, threat model, PQC roadmap
├── src/pkion/            # CA, issuance, renewal, validation, revocation, store, audit, Vault, API, CLI
├── scripts/              # CSR helper (no openssl needed) and OpenAPI export
├── examples/mtls/        # runnable mutual-TLS client/server example
├── terraform/            # AWS, GCP, and Azure modules
├── dashboard/            # React + TypeScript security dashboard
├── Dockerfile            # container image (API + built dashboard)
├── docker-compose.yml    # local container deployment
├── tests/                # unit, API, and CLI tests
└── .github/workflows/    # CI
```

## Security boundaries — read before using

This repository is deliberately **not production-ready**.

- The root and intermediate private keys are stored as PEM files (optionally passphrase-encrypted) for local learning. This is unsafe for a real CA.
- The API has no authorization model beyond an optional single shared bearer token.
- No HSM, KMS, key ceremony, backup, dual control, or audit-log tamper protection is implemented. Vault mode delegates signing to Vault, but the deployment still needs a real security review.
- Issued certificates are files while metadata and revocations live in SQLite; migrations are additive and there is no downgrade path.
- The audit log is hash-chained, so edits and reordering are detectable, but the newest events can be truncated and the log is not externally checkpointed.
- Certificate profiles and policy checks are intentionally small.
- Do not use these certificates for real users, public services, or business-critical systems.
- Never commit `var/`, private keys, issued private keys, or secrets. The `.gitignore` excludes common key material.

For a real deployment, use a reviewed CA product or managed PKI, keep the root CA offline, protect issuing keys in an HSM/KMS, enforce strong identity proofing and authorization, and obtain an independent security review.

## Roadmap

1. Add per-role authorization and approval workflows on top of the shared token.
2. Add external audit checkpoints (the hash chain cannot detect truncation) and tamper-proof audit storage.
3. Add policy-driven certificate profiles, name constraints, and allowed-SAN-suffix enforcement.
4. Add HSM/KMS-backed signing and key ceremony documentation.
5. Add hybrid PQC deployments and cross-implementation interoperability testing. See [`docs/pqc-roadmap.md`](docs/pqc-roadmap.md).

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — components, flows, storage, and design decisions
- [`docs/usage-guide.md`](docs/usage-guide.md) — hands-on CLI, API, and library walkthrough
- [`docs/documentation.md`](docs/documentation.md) — CLI, HTTP API, Python API, and file-format reference
- [`docs/dashboard.md`](docs/dashboard.md) — security dashboard architecture and threat notes
- [`docs/certificate-lifecycle.md`](docs/certificate-lifecycle.md) · [`docs/threat-model.md`](docs/threat-model.md) · [`docs/pqc-roadmap.md`](docs/pqc-roadmap.md) · [`docs/pqc-migration.md`](docs/pqc-migration.md)
- [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
