# PKIon — Enterprise PKI Starter

A **development/learning starter**, not a production certificate authority. It demonstrates a small X.509 PKI with an offline-style root, an issuing intermediate, CSR-based issuance, certificate-chain validation, CRL revocation, a FastAPI management API, and mutual-TLS exercise notes.

## What is included

- RSA root and intermediate CA generation using `cryptography`
- CSR policy checks (signature, key strength, no CA requests) and server/client certificate issuance
- RFC 5280 chain validation via `cryptography.x509.verification`, plus CRL revocation checks
- CRL generation with CRL number, authority key identifier, and revocation reasons
- FastAPI endpoints for health, issuing, listing, revoking, and publishing the CRL and CA certificates
- Append-only JSON Lines audit log of issuance and revocation
- Unit, API, and CLI tests and GitHub Actions CI across Python 3.11–3.13
- Design notes, usage guide, API/CLI reference, threat model, and PQC roadmap
- mTLS exercise notes in `examples/mtls`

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
# Create a private key and CSR with SANs (keep the key private)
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

Revoke it later and publish a CRL:

```bash
pkion revoke --pki ./var/pki --serial <serial> --reason key_compromise
pkion crl --pki ./var/pki --out ./var/crl.pem
```

Start the API:

```bash
PKION_HOME=./var/pki uvicorn pkion.api:app --reload
```

The API is intentionally a local demonstration. Do not expose it to the internet.

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness check |
| POST | `/certificates` | Issue from PEM CSR |
| GET | `/certificates` | List issued certificate metadata |
| POST | `/certificates/{serial}/revoke` | Revoke a certificate |
| GET | `/crl.pem` | Download the CRL as PEM |
| GET | `/crl` | Download the CRL as DER (`application/pkix-crl`) |
| GET | `/ca.pem` | Download the issuing CA certificate |
| GET | `/root.pem` | Download the root CA certificate |
| GET | `/chain.pem` | Download the issuing + root chain |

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

Every certificate must end up with at least one DNS or IP SAN, taken from the request or the CSR; CN-only certificates are rejected.

## Repository layout

```text
PKIon/
├── docs/                 # architecture, usage guide, reference, lifecycle, threat model, PQC roadmap
├── src/pkion/            # CA, issuance, validation, revocation, audit, API, CLI
├── scripts/              # CSR helper that does not need openssl
├── examples/mtls/        # mutual-TLS exercise notes
├── tests/                # unit, API, and CLI tests
└── .github/workflows/    # CI
```

## Security boundaries — read before using

This repository is deliberately **not production-ready**.

- The root and intermediate private keys are stored as PEM files for local learning. This is unsafe for a real CA.
- There is no authentication or authorization on the API.
- No HSM, KMS, Vault, key ceremony, backup, dual control, or audit-log tamper protection is implemented.
- Issued certificates are files and revocations live in a JSON registry; there is no database, and registry locking is POSIX-only.
- The audit log is append-only JSON Lines, not tamper-evident, and CRL numbers are derived from timestamps.
- Certificate profiles and policy checks are intentionally small.
- Do not use these certificates for real users, public services, or business-critical systems.
- Never commit `var/`, private keys, issued private keys, or secrets. The `.gitignore` excludes common key material.

For a real deployment, use a reviewed CA product or managed PKI, keep the root CA offline, protect issuing keys in an HSM/KMS, enforce strong identity proofing and authorization, and obtain an independent security review.

## Future work

This starter deliberately stops at the demonstration boundary. Next steps, roughly in order:

1. Authentication, role-based authorization, and approval workflows for the API.
2. SQLite-backed issuance metadata and revocations with migrations, plus tamper-evident audit events.
3. OCSP responder and automated certificate renewal.
4. Policy-driven certificate profiles and name constraints.
5. HSM/KMS-backed signing and key ceremony documentation.
6. A runnable mutual-TLS example; `examples/mtls` currently contains notes only.
7. ML-DSA experiments and standards-based interoperability testing. See [`docs/pqc-roadmap.md`](docs/pqc-roadmap.md).

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — components, flows, storage, and design decisions
- [`docs/usage-guide.md`](docs/usage-guide.md) — hands-on CLI, API, and library walkthrough
- [`docs/documentation.md`](docs/documentation.md) — CLI, HTTP API, Python API, and file-format reference
- [`docs/certificate-lifecycle.md`](docs/certificate-lifecycle.md) · [`docs/threat-model.md`](docs/threat-model.md) · [`docs/pqc-roadmap.md`](docs/pqc-roadmap.md)

## License

MIT — see [LICENSE](LICENSE).
