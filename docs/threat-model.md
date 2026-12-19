# Threat model (starter)

## Assets
- Root CA private key
- Issuing CA private key
- Issued certificates and the SQLite metadata store
- CA API and issuance policy
- Audit log

## Threats
- Theft of CA private keys
- Unauthorized certificate issuance
- Malicious or misleading CSR subject/SAN values
- API abuse and denial of service
- Revocation data or CRL tampering
- Compromise of build/deployment credentials
- Harvest-now, decrypt-later attacks on key establishment (see [`pqc-migration.md`](pqc-migration.md))
- Dashboard token theft via XSS or a local process reading `sessionStorage`
- Denial of service through the unauthenticated, CPU-heavy PQC benchmark endpoint

## Current mitigations
- Private key files are excluded from Git by `.gitignore`.
- Key files are created with restrictive filesystem permissions where supported, and can be passphrase-encrypted with `PKION_CA_KEY_PASSWORD`.
- CSR policy checks: valid signature, no MD5/SHA-1, minimum key sizes, no CA:TRUE requests.
- Explicit SANs win over CSR SANs; every certificate needs at least one SAN.
- End-entity certificates have short demo validity (90 days by default).
- Revocations and CRL numbers are transactional in SQLite.
- CRLs carry a persisted CRL number, AKI, and reason codes; chain validation uses `cryptography`'s RFC 5280 verifier.
- The API is documented as local-only, can require a shared bearer token (`PKION_API_TOKEN`), and caps CSR size (`PKION_MAX_CSR_BYTES`).
- Issuance and revocation events are written to a hash-chained audit log.
- The dashboard is a static SPA served by the API; it renders no API-provided HTML, keeps the token in `sessionStorage`, and CORS is limited to configured dev origins.

## Known gaps
Only a single shared token (no per-user authentication or authorization),
no identity proofing, approval workflow, HSM, key ceremony, tamper-evident
audit trail, rate limiting, OCSP over TLS, dashboard CSP, or hardened
operational process. The demo API must not be internet-exposed.
