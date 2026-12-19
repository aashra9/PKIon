# Architecture

PKIon is a two-level demonstration certificate authority. It exists to show
the shape of a small PKI end to end: CA creation, CSR-based issuance, RFC 5280
chain validation, CRL revocation, and a management API. It is deliberately not
production software; see [`threat-model.md`](threat-model.md) for the gaps.

## Goals and non-goals

**Goals**

- A readable, dependency-light reference implementation of PKI concepts.
- Correct use of `cryptography` primitives, including its RFC 5280 verifier.
- Explicit policy checks rather than trusting CSR contents.
- Documentation honest about what is and is not secure.

**Non-goals**

- HSM/KMS key protection, key ceremonies, dual control, or high availability.
- A full authentication/authorization system; the API offers at most a single
  shared bearer token.
- Identity proofing, approval workflows, or production-grade audit integrity.
- A migration story for the demo database schema.

## PKI hierarchy

```text
Root CA (self-signed, 10 years, path length 1)
  |
  +-- signs
  |
Issuing CA (intermediate, 5 years, path length 0)
  |
  +-- signs
  |
End-entity certificates (serverAuth or clientAuth, 90 days by default)
```

The root is the only trust anchor. Relying parties must trust the root
explicitly; the intermediate is trusted only through a valid chain to it.

## Component map

| Module | Responsibility | Key entry points |
|---|---|---|
| `pkion/ca.py` | Root/intermediate creation, key and certificate loading | `create_ca`, `initialize_pki` |
| `pkion/issuance.py` | CSR policy checks, SAN handling, end-entity signing | `issue_certificate` |
| `pkion/renewal.py` | New-key renewal with identity continuity checks | `renew_certificate` |
| `pkion/validation.py` | RFC 5280 path validation and CRL checking | `verify_chain`, `verify_chain_or_raise` |
| `pkion/revocation.py` | Revocation policy and CRL generation (issuing CA and root) | `revoke`, `revoke_intermediate`, `generate_crl`, `generate_root_crl` |
| `pkion/ocsp.py` | OCSP responder over the inventory | `build_ocsp_response` |
| `pkion/store.py` | SQLite metadata: certificates, revocations, CRL numbers | `record_certificate`, `revoke_certificate`, `next_crl_number` |
| `pkion/audit.py` | Append-only JSON Lines event log | `record_event` |
| `pkion/vault.py` | Optional Vault PKI HTTP client | `VaultPkiClient`, `VaultConfig` |
| `pkion/api.py` | FastAPI management surface | `app` |
| `pkion/cli.py` | `pkion` command-line interface | `main` |
| `dashboard/` | React + TypeScript operator UI | `App.tsx`, `api.ts` |

There is no service layer between the API/CLI and the library functions: both
adapters call the same code paths, which keeps behavior consistent and the
demo small.

## Flows

### Issuance

1. A client generates a key pair and a PKCS#10 CSR. The private key never
   leaves the client.
2. The CSR is submitted through the CLI or `POST /certificates`.
3. `issue_certificate` parses the CSR and applies policy:
   - the CSR signature hash must not be MD5/SHA-1 and its signature must be valid;
   - the public key must be RSA >= 2048 bits, EC >= 256 bits, or Ed25519/Ed448;
   - the CSR must not request `BasicConstraints(ca=True)`;
   - at least one DNS or IP SAN must exist. Explicit request SANs win;
     CSR SANs are used only when none are given, and duplicates are removed.
4. The issuing CA signs a certificate with `basicConstraints=CA:FALSE`,
   `keyUsage`, `extendedKeyUsage`, `subjectKeyIdentifier`,
   `authorityKeyIdentifier`, and SAN. Optional CRL distribution point, AIA,
   and certificate-policies extensions are added when supplied.
5. The certificate is written to `issued/<serial>.crt` (decimal serial),
   recorded in SQLite, and an `issue` event is appended to the audit log.

### Chain validation

`verify_chain` delegates path building and validation to
`cryptography.x509.verification`:

- the root is supplied as the trust anchor via `Store`;
- the intermediate is supplied as the only intermediate;
- `build_server_verifier(subject)` or `build_client_verifier()` enforces
  validity dates, CA constraints, path length, key usage, EKU, and name
  matching. Server mode requires a hostname, so identity matching is never
  silently skipped.

On top of that, CRLs can be supplied: `crl` checks the leaf against the
issuing CA's CRL and `intermediate_crl` checks the intermediate against a
root-issued CRL. A CRL must be issued by the certificate's issuer, carry a
valid signature, be within its update window, and not list the serial.

### Renewal

Renewal is deliberately new-key only:

1. The subject generates a fresh key pair and CSR.
2. `renew_certificate` checks that the old serial exists, is unrevoked, and has
   not been renewed; that the CSR key differs from the old key; that the common
   name is unchanged; and that the new SAN set is a subset of the old one.
3. `issue_certificate` signs the new certificate with the stored profile
   (kind, validity, extension URLs) and indexes it.
4. The old row is linked with `renewed_by` and a `renew` audit event is written.
   The old certificate stays valid until it expires.

`pkion expiring` and batch `pkion renew --expiring-within` operate on the same
inventory; batch mode requires prepared `<serial>.csr` files, so private keys
are never generated on the CA host.

### Vault mode

With `PKION_ISSUER=vault`, the API and CLI use `VaultPkiClient` instead of the
local CA key:

- issuance forwards the CSR (plus explicit DNS/IP SANs and a TTL) to
  `POST /v1/<mount>/sign/<role>`;
- revocation calls `POST /v1/<mount>/revoke`;
- CRLs are proxied from `GET /v1/<mount>/crl[/pem]`.

PKIon still enforces its CSR policy, keeps the SQLite inventory, and writes
audit events; Vault owns the signing key and its own CA state. The local CA
files are unused in this mode.

### Revocation and CRL publication

1. `revoke` validates the reason and that the serial exists in the SQLite
   issued-certificate table, then inserts the revocation. The insert is
   transactional and `INSERT OR IGNORE` keeps the first date and reason, so
   repeat and concurrent calls are safe.
2. `generate_crl` signs a CRL with the issuing CA key. It contains the
   `authorityKeyIdentifier` and a persisted, monotonically increasing
   `CRLNumber`, plus one entry per revoked serial with its reason code.
3. The API serves the CRL as PEM (`/crl.pem`) or DER (`/crl`).
4. Revoking the issuing intermediate records it in `ca_revocations`; the
   root-signed CRL (`pkion crl --root`) covers it, and validation accepts it
   via `intermediate_crl`.

### Dashboard

The React SPA (`dashboard/`, built with Vite) is a pure API client: FastAPI
serves `dashboard/dist` at `/dashboard` when it exists (`PKION_DASHBOARD_DIR`
overrides the location), and the SPA fetches the same JSON endpoints as the
CLI. In development, Vite serves the SPA on port 5173 and proxies API paths to
the FastAPI process; CORS allows those origins. The dashboard never touches the
PKI directory directly, and its bearer token lives in `sessionStorage` only.

### OCSP

`POST /ocsp` parses a DER OCSP request, looks the serial up in SQLite, and
answers GOOD or REVOKED (with reason and revocation time from the store),
signed by the issuing CA with the CA certificate embedded in the response.
Unknown serials receive an unsuccessful response because the builder cannot
emit a definitive UNKNOWN status without the certificate.

## Storage layout

```text
var/pki/
├── root/
│   ├── ca.key            # RSA-3072, PEM, mode 0600 (optionally passphrase-encrypted)
│   └── ca.crt            # self-signed root
├── issuing/
│   ├── ca.key
│   └── ca.crt            # intermediate signed by the root
├── issued/
│   └── <serial>.crt      # decimal serial, PEM
├── revoked/              # reserved working directory
├── metadata.sqlite3      # certificates, revocations, CRL counter (+ -wal/-shm files)
├── chain.pem             # issuing CA + root CA
└── audit.log             # JSON Lines, one event per line
```

Nothing outside this directory is stateful. `PKION_HOME` selects a different
tree for the API and for every CLI command.

## Trust model

- The root certificate is the single trust anchor.
- The issuing CA is trusted only through a chain to the root.
- A valid signature does not establish identity: issuance policy, SAN
  matching, and revocation checking are what a relying party actually needs.
- CA private keys are the crown jewels. In this demo they are files that can
  be passphrase-protected with `PKION_CA_KEY_PASSWORD`; a real deployment
  keeps the root offline and the issuing key in an HSM/KMS.

## Security design decisions

- **Official path validation over a hand-rolled verifier.** `cryptography`'s
  verifier implements RFC 5280 rules (CA flags, path length, EKU, name
  constraints) that a demo verifier would get wrong.
- **SAN required for every certificate.** Modern TLS stacks ignore CN, and
  `cryptography`'s client verifier rejects certificates without a SAN.
- **Policy checks before signing.** A CSR is untrusted input; CA:TRUE
  requests and weak keys are rejected.
- **Short-lived leaves.** 90 days by default, configurable up to 3650.
- **Key identifiers everywhere.** SKI/AKI make path building and CRL matching
  reliable.
- **Explicit SANs win over CSR SANs.** A CSR is requester-controlled, so its
  SANs cannot add names to an explicitly scoped request.
- **Transactional metadata over files.** SQLite serializes writers on every
  platform, gives revocation and CRL numbering a single source of truth, and
  supports additive migrations via `PRAGMA user_version`.
- **Renewal never reuses keys.** A compromised key cannot be renewed into a new
  certificate; continuity is enforced on identity, not key material.
- **Vault is an optional issuer, not a dependency.** The local demo path is
  unchanged when `PKION_ISSUER` is unset, and the same policy checks run before
  Vault sees the CSR.
- **Hash-chained audit events.** Each event includes the previous event's
  hash and is fsynced; edits and reordering are detectable with
  `pkion audit verify`, though truncation of the newest events is not.

## Deliberate limitations

- No authorization model beyond an optional shared bearer token, no rate
  limiting, and no TLS termination on the API.
- No HSM/KMS, key ceremony, backup, or dual control; key protection is limited
  to an optional passphrase.
- Additive SQLite migrations only; there is no downgrade path.
- No certificate transparency or in-process renewal scheduler (renewal is
  driven by the CLI or an external cron/agent).
- The audit hash chain cannot detect truncation of the newest events, and its
  line atomicity on Windows is best-effort.
- Vault mode is a thin delegation: no Vault-side role design, policy review, or
  HA configuration is included.
- The dashboard has no authorization on reads, no CSP, and token storage in
  `sessionStorage`; `/pqc/report` runs expensive key generation unauthenticated.
- Terraform modules provision a single demo VM per cloud; no managed
  database, load balancer, or hardened network baseline.

## Extension points

- `issue_certificate` is the single signing choke point; policy checks,
  profile extensions, and audit hooks belong there.
- `validation.py` can grow OCSP checking beside the CRL check.
- `store.py` can gain schema migrations and tables for approvals or audit.
- The API can gain per-role authorization on top of the token dependency.
- `examples/mtls` shows how to wire the issued certificates into real TLS
  contexts.
