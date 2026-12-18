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
- Authentication or authorization on the API.
- Identity proofing, approval workflows, or production-grade audit integrity.
- A database, message queue, or any operational state beyond files.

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
| `pkion/validation.py` | RFC 5280 path validation and CRL checking | `verify_chain`, `verify_chain_or_raise` |
| `pkion/revocation.py` | Revocation registry, CRL generation | `revoke`, `is_revoked`, `generate_crl` |
| `pkion/audit.py` | Append-only JSON Lines event log | `record_event` |
| `pkion/api.py` | FastAPI management surface | `app` |
| `pkion/cli.py` | `pkion` command-line interface | `main` |

There is no service layer between the API/CLI and the library functions: both
adapters call the same code paths, which keeps behavior consistent and the
demo small.

## Flows

### Issuance

1. A client generates a key pair and a PKCS#10 CSR. The private key never
   leaves the client.
2. The CSR is submitted through the CLI or `POST /certificates`.
3. `issue_certificate` parses the CSR and applies policy:
   - the CSR signature must be valid;
   - the public key must be RSA >= 2048 bits, EC >= 256 bits, or Ed25519/Ed448;
   - the CSR must not request `BasicConstraints(ca=True)`;
   - at least one DNS or IP SAN must exist, merged from the CSR and explicit
     request values, de-duplicated.
4. The issuing CA signs a certificate with `basicConstraints=CA:FALSE`,
   `keyUsage`, `extendedKeyUsage`, `subjectKeyIdentifier`,
   `authorityKeyIdentifier`, and SAN. Optional CRL distribution point and AIA
   extensions are added when URLs are supplied.
5. The certificate is written to `issued/<serial>.crt` (decimal serial) and an
   `issue` event is appended to the audit log.

### Chain validation

`verify_chain` delegates path building and validation to
`cryptography.x509.verification`:

- the root is supplied as the trust anchor via `Store`;
- the intermediate is supplied as the only intermediate;
- `build_server_verifier(subject)` or `build_client_verifier()` enforces
  validity dates, CA constraints, path length, key usage, EKU, and name
  matching.

On top of that, if a CRL is supplied, the leaf is checked against it:
the CRL must be issued by the leaf's issuer, carry a valid signature, be
within its update window, and not list the leaf serial.

### Revocation and CRL publication

1. `revoke` validates the reason and that the serial exists in the issued
   store, then updates `revoked/registry.json` under a POSIX file lock. The
   write is atomic (`os.replace`). Repeat calls keep the first date and reason.
2. `generate_crl` signs a CRL with the issuing CA key. It contains the
   `authorityKeyIdentifier` and `CRLNumber` extensions and one entry per
   revoked serial with its reason code.
3. The API serves the CRL as PEM (`/crl.pem`) or DER (`/crl`).

## Storage layout

```text
var/pki/
├── root/
│   ├── ca.key            # RSA-3072, unencrypted PEM (demo only), mode 0600
│   └── ca.crt            # self-signed root
├── issuing/
│   ├── ca.key
│   └── ca.crt            # intermediate signed by the root
├── issued/
│   └── <serial>.crt      # decimal serial, PEM
├── revoked/
│   ├── registry.json     # serial -> {revoked_at, reason}
│   └── .registry.lock    # advisory lock file
├── chain.pem             # issuing CA + root CA
└── audit.log             # JSON Lines, one event per line
```

Nothing outside this directory is stateful. `PKION_HOME` selects a different
tree for the API and for CLI commands that are not `init --out`.

## Trust model

- The root certificate is the single trust anchor.
- The issuing CA is trusted only through a chain to the root.
- A valid signature does not establish identity: issuance policy, SAN
  matching, and revocation checking are what a relying party actually needs.
- CA private keys are the crown jewels. In this demo they are plain files; a
  real deployment keeps the root offline and the issuing key in an HSM/KMS.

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
- **Atomic registry writes and advisory locking.** Prevents half-written
  JSON and lost updates on POSIX systems; Windows runs without the lock.
- **Audit events are durable, not tamper-evident.** Each event is fsynced,
  but an attacker with write access can edit the log.

## Deliberate limitations

- No authentication, authorization, rate limiting, or TLS termination on the
  API.
- No HSM/KMS, encrypted key storage, key ceremony, backup, or dual control.
- No database: listing parses certificate files on each request.
- No OCSP responder, renewal automation, or certificate transparency.
- CRL numbers come from timestamps instead of a persisted monotonic counter.
- File locking is POSIX-only (`fcntl`).

## Extension points

- `issue_certificate` is the single signing choke point; policy checks,
  profile extensions, and audit hooks belong there.
- `validation.py` can grow OCSP checking beside the CRL check.
- The API can gain auth dependencies and a settings object without touching
  the library layer.
- Replacing the JSON registry with SQLite would give transactional
  revocations, a queryable issued-certificate index, and a foundation for
  tamper-evident audit.
