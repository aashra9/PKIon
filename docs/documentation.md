# Documentation reference

Reference material for the CLI, HTTP API, Python library, and on-disk formats.
For a tutorial see [`usage-guide.md`](usage-guide.md); for design see
[`architecture.md`](architecture.md).

## CLI

Installed as the `pkion` script; also available as `python -m pkion`.

```text
pkion init   [--out PATH] [--force]
pkion issue  [--pki PATH] --csr PATH --out PATH [--kind server|client]
               [--common-name CN] [--dns NAME]... [--ip ADDR]... [--days N]
               [--crl-url URL] [--ca-url URL]
pkion revoke [--pki PATH] --serial INT [--reason REASON]
pkion crl    [--pki PATH] [--out PATH] [--der]
```

| Command | Behavior |
|---|---|
| `init` | Creates root + issuing CA, working directories, `chain.pem`, and the audit log. Fails on a non-empty directory unless `--force`. |
| `issue` | Applies CSR policy and signs an end-entity certificate. Writes the certificate to `--out` and prints its serial. |
| `revoke` | Records a revocation for an issued serial. Idempotent. |
| `crl` | Writes the current CRL as PEM (default) or DER (`--der`). |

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

## HTTP API

Run with `uvicorn pkion.api:app`. The app is unauthenticated and intended for
localhost only. `PKION_HOME` selects the PKI directory, resolved per request.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness plus whether a PKI is initialized |
| POST | `/certificates` | Issue a certificate from a PEM CSR |
| GET | `/certificates` | List issued certificates |
| POST | `/certificates/{serial}/revoke` | Revoke by decimal serial |
| GET | `/crl.pem` | CRL as PEM |
| GET | `/crl` | CRL as DER (`application/pkix-crl`) |
| GET | `/ca.pem` | Issuing CA certificate |
| GET | `/root.pem` | Root CA certificate |
| GET | `/chain.pem` | Issuing CA + root |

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
  "ca_url": "http://127.0.0.1:8000/ca.pem"
}
```

Only `csr_pem` is required. `kind` is `server` (default) or `client`; `days`
is 1–3650; `crl_url`/`ca_url` add the corresponding discovery extensions.
At least one SAN must come from the CSR or the request.

Response `200`:

```json
{ "serial": "1234567890", "certificate_pem": "-----BEGIN CERTIFICATE-----\n..." }
```

Errors: `400` for an unparsable CSR, invalid signature, policy violation, or
bad IP address. `422` for schema violations (e.g. `kind: "ca"`).

### `GET /certificates`

```json
[
  {
    "serial": "1234567890",
    "subject": "CN=demo",
    "not_valid_after": "2026-03-18T12:00:00+00:00",
    "revoked": false
  }
]
```

Sorted by serial. The registry is read once per request.

### `POST /certificates/{serial}/revoke`

Body: `{"reason": "key_compromise"}` (default `unspecified`).

Response: `{"serial": "...", "revoked": true, "reason": "..."}`.
Errors: `400` if the serial is not a decimal integer, unknown, or never
issued; unknown reasons are also `400`.

### CRL endpoints

`/crl.pem` returns `application/x-pem-file`; `/crl` returns DER as
`application/pkix-crl`. Both are `404` when the PKI has not been initialized.

## Python library

### `pkion.ca`

- `initialize_pki(out: Path, *, overwrite: bool = False) -> None` — create the
  CA hierarchy and directories; raises `FileExistsError` for a non-empty
  target unless `overwrite` is set.
- `create_ca(subject, key_path, cert_path, issuer_key=None, issuer_cert=None, days=3650)`
  — returns the created `x509.Certificate`; a self-signed root when no issuer
  is given, otherwise an intermediate.
- `load_private_key(path) -> PrivateKeyTypes`
- `load_certificate(path) -> x509.Certificate`

### `pkion.issuance`

- `issue_certificate(pki_dir, csr_pem, kind="server", common_name=None, dns_names=None,
  ip_addresses=None, days=90, crl_url=None, ca_url=None) -> x509.Certificate`
  — applies policy, signs, persists to `issued/`, audits. Raises `ValueError`
  for policy violations.
- Constants: `MIN_RSA_KEY_SIZE` (2048), `MIN_EC_KEY_SIZE` (256),
  `MAX_VALIDITY_DAYS` (3650).

### `pkion.validation`

- `verify_chain(leaf, intermediate, root, *, hostname=None, mode="server", crl=None) -> bool`
- `verify_chain_or_raise(...) -> None` — same arguments; raises
  `cryptography.x509.verification.VerificationError` for path failures or
  `RevokedCertificateError` when the leaf is on the CRL.
- `mode` is `server` or `client`. With `hostname=None` in server mode the
  leaf's first SAN is used, which validates the chain but not an independent
  identity.
- `crl` must be issued by the leaf's issuer; its signature and update window
  are checked.

### `pkion.revocation`

- `revoke(pki_dir, serial, reason="unspecified") -> None` — raises
  `ValueError` for unknown reasons or serials not in `issued/`.
- `is_revoked(pki_dir, serial) -> bool`
- `revoked_serials(pki_dir) -> set[int]`
- `generate_crl(pki_dir, encoding=serialization.Encoding.PEM) -> bytes`
- `REASONS` — mapping of accepted reason strings to `x509.ReasonFlags`.

### `pkion.audit`

- `record_event(pki_dir, action, **fields) -> None` — append and fsync one
  JSON event.
- `audit_log_path(pki_dir) -> Path`

## On-disk formats

### PKI directory

```text
var/pki/
├── root/
│   ├── ca.key            # RSA-3072, PKCS#8 PEM, unencrypted (demo only), mode 0600
│   └── ca.crt
├── issuing/
│   ├── ca.key
│   └── ca.crt
├── issued/
│   └── <serial>.crt      # decimal serial, PEM
├── revoked/
│   ├── registry.json
│   └── .registry.lock
├── chain.pem             # issuing CA then root CA
└── audit.log
```

### `revoked/registry.json`

```json
{
  "1234567890": {
    "revoked_at": "2026-12-18T12:00:00+00:00",
    "reason": "key_compromise"
  }
}
```

Keys are decimal serial strings. Updates are atomic (`os.replace`) and
serialized with `fcntl` on POSIX; on Windows there is no lock.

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
| `PKION_HOME` | API; CLI `init`/`issue`/`revoke`/`crl` defaults | PKI directory (default `./var/pki`) |

## Versioning

The package follows semantic versioning for its demo API: `0.x` releases may
change function signatures and file formats without migration support.
Current version: see `pkion.__version__` or `pyproject.toml`.
