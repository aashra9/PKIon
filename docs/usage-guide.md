# Usage guide

A hands-on walkthrough of the demo PKI. For endpoint and function details see
[`documentation.md`](documentation.md); for internals see
[`architecture.md`](architecture.md).

## Requirements

- Python 3.11+
- OpenSSL (optional, for creating CSRs by hand)

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Set a PKI home once per shell if you do not want to pass `--pki` everywhere:

```bash
export PKION_HOME=./var/pki
```

## 1. Initialize the PKI

```bash
pkion init --out ./var/pki
```

This creates the root CA, the issuing CA, `issued/`, `revoked/`,
`metadata.sqlite3`, `chain.pem`, and `audit.log` under `./var/pki`.

To protect the CA keys with a passphrase, export
`PKION_CA_KEY_PASSWORD` before `init` and keep it set for every later command.
This is still file-based key storage, not an HSM.

`init` refuses to touch a non-empty directory because regenerating the CAs
invalidates every certificate ever issued. To start over deliberately:

```bash
pkion init --out ./var/pki --force
```

## 2. Create a key and CSR

The private key stays with the requester; only the CSR is submitted. The
helper script uses `cryptography`, so no OpenSSL install is needed:

```bash
python scripts/make_csr.py --out ./var/csr \
  --common-name localhost --dns localhost --ip 127.0.0.1
```

It writes `./var/csr/key.pem` (keep it private) and `./var/csr/request.csr`.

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

`-addext` requires OpenSSL 1.1.1+ and is unavailable in LibreSSL.

</details>

Minimum key policy: RSA >= 2048 bits, EC >= 256 bits, or Ed25519/Ed448. DSA
is rejected.

## 3. Issue a certificate

```bash
pkion issue \
  --pki ./var/pki \
  --csr ./var/csr/request.csr \
  --out server.crt \
  --kind server \
  --dns localhost \
  --ip 127.0.0.1 \
  --crl-url http://127.0.0.1:8000/crl.pem \
  --ca-url http://127.0.0.1:8000/ca.pem
```

Notes:

- Every certificate must end up with at least one DNS or IP SAN. Explicit
  `--dns`/`--ip` values win; CSR SANs are used only when none are given.
  Duplicates are removed.
- `--common-name` replaces the CSR's CN but keeps its other subject fields.
- `--kind client` produces a clientAuth certificate instead of serverAuth.
- `--days` sets validity (default 90, maximum 3650).
- `--crl-url` embeds a CRL distribution point, `--ca-url` embeds an AIA
  caIssuers URL, and `--policy-oid` embeds a certificate policies OID. All
  three are optional.
- The serial number printed on success identifies the certificate everywhere
  (files, API, CRL). Issued files are stored as `issued/<serial>.crt` and
  indexed in `metadata.sqlite3`.

## 4. Run the API

```bash
PKION_HOME=./var/pki uvicorn pkion.api:app --reload
```

Interactive docs are at <http://127.0.0.1:8000/docs>.

If `PKION_API_TOKEN` is set, state-changing requests (issue, revoke) need
`Authorization: Bearer <token>`. Reads stay open:

```bash
export PKION_API_TOKEN=change-me
curl -s http://127.0.0.1:8000/certificates \
  -H "Authorization: Bearer $PKION_API_TOKEN"
```

Issue via HTTP:

```bash
curl -s http://127.0.0.1:8000/certificates \
  -H 'content-type: application/json' \
  -d "$(python - <<'PY'
import json
print(json.dumps({"csr_pem": open("var/csr/request.csr").read(), "kind": "server",
                  "dns_names": ["localhost"], "ip_addresses": ["127.0.0.1"]}))
PY
)"
```

List, fetch, revoke, and fetch the CRL:

```bash
curl -s http://127.0.0.1:8000/certificates
curl -s http://127.0.0.1:8000/certificates/<serial>
curl -s -X POST http://127.0.0.1:8000/certificates/<serial>/revoke \
  -H 'content-type: application/json' -d '{"reason": "key_compromise"}'
curl -s http://127.0.0.1:8000/crl.pem
```

> The API is unauthenticated unless `PKION_API_TOKEN` is set, and even then it
> is a single shared token. Bind it to localhost only.

## 5. Revoke and publish the CRL from the CLI

```bash
pkion revoke --pki ./var/pki --serial <serial> --reason key_compromise
pkion crl --pki ./var/pki --out ./var/crl.pem        # PEM
pkion crl --pki ./var/pki --out ./var/crl.der --der  # DER
```

Valid reasons: `unspecified`, `key_compromise`, `ca_compromise`,
`affiliation_changed`, `superseded`, `cessation_of_operation`,
`certificate_hold`, `privilege_withdrawn`, `aa_compromise`.

Revoking is idempotent: a second call keeps the original date and reason, and
the command/API report the stored reason rather than the latest request.

The issuing intermediate can also be revoked from the root, with a root-signed
CRL published for it:

```bash
pkion revoke-ca --pki ./var/pki --reason key_compromise
pkion crl --pki ./var/pki --out ./var/root-crl.pem --root
```

Then `pkion verify --intermediate-crl ./var/root-crl.pem` rejects chains built
on the revoked intermediate.

## 6. Validate a chain in Python

```python
from cryptography import x509
from pkion.ca import load_certificate
from pkion.validation import verify_chain, verify_chain_or_raise

leaf = load_certificate("server.crt")
intermediate = load_certificate("var/pki/issuing/ca.crt")
root = load_certificate("var/pki/root/ca.crt")
crl = x509.load_pem_x509_crl(open("var/crl.pem", "rb").read())

assert verify_chain(leaf, intermediate, root, hostname="localhost")
assert verify_chain(leaf, intermediate, root, hostname="localhost", crl=crl)

# mode="client" for clientAuth certificates; raises with the reason on failure
verify_chain_or_raise(leaf, intermediate, root, hostname="localhost")
```

`verify_chain` returns a bool; `verify_chain_or_raise` raises
`cryptography.x509.verification.VerificationError` or
`RevokedCertificateError`. `hostname` is required for server-mode validation,
and `intermediate_crl=` accepts a root-issued CRL to check the intermediate.
No tooling generates that CRL yet.

## 7. Inspect the results

```bash
openssl x509 -in server.crt -noout -text
openssl crl  -in var/crl.pem -noout -text
cat var/pki/audit.log
sqlite3 var/pki/metadata.sqlite3 \
  "select serial, kind, not_valid_after, reason from certificates
   left join revocations using (serial)"
```

`audit.log` is JSON Lines; each line records a timestamp, an action
(`initialize`, `issue`, `renew`, `revoke`), and action-specific fields.

## 8. Renew certificates

Renewal always requires a fresh key and CSR; the old key is never reused.

```bash
python scripts/make_csr.py --out ./var/csr-new \
  --common-name localhost --dns localhost
pkion renew --pki ./var/pki --serial <serial> \
  --csr ./var/csr-new/request.csr --out server-new.crt
```

The new CSR must keep the original common name and may only narrow the SAN
set. The old certificate is linked to its replacement (`renewed_by`) and stays
valid until it expires.

To find work and renew in bulk, prepare one `<serial>.csr` per certificate
outside the CA host first:

```bash
pkion expiring --pki ./var/pki --within 30
pkion renew --pki ./var/pki --expiring-within 30 \
  --csr-dir ./var/csrs --out-dir ./var/renewed
```

Certificates without a matching CSR are reported and skipped.

## 9. Run with Docker

```bash
docker compose build
docker compose run --rm api pkion init
docker compose up -d
curl -s http://127.0.0.1:8000/health
```

The PKI lives in the `pki-data` volume, the port is bound to localhost, and
`PKION_API_TOKEN` from your shell (or `.env`) enables bearer-token auth.

## 10. Use Vault as the issuer

With a Vault PKI mount and role configured:

```bash
export PKION_ISSUER=vault
export VAULT_ADDR=http://127.0.0.1:8200
export VAULT_TOKEN=...
export VAULT_PKI_MOUNT=pki
export VAULT_PKI_ROLE=pkion
pkion issue --pki ./var/pki --csr ./var/csr/request.csr \
  --out server.crt --dns localhost
```

In Vault mode Vault signs, revokes, and serves the CRL; the local CA files are
not used, while PKIon keeps the inventory and audit log. With
`PKION_ISSUER` unset the local CA path is unchanged.

With Docker, a dev-mode Vault is available behind a compose profile:

```bash
docker compose --profile vault up -d vault
docker compose exec vault vault secrets enable pki
docker compose exec vault vault write pki/root/generate/internal \
  common_name="Vault Demo Root" ttl=87600h
docker compose exec vault vault write pki/roles/pkion allow_any_name=true max_ttl=720h
```

Then set `PKION_ISSUER=vault`, `VAULT_ADDR=http://vault:8200`, and
`VAULT_TOKEN=dev-root-token` in `.env` and restart the API.

## 11. Provision cloud infrastructure

`terraform/{aws,gcp,azure}` provision a VM, firewall, and static IP, and
cloud-init runs the container. See [`../terraform/README.md`](../terraform/README.md)
for variables, costs, and cleanup.

## 12. Post-quantum experiments

These are isolated experiments; the CA itself remains RSA-3072.

```bash
pkion pqc info
pkion pqc benchmark --iterations 100
pkion pqc benchmark --kem --iterations 100
pkion pqc benchmark --json > pqc.json
```

ML-DSA and ML-KEM use `cryptography` when the installed version provides
them. `liboqs-python` is an optional cross-check backend
(`pip install -e ".[pqc]"`, which also needs the native liboqs library).

Remember: ML-KEM is for key establishment and cannot sign certificates;
ML-DSA is the signature scheme relevant to X.509. See
[`pqc-migration.md`](pqc-migration.md) for recommendations.

## 13. Verify, inspect, and audit

```bash
pkion verify --leaf server.crt --hostname localhost --pki ./var/pki
pkion verify --leaf server.crt --hostname localhost --crl ./var/crl.pem --pki ./var/pki
pkion inspect server.crt --pki ./var/pki
pkion audit verify --pki ./var/pki
```

`verify` exits 0 when the chain is valid and 1 with the reason otherwise.
`--intermediate`, `--root`, `--intermediate-crl`, and `--client` are available;
without paths it uses the CA certificates under `$PKION_HOME`.

The API also answers OCSP requests:

```bash
curl -s --data-binary @req.der -H 'content-type: application/ocsp-request' \
  http://127.0.0.1:8000/ocsp --output resp.der
```

OCSP is served from the local inventory and is not available in Vault issuer
mode.

## Running the tests

```bash
pytest --cov
ruff check .
mypy
pre-commit install   # optional git hooks
```

CI runs these checks on Python 3.11, 3.12, and 3.13 (Linux) plus macOS and
Windows, and adds bandit and pip-audit.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `error: ... is not empty` from `init` | A PKI already exists there. Use `--force` only if you accept that issued certs become unverifiable. |
| `certificates require at least one DNS or IP SAN` | Add `--dns`/`--ip` or include SANs in the CSR. CN-only certificates are not issued. |
| `certificate serial N was not issued by this PKI` | Revocation only accepts serials present in `issued/`. Check the printed serial or the `GET /certificates` listing. |
| `PKI not initialized` (HTTP 404) | Run `pkion init` or point `PKION_HOME` at an existing PKI. |
| `key_size` / `CSR requests a CA certificate` errors | The CSR violates policy; generate a compliant key/CSR. |
| `CSR signature hash ... is too weak` | Re-create the CSR with SHA-256 or better. |
| `hostname is required for server-mode validation` | Pass `hostname=` (or use `mode="client"` for clientAuth certs). |
| HTTP 401 `unauthorized` | `PKION_API_TOKEN` is set; send `Authorization: Bearer <token>`. |
| HTTP 413 `csr_too_large` | The CSR exceeds `PKION_MAX_CSR_BYTES` (default 64 KiB). |
| `certificate serial N not found` (HTTP 404) | The serial is not in the store; check the listing. |
| `renewal requires a new key` | Generate a fresh key/CSR; renewal never reuses the old key. |
| `renewal CSR adds SANs outside the original profile` | Renewal may only keep or narrow the original SAN set. |
| `already renewed by ...` | Each certificate renews once; use the new serial. |
| `VAULT_ADDR and VAULT_TOKEN are required` | Set both, or unset `PKION_ISSUER` to use the local CA. |
| Vault `403 permission denied` | Check the token policy, PKI mount, and role. |
| `error: chain is invalid: ...` | The verifier rejected the chain; the message names the failed rule (EKU, expiry, name, CA flags). |
| `audit verify` reports hash mismatches | The log was edited, or it predates hash chaining (no migration exists). |
| OCSP returns `501` | OCSP is not available with `PKION_ISSUER=vault`. |
| Client certificate fails validation | `cryptography`'s client verifier requires a SAN; issue with a DNS/IP SAN. |

## Mutual TLS

`examples/mtls` is runnable: issue a server certificate for
`127.0.0.1`/`localhost`, a client certificate, then run `server.py` and
`client.py` as described in [`../examples/mtls/README.md`](../examples/mtls/README.md).
TLS itself does not consult CRLs, so pair the demo with
`verify_chain(..., crl=...)` when demonstrating revocation.
