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

This creates the root CA, the issuing CA, `issued/`, `revoked/`, `chain.pem`,
and `audit.log` under `./var/pki`.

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

- Every certificate must end up with at least one DNS or IP SAN, taken from
  `--dns`/`--ip` and/or the CSR. Duplicates are removed.
- `--common-name` replaces the CSR's CN but keeps its other subject fields.
- `--kind client` produces a clientAuth certificate instead of serverAuth.
- `--days` sets validity (default 90, maximum 3650).
- `--crl-url` embeds a CRL distribution point; `--ca-url` embeds an AIA
  caIssuers URL. Both are optional.
- The serial number printed on success identifies the certificate everywhere
  (files, API, CRL). Issued files are stored as `issued/<serial>.crt`.

## 4. Run the API

```bash
PKION_HOME=./var/pki uvicorn pkion.api:app --reload
```

Interactive docs are at <http://127.0.0.1:8000/docs>.

Issue via HTTP:

```bash
curl -s http://127.0.0.1:8000/certificates \
  -H 'content-type: application/json' \
  -d "$(python - <<'PY'
import json
print(json.dumps({"csr_pem": open("server.csr").read(), "kind": "server",
                  "dns_names": ["localhost"], "ip_addresses": ["127.0.0.1"]}))
PY
)"
```

List, revoke, and fetch the CRL:

```bash
curl -s http://127.0.0.1:8000/certificates
curl -s -X POST http://127.0.0.1:8000/certificates/<serial>/revoke \
  -H 'content-type: application/json' -d '{"reason": "key_compromise"}'
curl -s http://127.0.0.1:8000/crl.pem
```

> The API has no authentication. Bind it to localhost only.

## 5. Revoke and publish the CRL from the CLI

```bash
pkion revoke --pki ./var/pki --serial <serial> --reason key_compromise
pkion crl --pki ./var/pki --out ./var/crl.pem        # PEM
pkion crl --pki ./var/pki --out ./var/crl.der --der  # DER
```

Valid reasons: `unspecified`, `key_compromise`, `ca_compromise`,
`affiliation_changed`, `superseded`, `cessation_of_operation`,
`certificate_hold`, `privilege_withdrawn`, `aa_compromise`.

Revoking is idempotent: a second call keeps the original date and reason.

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
`RevokedCertificateError`.

## 7. Inspect the results

```bash
openssl x509 -in server.crt -noout -text
openssl crl  -in var/crl.pem -noout -text
cat var/pki/audit.log
```

`audit.log` is JSON Lines; each line records a timestamp, an action
(`initialize`, `issue`, `revoke`), and action-specific fields.

## Running the tests

```bash
pytest
ruff check .
```

CI runs both on Python 3.11, 3.12, and 3.13.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `error: ... is not empty` from `init` | A PKI already exists there. Use `--force` only if you accept that issued certs become unverifiable. |
| `certificates require at least one DNS or IP SAN` | Add `--dns`/`--ip` or include SANs in the CSR. CN-only certificates are not issued. |
| `certificate serial N was not issued by this PKI` | Revocation only accepts serials present in `issued/`. Check the printed serial or the `GET /certificates` listing. |
| `PKI not initialized` (HTTP 404) | Run `pkion init` or point `PKION_HOME` at an existing PKI. |
| `key_size` / `CSR requests a CA certificate` errors | The CSR violates policy; generate a compliant key/CSR. |
| Client certificate fails validation | `cryptography`'s client verifier requires a SAN; issue with a DNS/IP SAN. |

## Mutual TLS

`examples/mtls/README.md` outlines the mTLS exercise. The short version: use
`chain.pem` (issuing + root) as the server's trust bundle, issue separate
server and client certificates, require client certificates on the server,
and confirm that a missing, untrusted, expired, or revoked client certificate
is rejected.
