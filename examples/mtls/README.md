# Mutual TLS demo

A runnable client-authenticated TLS example: `server.py` requires a client
certificate, `client.py` presents one and verifies the server.

## 1. Set up a PKI and certificates

```bash
export PKION_HOME=./var/pki
pkion init

# Server certificate for https://127.0.0.1:8443
python scripts/make_csr.py --out ./var/mtls/server \
  --common-name mtls-server --dns localhost --ip 127.0.0.1
pkion issue --csr ./var/mtls/server/request.csr --out ./var/mtls/server.crt \
  --kind server --dns localhost --ip 127.0.0.1

# Client certificate
python scripts/make_csr.py --out ./var/mtls/client \
  --common-name mtls-client --dns mtls-client.local
pkion issue --csr ./var/mtls/client/request.csr --out ./var/mtls/client.crt \
  --kind client --dns mtls-client.local
```

## 2. Run

In one terminal:

```bash
python examples/mtls/server.py \
  --cert ./var/mtls/server.crt --key ./var/mtls/server/key.pem \
  --chain ./var/pki/chain.pem
```

In another:

```bash
python examples/mtls/client.py \
  --cert ./var/mtls/client.crt --key ./var/mtls/client/key.pem \
  --root ./var/pki/root/ca.crt
```

The client prints `hello mtls-client`.

## 3. Prove the failure modes

- Omit `--cert`/`--key` from the client: the server rejects the handshake.
- Use a certificate from a different PKI: the server rejects it.
- Revoke the client cert and regenerate the CRL: TLS itself does not check
  CRLs, so combine this with `verify_chain(..., crl=...)` (see
  `docs/usage-guide.md`) or the future OCSP work.

Do not reuse demo keys or certificates outside a disposable local environment.
