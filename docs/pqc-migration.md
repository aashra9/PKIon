# PQC migration recommendations

This starter is **not** post-quantum today: the CA uses RSA-3072 with SHA-256.
The `pkion pqc` experiments show what changing that would involve. Nothing
here changes the CA defaults.

## Where PQC fits (and where it does not)

| Primitive | Purpose | Role in a PKI |
|---|---|---|
| **ML-KEM** (FIPS 203) | Key encapsulation | TLS/key establishment. It is **not** a signature scheme and cannot sign certificates. |
| **ML-DSA** (FIPS 204) | Digital signatures | Certificate and handshake signatures, including X.509. |
| **SLH-DSA** (FIPS 205) | Hash-based signatures | Conservative backup for long-lived roots; very large signatures. |

Two different risks drive the migration:

1. **Harvest-now, decrypt-later** affects confidentiality: traffic captured
   today can be decrypted once a quantum computer exists. This argues for
   ML-KEM (or hybrid X25519+ML-KEM) in TLS as soon as possible.
2. **Forgery** affects signatures: an adversary with a quantum computer could
   forge RSA/ECDSA signatures. This argues for ML-DSA in certificates, but the
   whole verifier ecosystem must support it first.

## What this repository now provides (experimental)

```bash
pkion pqc info                  # available backends and algorithms
pkion pqc benchmark             # traditional vs ML-DSA sign/verify
pkion pqc benchmark --kem       # X25519 vs ML-KEM encaps/decaps
pkion pqc benchmark --json      # machine-readable results
```

ML-DSA and ML-KEM use `cryptography` when the installed version provides
them; `liboqs-python` is an optional cross-check backend (`pip install -e
".[pqc]"`, which also needs the native liboqs library). A self-signed ML-DSA
X.509 certificate experiment is in `pkion.pqc.mldsa_certificate_experiment`
(ML-DSA-65 uses signature OID `2.16.840.1.101.3.4.3.18`).

## Measured trade-offs

Representative single-run numbers from `pkion pqc benchmark --iterations 1`
on a developer laptop (rerun with more iterations for stable values):

| Algorithm | Public key | Signature | Sign ms | Verify ms |
|---|---|---|---|---|
| Ed25519 | 32 B | 64 B | 0.087 | 0.038 |
| ECDSA P-256 | 91 B | 71 B | 2.548 | 0.041 |
| RSA-3072 | 422 B | 384 B | 1.299 | 0.038 |
| ML-DSA-44 | 1312 B | 2420 B | 0.160 | 0.032 |
| ML-DSA-65 | 1952 B | 3309 B | 0.117 | 0.051 |
| ML-DSA-87 | 2592 B | 4627 B | 0.218 | 0.076 |

Takeaways:

- **Signature verification is fast for everything**, including ML-DSA. The
  real cost is **size**, not CPU: ML-DSA-65 signatures are ~50x Ed25519 and
  public keys ~60x. A self-signed ML-DSA-65 certificate measured ~5.4 KB DER
  versus a few hundred bytes for RSA-3072.
- **Signing is not the bottleneck** in this demo; the CA signs rarely. Size
  matters for handshakes, certificate chains, CRLs, and constrained clients.
- ML-KEM public keys/ciphertexts are also large (ML-KEM-768: ~1.2 KB each)
  compared with X25519 (32 B), but key establishment happens once per
  connection and is cheap relative to the size cost.

## Recommended migration phases

1. **Inventory and crypto agility (now).** Track every place RSA/ECDSA keys
   and signatures are used (CA keys, leaf keys, TLS, tokens, stored data).
   Keep algorithm choices configurable rather than hard-coded. Do not claim
   post-quantum security.
2. **Protect key establishment first.** Enable hybrid X25519+ML-KEM groups in
   TLS 1.3 where supported. The PKIon API should sit behind a TLS terminator
   with hybrid key exchange; this is independent of certificate algorithms.
3. **Pilot ML-DSA for leaf signatures.** Issue short-lived leaf certificates
   with ML-DSA-65 in a test environment, in parallel with classical chains
   (dual/hybrid chains during the transition). Only move to the issuing CA -
   and last, the root - once clients verify it.
4. **Plan key management early.** HSMs/KMS and key ceremonies must support
   ML-DSA before the CA can use it. Budget for firmware upgrades, new backup
   procedures, and dual control for larger keys.
5. **Test interoperability.** The OIDs are standardized, but support varies
   across OpenSSL, browsers, Java, Go, and mTLS clients. Test each relying
   party you care about; keep a classical fallback until none remain.
6. **Rotate conservatively.** Leaves rotate fastest, then the issuing CA, then
   the root. A root that is not quantum-safe is the long pole.

## Specific recommendations for this repository

- Keep the PQC code isolated (as now). Do not switch the default CA to ML-DSA
  until `cryptography.x509.verification` and typical clients accept it.
- ML-KEM belongs in the TLS layer (`examples/mtls`), not in
  `issue_certificate`; it cannot sign.
- Add hybrid-chain support as the next experiment: a leaf carrying both a
  classical and an ML-DSA certificate, with a documented verification policy.
- Include "harvest-now, decrypt-later" in the threat model.
- Size test fixtures and documentation for multi-KB certificates; do not
  assume RSA-sized blobs.
