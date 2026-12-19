# Post-quantum roadmap

Do not describe the current implementation as post-quantum: it uses RSA-3072 CA keys and SHA-256 signatures.

A responsible PQC extension is an isolated experimental module:

1. ~~Use a maintained cryptographic provider/library that implements standardized ML-DSA.~~ Done: `pkion/pqc.py` uses `cryptography` when it provides ML-DSA, with optional `liboqs-python` cross-checks.
2. ~~Generate ML-DSA keys and sign/verify test messages.~~ Done: `pkion pqc benchmark`, `pkion.pqc.mldsa_sign_verify`.
3. ~~Investigate X.509 algorithm identifiers, certificate profile support, and ecosystem interoperability.~~ Partly done: `pkion.pqc.mldsa_certificate_experiment` shows self-signed ML-DSA certificates work with a recent `cryptography`; interoperability across other implementations is still untested.
4. ~~Compare key sizes, signature sizes, signing/verification latency, and certificate-chain size.~~ Done: `pkion pqc benchmark` and `docs/pqc-migration.md`.
5. Test interoperability across independent implementations.
6. Explore hybrid deployment approaches only where supported by the relevant standards and toolchain.

ML-KEM is a key-encapsulation mechanism, not a signature scheme. It is relevant to key establishment, not CA certificate signing. ML-DSA and SLH-DSA are signature standards. `pkion pqc benchmark --kem` compares X25519 with ML-KEM for the key-establishment side.

See [`pqc-migration.md`](pqc-migration.md) for the full recommendations.
