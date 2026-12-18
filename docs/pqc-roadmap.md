# Post-quantum roadmap

Do not describe the current implementation as post-quantum: it uses RSA-3072 CA keys and SHA-256 signatures.

A responsible PQC extension should be an isolated experimental branch/module:

1. Use a maintained cryptographic provider/library that implements standardized ML-DSA.
2. Generate ML-DSA keys and sign/verify test messages.
3. Investigate X.509 algorithm identifiers, certificate profile support, and ecosystem interoperability.
4. Compare key sizes, signature sizes, signing/verification latency, and certificate-chain size.
5. Test interoperability across independent implementations.
6. Explore hybrid deployment approaches only where supported by the relevant standards and toolchain.

ML-KEM is a key-encapsulation mechanism, not a signature scheme. It is relevant to key establishment, not CA certificate signing. ML-DSA and SLH-DSA are signature standards.
