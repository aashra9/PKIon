# Certificate lifecycle

1. A subject generates and retains its private key.
2. The subject creates a PKCS#10 CSR and submits it to the issuing service.
3. The CA validates the CSR signature and applies an issuance profile.
4. The CA signs a short-lived X.509 end-entity certificate.
5. The relying party validates the chain, validity interval, intended key usage, identity/SAN, and revocation status.
6. The certificate is renewed before expiry or revoked when its key/identity is no longer trusted.

This starter implements steps 2–4 and basic chain/CRL demonstrations. Identity proofing, approval, renewal automation, and full relying-party policy enforcement remain future work.
