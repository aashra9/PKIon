# Threat model (starter)

## Assets
- Root CA private key
- Issuing CA private key
- Issued certificates and revocation registry
- CA API and issuance policy

## Threats
- Theft of CA private keys
- Unauthorized certificate issuance
- Malicious or misleading CSR subject/SAN values
- API abuse and denial of service
- Revocation registry or CRL tampering
- Compromise of build/deployment credentials

## Current mitigations
- Private key files are excluded from Git by `.gitignore`.
- Key files are created with restrictive filesystem permissions where supported.
- CSR signature is checked.
- End-entity certificates have short demo validity (90 days).
- CA endpoints are documented as local-only.

## Known gaps
No authentication, authorization, identity proofing, approval workflow, HSM, encrypted key storage, tamper-evident audit trail, rate limiting, robust profile enforcement, or hardened operational process. The demo API must not be internet-exposed.
