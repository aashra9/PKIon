# Security policy

PKIon is an **educational starter**, not production software. Do not use it to
protect real systems. Its known limitations are documented in
[`docs/threat-model.md`](docs/threat-model.md).

## Reporting a vulnerability

Please do not open a public issue for security problems. Use the repository's
private vulnerability reporting (GitHub Security Advisories) or contact the
maintainers privately. Include:

- the affected version or commit,
- reproduction steps,
- the impact you believe it has.

You can expect an acknowledgement, and either a fix or a documented decision.
Because this is a demo, some reports will be answered with "accepted
limitation" rather than a code change.

## Supported versions

Only the latest `0.x` release is maintained. There are no long-term support
branches.

## Explicitly out of scope

- The API being unauthenticated by default (it is local-only by design; a
  shared bearer token is available).
- Unencrypted CA keys when `PKION_CA_KEY_PASSWORD` is not set.
- Missing HSM/KMS, OCSP, rate limiting, and similar production controls listed
  in the README roadmap.
