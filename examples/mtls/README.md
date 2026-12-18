# Mutual TLS demo

This folder is a placeholder for the next implementation milestone. To complete it:

1. Issue a `server` certificate with `localhost` and `127.0.0.1` SANs.
2. Issue a `client` certificate.
3. Configure a local HTTPS server to require client certificates and trust the demo root.
4. Configure the client to present its certificate and trust the demo root.
5. Demonstrate that no certificate, an untrusted certificate, and a revoked certificate are rejected.

Do not reuse demo keys or certificates outside a disposable local environment.
