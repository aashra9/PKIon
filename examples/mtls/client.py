#!/usr/bin/env python3
"""Minimal mutual-TLS client: trusts the demo root and presents a client cert.

See examples/mtls/README.md for issuing the certificates.
"""
import argparse
import ssl
import sys
import urllib.request
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="https://127.0.0.1:8443/")
    parser.add_argument("--cert", type=Path, required=True, help="client certificate PEM")
    parser.add_argument("--key", type=Path, required=True, help="client private key PEM")
    parser.add_argument("--root", type=Path, required=True, help="trusted root CA PEM")
    args = parser.parse_args()

    context = ssl.create_default_context(cafile=str(args.root))
    context.load_cert_chain(args.cert, args.key)
    # The URL is localhost HTTPS in a disposable demo, so file:// and friends
    # are not a concern here.
    with urllib.request.urlopen(args.url, context=context) as response:
        sys.stdout.write(response.read().decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
