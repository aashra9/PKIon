#!/usr/bin/env python3
"""Minimal mutual-TLS HTTPS server that requires a client certificate.

See examples/mtls/README.md for issuing the certificates.
"""
import argparse
import http.server
import ssl
from pathlib import Path


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib naming convention
        peer = self.connection.getpeercert() or {}
        attributes = dict(item for rdn in peer.get("subject", ()) for item in rdn)
        body = f"hello {attributes.get('commonName', 'unknown')}\n".encode()
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        print(f"client {self.client_address[0]}: {format % args}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", type=Path, required=True, help="server certificate PEM")
    parser.add_argument("--key", type=Path, required=True, help="server private key PEM")
    parser.add_argument("--chain", type=Path, required=True, help="trusted CA bundle PEM")
    args = parser.parse_args()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    context.load_verify_locations(args.chain)
    context.verify_mode = ssl.CERT_REQUIRED

    server = http.server.HTTPServer((args.host, args.port), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"Serving https://{args.host}:{args.port} (client certificates required)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
