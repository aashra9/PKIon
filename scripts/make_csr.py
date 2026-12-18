#!/usr/bin/env python3
"""Create a private key and PKCS#10 CSR with SANs, without OpenSSL.

Example:
    python scripts/make_csr.py --out ./var/csr \
        --common-name localhost --dns localhost --ip 127.0.0.1

Writes <out>/key.pem (mode 0600 where supported) and <out>/request.csr.
"""
import argparse
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--out", type=Path, default=Path("./var/csr"),
                        help="output directory (default ./var/csr)")
    parser.add_argument("--common-name", default="localhost")
    parser.add_argument("--dns", action="append", default=[], help="DNS SAN (repeatable)")
    parser.add_argument("--ip", action="append", default=[], help="IP SAN (repeatable)")
    parser.add_argument("--key-size", type=int, default=2048, help="RSA key size (default 2048)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    key = rsa.generate_private_key(public_exponent=65537, key_size=args.key_size)

    san_items: list[x509.GeneralName] = [x509.DNSName(name) for name in args.dns]
    san_items += [x509.IPAddress(ip_address(ip)) for ip in args.ip]
    if not san_items:
        # The CA requires a SAN, so fall back to the common name as a DNS name.
        san_items.append(x509.DNSName(args.common_name))

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.common_name)]))
        .add_extension(x509.SubjectAlternativeName(san_items), critical=False)
        .sign(key, hashes.SHA256())
    )

    args.out.mkdir(parents=True, exist_ok=True)
    key_path = args.out / "key.pem"
    csr_path = args.out / "request.csr"
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    csr_path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    print(f"Wrote private key -> {key_path}")
    print(f"Wrote CSR        -> {csr_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
