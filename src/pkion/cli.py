"""Command-line interface."""
import argparse
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from .ca import initialize_pki
from .issuance import issue_certificate
from .revocation import generate_crl, revoke


def _default_pki() -> Path:
    return Path(os.environ.get("PKION_HOME", "./var/pki"))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pkion", description="Educational PKI toolkit")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="initialize demo root and issuing CAs")
    init.add_argument("--out", type=Path, default=_default_pki())
    init.add_argument("--force", action="store_true",
                      help="reinitialize an existing PKI (invalidates issued certificates)")

    issue = sub.add_parser("issue", help="issue a certificate from a PEM CSR")
    issue.add_argument("--pki", type=Path, default=_default_pki())
    issue.add_argument("--csr", type=Path, required=True)
    issue.add_argument("--out", type=Path, required=True)
    issue.add_argument("--kind", choices=["server", "client"], default="server")
    issue.add_argument("--common-name")
    issue.add_argument("--dns", action="append", default=[])
    issue.add_argument("--ip", action="append", default=[])
    issue.add_argument("--days", type=int, default=90)
    issue.add_argument("--crl-url", help="embed a CRL distribution point URL")
    issue.add_argument("--ca-url", help="embed a CA issuers URL (AIA)")
    issue.add_argument("--policy-oid", help="embed a certificate policies OID")

    revoke_cmd = sub.add_parser("revoke", help="revoke an issued certificate")
    revoke_cmd.add_argument("--pki", type=Path, default=_default_pki())
    revoke_cmd.add_argument("--serial", type=int, required=True)
    revoke_cmd.add_argument("--reason", default="unspecified")

    crl = sub.add_parser("crl", help="write the current CRL")
    crl.add_argument("--pki", type=Path, default=_default_pki())
    crl.add_argument("--out", type=Path, default=Path("./var/crl.pem"))
    crl.add_argument("--der", action="store_true", help="write DER instead of PEM")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "init":
            initialize_pki(args.out, overwrite=args.force)
            print(f"Demo PKI initialized at {args.out}")
        elif args.command == "issue":
            cert = issue_certificate(args.pki, args.csr.read_bytes(), args.kind,
                                     args.common_name, args.dns, args.ip,
                                     args.days, args.crl_url, args.ca_url, args.policy_oid)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            print(f"Issued certificate serial={cert.serial_number} -> {args.out}")
        elif args.command == "revoke":
            revoke(args.pki, args.serial, args.reason)
            print(f"Revoked certificate serial={args.serial} reason={args.reason}")
        elif args.command == "crl":
            encoding = serialization.Encoding.DER if args.der else serialization.Encoding.PEM
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(generate_crl(args.pki, encoding))
            print(f"Wrote CRL -> {args.out}")
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
