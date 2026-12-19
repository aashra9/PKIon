"""Command-line interface."""
import argparse
import json
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import verification

from . import store
from .audit import verify_audit_log
from .ca import initialize_pki, load_certificate
from .issuance import issue_certificate
from .pqc import as_dicts, benchmark_kems, benchmark_signatures, capabilities
from .renewal import renew_certificate
from .revocation import generate_crl, generate_root_crl, revoke, revoke_intermediate
from .validation import verify_chain_or_raise
from .vault import VaultConfig, VaultPkiClient


def _default_pki() -> Path:
    return Path(os.environ.get("PKION_HOME", "./var/pki"))


@contextmanager
def _vault() -> Iterator[VaultPkiClient | None]:
    """Yield a Vault client when PKION_ISSUER=vault, otherwise None."""
    if os.environ.get("PKION_ISSUER", "local") != "vault":
        yield None
        return
    client = VaultPkiClient(VaultConfig.from_env())
    try:
        yield client
    finally:
        client.close()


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

    renew = sub.add_parser("renew", help="renew a certificate using a new key/CSR")
    renew.add_argument("--pki", type=Path, default=_default_pki())
    renew.add_argument("--serial", type=int, help="certificate serial to renew")
    renew.add_argument("--csr", type=Path, help="new CSR (new key) for --serial")
    renew.add_argument("--out", type=Path, help="output certificate for --serial")
    renew.add_argument("--expiring-within", type=int, metavar="DAYS",
                       help="renew every certificate expiring within DAYS")
    renew.add_argument("--csr-dir", type=Path,
                       help="directory with <serial>.csr files for batch renewal")
    renew.add_argument("--out-dir", type=Path,
                       help="output directory for batch renewal (<serial>.crt)")
    renew.add_argument("--days", type=int, help="override validity in days")

    expiring = sub.add_parser("expiring", help="list certificates expiring soon")
    expiring.add_argument("--pki", type=Path, default=_default_pki())
    expiring.add_argument("--within", type=int, default=30, metavar="DAYS")

    verify = sub.add_parser("verify", help="verify a certificate chain")
    verify.add_argument("--leaf", type=Path, required=True)
    verify.add_argument("--intermediate", type=Path)
    verify.add_argument("--root", type=Path)
    verify.add_argument("--crl", type=Path)
    verify.add_argument("--intermediate-crl", type=Path)
    verify.add_argument("--hostname")
    verify.add_argument("--client", action="store_true", help="use clientAuth policy")
    verify.add_argument("--pki", type=Path, default=_default_pki(),
                        help="fallback location for the CA certificates")

    inspect_cmd = sub.add_parser("inspect", help="print certificate details")
    inspect_cmd.add_argument("cert", type=Path)
    inspect_cmd.add_argument("--pki", type=Path, default=_default_pki())

    audit = sub.add_parser("audit", help="audit log utilities")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    audit_verify = audit_sub.add_parser("verify", help="check the audit log hash chain")
    audit_verify.add_argument("--pki", type=Path, default=_default_pki())

    crl = sub.add_parser("crl", help="write the current CRL")
    crl.add_argument("--pki", type=Path, default=_default_pki())
    crl.add_argument("--out", type=Path, default=Path("./var/crl.pem"))
    crl.add_argument("--der", action="store_true", help="write DER instead of PEM")
    crl.add_argument("--root", action="store_true",
                     help="write the root-signed CRL for revoked intermediates")

    revoke_ca = sub.add_parser("revoke-ca", help="revoke the issuing intermediate CA")
    revoke_ca.add_argument("--pki", type=Path, default=_default_pki())
    revoke_ca.add_argument("--reason", default="unspecified")

    pqc = sub.add_parser("pqc", help="post-quantum experiments (ML-DSA, ML-KEM)")
    pqc_sub = pqc.add_subparsers(dest="pqc_command", required=True)
    pqc_sub.add_parser("info", help="show available PQC backends and algorithms")
    pqc_bench = pqc_sub.add_parser("benchmark",
                                   help="compare traditional and PQC performance")
    pqc_bench.add_argument("--iterations", type=int, default=25)
    pqc_bench.add_argument("--kem", action="store_true",
                           help="benchmark key encapsulation instead of signatures")
    pqc_bench.add_argument("--json", action="store_true", help="emit JSON")
    return parser


def _format_value(value) -> str:
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def _print_table(rows) -> None:
    data = as_dicts(rows)
    if not data:
        print("No algorithms available; see `pkion pqc info`")
        return
    columns = list(data[0])
    widths = {column: max(len(column), *(_format_value(row[column]).__len__() for row in data))
              for column in columns}
    print("  ".join(column.ljust(widths[column]) for column in columns))
    for row in data:
        print("  ".join(_format_value(row[column]).ljust(widths[column]) for column in columns))


def _inspect_certificate(cert: x509.Certificate, pki_dir: Path) -> None:
    print(f"serial:     {cert.serial_number} (0x{cert.serial_number:x})")
    print(f"subject:    {cert.subject.rfc4514_string()}")
    print(f"issuer:     {cert.issuer.rfc4514_string()}")
    print(f"not before: {cert.not_valid_before_utc.isoformat()}")
    print(f"not after:  {cert.not_valid_after_utc.isoformat()}")
    print(f"signature:  {cert.signature_algorithm_oid.dotted_string}")
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        print(f"SANs:       {', '.join(str(name) for name in san)}")
    except x509.ExtensionNotFound:
        pass
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        print(f"EKU:        {', '.join(oid.dotted_string for oid in eku)}")
    except x509.ExtensionNotFound:
        pass
    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        print(f"is CA:      {basic.ca}")
    except x509.ExtensionNotFound:
        pass
    entry = store.get_certificate(pki_dir, cert.serial_number)
    if entry is not None:
        print(f"status:     {'revoked' if entry['revoked'] else 'valid'}")
        if entry["renewed_by"]:
            print(f"renewed by: {entry['renewed_by']}")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "init":
            initialize_pki(args.out, overwrite=args.force)
            print(f"Demo PKI initialized at {args.out}")
        elif args.command == "issue":
            with _vault() as vault:
                cert = issue_certificate(args.pki, args.csr.read_bytes(), args.kind,
                                         args.common_name, args.dns, args.ip,
                                         args.days, args.crl_url, args.ca_url,
                                         args.policy_oid, vault_client=vault)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            print(f"Issued certificate serial={cert.serial_number} -> {args.out}")
        elif args.command == "revoke":
            with _vault() as vault:
                entry = revoke(args.pki, args.serial, args.reason, vault_client=vault)
            print(f"Revoked certificate serial={args.serial} reason={entry['reason']}")
        elif args.command == "renew":
            with _vault() as vault:
                if args.expiring_within is not None:
                    if args.csr_dir is None or args.out_dir is None:
                        print("error: --expiring-within requires --csr-dir and --out-dir",
                              file=sys.stderr)
                        return 2
                    entries = store.expiring(args.pki, args.expiring_within)
                    renewed = 0
                    for entry in entries:
                        serial = int(entry["serial"])
                        csr_path = args.csr_dir / f"{serial}.csr"
                        if not csr_path.exists():
                            print(f"skip serial={serial}: no CSR at {csr_path}")
                            continue
                        cert = renew_certificate(args.pki, serial, csr_path.read_bytes(),
                                                 args.days, vault_client=vault)
                        args.out_dir.mkdir(parents=True, exist_ok=True)
                        (args.out_dir / f"{serial}.crt").write_bytes(
                            cert.public_bytes(serialization.Encoding.PEM)
                        )
                        print(f"Renewed serial={serial} -> new serial={cert.serial_number}")
                        renewed += 1
                    print(f"Renewed {renewed} of {len(entries)} expiring certificate(s)")
                else:
                    if args.serial is None or args.csr is None or args.out is None:
                        print("error: renew needs --serial, --csr, and --out "
                              "(or --expiring-within with --csr-dir/--out-dir)",
                              file=sys.stderr)
                        return 2
                    cert = renew_certificate(args.pki, args.serial, args.csr.read_bytes(),
                                             args.days, vault_client=vault)
                    args.out.parent.mkdir(parents=True, exist_ok=True)
                    args.out.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
                    print(f"Renewed serial={args.serial} -> new serial={cert.serial_number} "
                          f"({args.out})")
        elif args.command == "expiring":
            entries = store.expiring(args.pki, args.within)
            for entry in entries:
                print(f"serial={entry['serial']} subject={entry['subject']} "
                      f"not_after={entry['not_valid_after']}")
            if not entries:
                print(f"No certificates expiring within {args.within} day(s)")
        elif args.command == "verify":
            crl = x509.load_pem_x509_crl(args.crl.read_bytes()) if args.crl else None
            intermediate_crl = (
                x509.load_pem_x509_crl(args.intermediate_crl.read_bytes())
                if args.intermediate_crl else None
            )
            try:
                verify_chain_or_raise(
                    load_certificate(args.leaf),
                    load_certificate(args.intermediate or (args.pki / "issuing" / "ca.crt")),
                    load_certificate(args.root or (args.pki / "root" / "ca.crt")),
                    hostname=args.hostname,
                    mode="client" if args.client else "server",
                    crl=crl,
                    intermediate_crl=intermediate_crl,
                )
            except verification.VerificationError as exc:
                print(f"error: chain is invalid: {exc}", file=sys.stderr)
                return 1
            print("OK: certificate chain is valid")
        elif args.command == "inspect":
            _inspect_certificate(load_certificate(args.cert), args.pki)
        elif args.command == "audit":
            problems = verify_audit_log(args.pki)
            for problem in problems:
                print(f"FAIL: {problem}", file=sys.stderr)
            if problems:
                return 1
            print("OK: audit log chain is intact")
        elif args.command == "revoke-ca":
            entry = revoke_intermediate(args.pki, args.reason)
            print(f"Revoked intermediate CA reason={entry['reason']}")
        elif args.command == "crl":
            encoding = serialization.Encoding.DER if args.der else serialization.Encoding.PEM
            args.out.parent.mkdir(parents=True, exist_ok=True)
            if args.root:
                args.out.write_bytes(generate_root_crl(args.pki, encoding))
            else:
                with _vault() as vault:
                    args.out.write_bytes(generate_crl(args.pki, encoding, vault_client=vault))
            print(f"Wrote CRL -> {args.out}")
        elif args.command == "pqc":
            if args.pqc_command == "info":
                for key, value in capabilities().items():
                    print(f"{key}: {value}")
            else:
                rows = (benchmark_kems(args.iterations) if args.kem
                        else benchmark_signatures(args.iterations))
                if args.json:
                    print(json.dumps(as_dicts(rows), indent=2))
                else:
                    _print_table(rows)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
