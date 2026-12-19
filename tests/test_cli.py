from cryptography import x509

from pkion.ca import load_certificate
from pkion.cli import main


def test_init_refuses_to_overwrite_existing_pki(tmp_path, capsys):
    args = ["init", "--out", str(tmp_path / "pki")]
    assert main(args) == 0
    assert main(args) == 1
    assert "not empty" in capsys.readouterr().err


def test_init_force_reinitializes(tmp_path):
    args = ["init", "--out", str(tmp_path / "pki")]
    assert main(args) == 0
    assert main([*args, "--force"]) == 0


def test_issue_revoke_and_crl_flow(tmp_path, make_csr):
    pki = tmp_path / "pki"
    assert main(["init", "--out", str(pki)]) == 0
    csr = tmp_path / "req.csr"
    csr.write_bytes(make_csr())
    cert_path = tmp_path / "leaf.crt"
    assert main(["issue", "--pki", str(pki), "--csr", str(csr), "--out", str(cert_path)]) == 0
    leaf = load_certificate(cert_path)

    assert main(["revoke", "--pki", str(pki), "--serial", str(leaf.serial_number)]) == 0
    crl_path = tmp_path / "crl.pem"
    assert main(["crl", "--pki", str(pki), "--out", str(crl_path)]) == 0
    crl = x509.load_pem_x509_crl(crl_path.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(leaf.serial_number) is not None


def test_revoke_unknown_serial_fails(tmp_path, capsys):
    pki = tmp_path / "pki"
    assert main(["init", "--out", str(pki)]) == 0
    assert main(["revoke", "--pki", str(pki), "--serial", "42"]) == 1
    assert "was not issued" in capsys.readouterr().err


def test_renew_and_expiring_cli(tmp_path, make_csr):
    pki = tmp_path / "pki"
    assert main(["init", "--out", str(pki)]) == 0
    csr = tmp_path / "old.csr"
    csr.write_bytes(make_csr(dns_names=("a.local",)))
    old_path = tmp_path / "old.crt"
    assert main(["issue", "--pki", str(pki), "--csr", str(csr), "--out", str(old_path)]) == 0
    old = load_certificate(old_path)

    new_csr = tmp_path / "new.csr"
    new_csr.write_bytes(make_csr(dns_names=("a.local",)))
    new_path = tmp_path / "new.crt"
    assert main(["renew", "--pki", str(pki), "--serial", str(old.serial_number),
                 "--csr", str(new_csr), "--out", str(new_path)]) == 0
    assert load_certificate(new_path).serial_number != old.serial_number
    assert main(["expiring", "--pki", str(pki), "--within", "0"]) == 0


def test_batch_renewal_cli(tmp_path, make_csr, capsys):
    pki = tmp_path / "pki"
    assert main(["init", "--out", str(pki)]) == 0
    serials = []
    for name in ("a.local", "b.local"):
        csr = tmp_path / f"{name}.csr"
        csr.write_bytes(make_csr(dns_names=(name,)))
        cert_path = tmp_path / f"{name}.crt"
        assert main(["issue", "--pki", str(pki), "--csr", str(csr),
                     "--out", str(cert_path), "--days", "1"]) == 0
        serials.append(load_certificate(cert_path).serial_number)

    csr_dir = tmp_path / "csrs"
    csr_dir.mkdir()
    (csr_dir / f"{serials[0]}.csr").write_bytes(make_csr(dns_names=("a.local",)))
    out_dir = tmp_path / "renewed"
    assert main(["renew", "--pki", str(pki), "--expiring-within", "5",
                 "--csr-dir", str(csr_dir), "--out-dir", str(out_dir)]) == 0
    assert (out_dir / f"{serials[0]}.crt").exists()
    output = capsys.readouterr().out
    assert "Renewed 1 of 2" in output
    assert f"skip serial={serials[1]}" in output


def test_pqc_cli(capsys):
    assert main(["pqc", "info"]) == 0
    assert "cryptography_mldsa" in capsys.readouterr().out

    assert main(["pqc", "benchmark", "--iterations", "1"]) == 0
    assert "algorithm" in capsys.readouterr().out

    assert main(["pqc", "benchmark", "--kem", "--iterations", "1", "--json"]) == 0
    assert '"X25519"' in capsys.readouterr().out
