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
