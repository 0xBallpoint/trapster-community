import datetime
import pathlib
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509

from trapster.libs.tls import StartTLS, ensure_files, ensure_self_signed, make_cert, pem, server_context
from trapster.modules import HttpsHoneypot, MysqlHoneypot


def test_make_cert_self_signed_and_signed_by_ca():
    ca, ca_key = make_cert("Test CA", serial=1, extensions=[(x509.BasicConstraints(ca=True, path_length=None), True)])
    cert, key = make_cert("server", issuer=(ca, ca_key), serial=2, days=30,
                          extensions=[x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])])

    assert ca.issuer == ca.subject
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).critical
    assert cert.issuer == ca.subject and cert.serial_number == 2
    assert not cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).critical
    assert (cert.not_valid_after_utc - cert.not_valid_before_utc).days == 30
    cert.verify_directly_issued_by(ca)


def test_make_cert_serial_size_and_years():
    start = datetime.datetime(2024, 2, 29, tzinfo=datetime.UTC)
    cert, _ = make_cert("host", serial_bytes=16, not_before=start, years=1)
    assert cert.serial_number.bit_length() <= 127
    assert cert.not_valid_after_utc.date() == datetime.date(2025, 2, 28)


def test_ensure_files_keeps_existing_pair(tmp_path):
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    ensure_self_signed(key, cert, "first")
    ensure_self_signed(key, cert, "second")
    assert "first" in x509.load_pem_x509_certificate(cert.read_bytes()).subject.rfc4514_string()


def test_ensure_files_renews_expiring_certificate(tmp_path):
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    ensure_self_signed(key, cert, "old", days=10, age_days=(1, 2))
    ensure_self_signed(key, cert, "new", days=183, age_days=(1, 2), renew_within_days=30)
    assert "new" in x509.load_pem_x509_certificate(cert.read_bytes()).subject.rfc4514_string()


def test_ensure_files_writes_chain(tmp_path):
    def generate():
        ca, ca_key = make_cert("CA")
        cert, key = make_cert("server", issuer=(ca, ca_key))
        return key, [cert, ca]
    _, cert_path = ensure_files(tmp_path / "k.pem", tmp_path / "c.pem", generate)
    assert len(x509.load_pem_x509_certificates(pathlib.Path(cert_path).read_bytes())) == 2


def test_server_context_from_files_and_memory(tmp_path):
    key_path, cert_path = ensure_self_signed(tmp_path / "k.pem", tmp_path / "c.pem", "host")
    assert server_context(cert_path, key_path) is not None
    cert, key = make_cert("in memory")
    assert server_context(pem(cert), pem(key), max_tls12=True) is not None
    assert server_context(tmp_path / "missing.pem", tmp_path / "missing.key") is None


def test_start_tls_pauses_reading_at_once():
    protocol = StartTLS()
    protocol.transport = MagicMock()
    with patch("trapster.libs.tls.asyncio.get_running_loop") as loop:
        protocol.start_tls(MagicMock())
    protocol.transport.pause_reading.assert_called_once()
    loop.return_value.create_task.assert_called_once()
    loop.return_value.create_task.call_args.args[0].close()  # coroutine never awaited here


def test_start_tls_without_context_closes():
    protocol = StartTLS()
    protocol.transport = MagicMock()
    protocol.start_tls(None)
    protocol.transport.close.assert_called_once()


def subject(cert_path):
    return x509.load_pem_x509_certificate(cert_path.read_bytes()).subject.rfc4514_string()


def test_https_default_certificate_goes_to_configured_files(tmp_path):
    key, cert = tmp_path / "key.pem", tmp_path / "certificate.pem"
    config = {"port": 8443, "hostname": "web01", "domain": "corp.local", "key": str(key), "certificate": str(cert)}
    HttpsHoneypot(config, MagicMock())
    assert subject(cert) == "CN=web01.corp.local"  # the snakeoil certificate, not a custom one


@pytest.mark.parametrize("version, cn", [
    ("8.4.3", "CN=MySQL_Server_8.4.3_Auto_Generated_Server_Certificate"),
    ("5.5.5-11.4.5-MariaDB", "CN=MariaDB Server"),
])
def test_mysql_generates_configured_files(tmp_path, version, cn):
    key, cert = tmp_path / "key.pem", tmp_path / "certificate.pem"
    MysqlHoneypot({"port": 3306, "version": version, "key": str(key), "certificate": str(cert)}, MagicMock())
    assert key.is_file() and subject(cert) == cn


def test_mysql_keeps_its_rsa_key_next_to_the_configured_key(tmp_path):
    config = {"port": 3306, "version": "8.4.3", "key": str(tmp_path / "key.pem"),
              "certificate": str(tmp_path / "certificate.pem")}
    MysqlHoneypot(config, MagicMock())
    assert (tmp_path / "8.4.3" / "private_key.pem").is_file()
