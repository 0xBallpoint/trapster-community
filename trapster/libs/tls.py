"""
TLS for the honeypots: certificates shaped like the emulated server's own,
server contexts, and STARTTLS for asyncio protocols.
"""

import asyncio
import datetime
import logging
import os
import random
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

# "Snakeoil" pair: the host's default self-signed certificate, shared by every service
SNAKEOIL_KEY = "trapster/data/ssl/snakeoil/key.pem"
SNAKEOIL_CERT = "trapster/data/ssl/snakeoil/certificate.pem"


# --- Certificates ------------------------------------------------------------

def past_date(min_days, max_days):
    """
    Random moment in the past. Certificates of a real host are created at different
    times (install, first start, renewal), never all within the same second.
    """
    seconds = random.uniform(min_days * 86400, max_days * 86400)
    return datetime.datetime.now(datetime.UTC) - datetime.timedelta(seconds=seconds)


def make_cert(subject, key=None, key_size=2048, issuer=None, serial=None, serial_bytes=None,
              not_before=None, not_after=None, days=3650, years=None, extensions=(), subject_key_id=False):
    """
    Build a certificate and return (cert, key).
    `subject`: a common name or an x509.Name. Self-signed, unless `issuer` is a
    (certificate, key) pair to sign with. `serial`: a fixed value, or `serial_bytes`
    random bytes (default: 20, as x509.random_serial_number()). Valid from `not_before`
    (default: now) until `not_after`, or for `days` / calendar `years`.
    `extensions`: extension objects (non-critical) or (extension, critical) pairs, in order,
    then a SubjectKeyIdentifier with `subject_key_id`.
    """
    if isinstance(subject, str):
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    issuer_name, signing_key = (issuer[0].subject, issuer[1]) if issuer else (subject, key)
    if serial is None:
        serial = int.from_bytes(os.urandom(serial_bytes), "big") >> 1 if serial_bytes else x509.random_serial_number()
    not_before = not_before or datetime.datetime.now(datetime.UTC)
    if not_after is None:
        not_after = not_before + datetime.timedelta(days=days)
        if years:
            try:
                not_after = not_before.replace(year=not_before.year + years)
            except ValueError:  # 29 February
                not_after = not_before.replace(year=not_before.year + years, day=28)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    for extension in extensions:
        extension, critical = extension if isinstance(extension, tuple) else (extension, False)
        builder = builder.add_extension(extension, critical=critical)
    if subject_key_id:
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    return builder.sign(signing_key, hashes.SHA256()), key


def pem(*objects):
    """PEM of certificates and private keys, concatenated (a certificate chain, for instance)."""
    out = b""
    for obj in objects:
        if isinstance(obj, x509.Certificate):
            out += obj.public_bytes(serialization.Encoding.PEM)
        else:
            out += obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption())
    return out


def _remaining_days(cert_path):
    try:
        cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    except (OSError, ValueError):
        return None
    return (cert.not_valid_after_utc - datetime.datetime.now(datetime.UTC)).days


def ensure_files(key_path, cert_path, generate, renew_within_days=None):
    """
    Keep an existing key/certificate pair (user-supplied or generated earlier), otherwise
    write the one returned by `generate()`: (key, certificate or list of certificates).
    With `renew_within_days`, a certificate that expires sooner is replaced.
    Returns (key_path, cert_path) as strings, or None if the files can't be written.
    """
    key_path, cert_path = Path(key_path), Path(cert_path)
    if all(p.is_file() and p.stat().st_size > 0 for p in (key_path, cert_path)):
        remaining = _remaining_days(cert_path) if renew_within_days is not None else None
        if remaining is None or remaining >= renew_within_days:
            return str(key_path), str(cert_path)
    try:
        key, certs = generate()
        key_path.parent.mkdir(parents=True, exist_ok=True)
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_bytes(pem(key))
        cert_path.write_bytes(pem(*(certs if isinstance(certs, (list, tuple)) else [certs])))
    except OSError as e:
        logging.error(f"Could not write {cert_path}: {e}")
        return None
    return str(key_path), str(cert_path)


def ensure_self_signed(key_path, cert_path, subject, age_days=(30, 700), renew_within_days=None, **cert_args):
    """
    ensure_files() for a self-signed certificate created `age_days` (min, max) ago;
    `cert_args` go to make_cert().
    """
    def generate():
        cert, key = make_cert(subject, not_before=past_date(*age_days), **cert_args)
        return key, cert
    return ensure_files(key_path, cert_path, generate, renew_within_days)


def snakeoil(config):
    """
    Snakeoil certificate, generated once for the host and shared by its services:
    CN and SAN are the FQDN, valid 10 years, BasicConstraints CA:FALSE + SAN + SKI.
    """
    hostname = config.get("hostname") or "DC01"  # global "hostname" of trapster.conf
    fqdn = f"{hostname}.{config['domain']}" if config.get("domain") else hostname
    return ensure_self_signed(
        config.get("key") or SNAKEOIL_KEY,
        config.get("certificate") or SNAKEOIL_CERT,
        fqdn,
        extensions=[
            x509.BasicConstraints(ca=False, path_length=None),
            x509.SubjectAlternativeName([x509.DNSName(fqdn)]),
        ],
        subject_key_id=True,
    )


# --- Server side -------------------------------------------------------------

def server_context(cert, key, max_tls12=False):
    """
    Server SSLContext, to build once per honeypot rather than per connection.
    `cert` and `key` are file paths, or PEM bytes for a pair kept in memory.
    `max_tls12` caps the version like servers that don't speak TLS 1.3.
    Returns None (and logs why) if the pair can't be loaded.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if max_tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        if isinstance(cert, bytes):
            with tempfile.TemporaryDirectory() as tmp:
                cert_file, key_file = Path(tmp, "cert.pem"), Path(tmp, "key.pem")
                cert_file.write_bytes(cert)
                key_file.write_bytes(key)
                ctx.load_cert_chain(cert_file, key_file)
        else:
            ctx.load_cert_chain(cert, key)
    except (OSError, ssl.SSLError) as e:
        logging.error(f"TLS disabled, could not load certificate {cert if not isinstance(cert, bytes) else ''}: {e}")
        return None
    return ctx


class StartTLS:
    """
    For asyncio protocols that switch an open connection to TLS (STARTTLS-like).
    The client often sends its ClientHello without waiting for a reply: reading is
    paused at once, so those bytes reach the TLS layer rather than data_received().
    """

    def start_tls(self, ctx):
        if ctx is None:
            self.transport.close()
            return
        self.transport.pause_reading()
        asyncio.get_running_loop().create_task(self._upgrade(ctx))

    async def _upgrade(self, ctx):
        # The client's first message can come with its Finished, before start_tls() returns:
        # held until self.transport is the TLS transport, else the reply would go out in clear
        pending = _Pending(self)
        try:
            self.transport = await asyncio.get_running_loop().start_tls(
                self.transport, pending, ctx, server_side=True)
        except Exception:
            self.transport.close()
            return
        self.transport.set_protocol(self)
        for data in pending.data:
            self.data_received(data)


class _Pending(asyncio.Protocol):
    """Holds what arrives during a StartTLS upgrade."""

    def __init__(self, protocol):
        self.data = []
        self.connection_lost = protocol.connection_lost

    def data_received(self, data):
        self.data.append(data)


class TLSServerProtocol(asyncio.Protocol):
    """
    Server-side TLS over memory BIOs, in place of create_server(ssl=...): when the
    handshake fails, the TLS alert is sent before closing, as a TLS server does
    (asyncio's own TLS layer closes without it). The wrapped protocol sees this
    object as its transport, from the end of the handshake.
    """

    def __init__(self, protocol, ctx):
        self.protocol = protocol
        self.ctx = ctx
        self.transport = None
        self.tls = None
        self.established = False

    def connection_made(self, transport):
        self.transport = transport
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = self.ctx.wrap_bio(self.incoming, self.outgoing, server_side=True)

    def data_received(self, data):
        self.incoming.write(data)
        if not self.established:
            try:
                self.tls.do_handshake()
            except ssl.SSLWantReadError:
                self._flush()
                return
            except ssl.SSLError:
                self._flush()
                self.transport.close()
                return
            self.established = True
            self._flush()
            self.protocol.connection_made(self)

        clear, closed = b"", False
        try:
            while chunk := self.tls.read(65536):
                clear += chunk
            closed = True  # close_notify from the client
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:  # bad record: the alert goes out with the close
            self._flush()
            self.transport.close()
        self._flush()
        if clear:
            self.protocol.data_received(clear)
        if closed:
            self.close()

    def connection_lost(self, exc):
        if self.established:
            self.established = False
            self.protocol.connection_lost(exc)

    def _flush(self):
        out = self.outgoing.read()
        if out and not self.transport.is_closing():
            self.transport.write(out)

    # Transport API, for the wrapped protocol

    def write(self, data):
        if self.transport.is_closing():
            return
        self.tls.write(data)
        self._flush()

    def close(self):
        if self.transport.is_closing():
            return
        try:
            self.tls.unwrap()  # close_notify
        except ssl.SSLError:
            pass
        self._flush()
        self.transport.close()

    def is_closing(self):
        return self.transport.is_closing()

    def get_extra_info(self, name, default=None):
        if name == "ssl_object":
            return self.tls
        return self.transport.get_extra_info(name, default)
