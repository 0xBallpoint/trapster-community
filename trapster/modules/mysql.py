import datetime
import itertools
import logging
import random
import re
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from trapster.libs.tls import StartTLS, ensure_files, make_cert, past_date, pem, server_context
from trapster.modules.base import BaseHoneypot, BaseProtocol

DEFAULT_VERSION = "5.5.5-10.11.20-MariaDB"
DATA_DIRECTORY = "trapster/data/ssl/mysql"

# Every family below was captured from the official docker image (default configuration).
#   (product, first version, last version, capabilities low, charset, capabilities high,
#    MariaDB extended capabilities, TLS)
# Bit 0x0800 of the low capabilities is CLIENT_SSL; MariaDB clears bit 0 to tell its clients apart.
FAMILIES = [
    ("MariaDB", (5, 5),  (5, 5),   0xF7FF, 8,   0xA00F, 0x00, None),
    ("MariaDB", (10, 0), (10, 1),  0xF7FF, 8,   0xA03F, 0x00, None),
    ("MariaDB", (10, 2), (10, 3),  0xF7FE, 8,   0x81BF, 0x07, None),
    ("MariaDB", (10, 4), (10, 4),  0xF7FE, 8,   0x81FF, 0x07, None),
    ("MariaDB", (10, 5), (10, 5),  0xF7FE, 45,  0x81FF, 0x0F, None),
    ("MariaDB", (10, 6), (11, 3),  0xF7FE, 45,  0x81FF, 0x1D, None),
    ("MariaDB", (11, 4), (11, 4),  0xFFFE, 45,  0x81FF, 0x1D, "mariadb"),
    ("MariaDB", (11, 5), (12, 1),  0xFFFE, 45,  0x81FF, 0x3D, "mariadb"),
    ("MySQL",   (5, 5),  (5, 5),   0xF7FF, 8,   0x800F, 0x00, None),
    ("MySQL",   (5, 6),  (5, 6),   0xF7FF, 8,   0x807F, 0x00, None),
    ("MySQL",   (5, 7),  (5, 7),   0xFFFF, 8,   0xC1FF, 0x00, "mysql"),
    ("MySQL",   (8, 0),  (9, 7),   0xFFFF, 255, 0xDFFF, 0x00, "mysql"),
]

CLIENT_PROTOCOL_41 = 0x0200
CLIENT_SSL = 0x0800
CLIENT_CONNECT_WITH_DB = 0x0008
CLIENT_PLUGIN_AUTH = 0x80000
CLIENT_LENENC_CLIENT_DATA = 0x200000

NATIVE = "mysql_native_password"
SHA2 = "caching_sha2_password"
SHA256 = "sha256_password"

def major_minor(version):
    """(major, minor) of a version string, past MariaDB's "5.5.5-" prefix; (0, 0) if there is none"""
    match = re.match(r"(?:5\.5\.5-)?(\d+)\.(\d+)", version)
    return tuple(map(int, match.groups())) if match else (0, 0)


def distro_mariadb(version):
    """MariaDB 10.4+ from distribution packages, without the suffix of the official docker images"""
    return "MariaDB" in version and major_minor(version) >= (10, 4) \
        and not re.search(r"ubu\d{4}|maria~|\+deb", version)


def parse_version(version):
    """
    Return (version string to send, family) for a configured version, or None if no
    captured family matches it. MariaDB 10.x is announced as "5.5.5-10.x", other
    releases without that prefix: the prefix is added or removed accordingly.
    """
    bare = version[6:] if version.startswith("5.5.5-") else version
    match = re.match(r"(\d+)\.(\d+)\.\d+", bare)
    if not match:
        return None
    number = (int(match.group(1)), int(match.group(2)))
    product = "MariaDB" if "mariadb" in bare.lower() else "MySQL"
    for family in FAMILIES:
        if family[0] == product and family[1] <= number <= family[2]:
            sent = "5.5.5-" + bare if product == "MariaDB" and number[0] == 10 else bare
            return sent, family
    return None


def mariadb_certificate():
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    cert, key = make_cert("MariaDB Server", key_size=4096, serial=1, not_before=now)
    return key, cert


def mariadb_tls(key_path=None, cert_path=None):
    """
    MariaDB >= 11.4 creates a new self-signed certificate at every start when none is
    configured: CN=MariaDB Server, RSA 4096, 10 years, no extension. Kept in memory, or
    in the configured files (kept if they exist).
    """
    if key_path and cert_path:
        paths = ensure_files(key_path, cert_path, mariadb_certificate)
        return server_context(paths[1], paths[0]) if paths else None
    key, cert = mariadb_certificate()
    return server_context(pem(cert), pem(key))


def mysql_tls(version, key_path=None, cert_path=None):
    """
    MySQL >= 5.7 creates, once at data directory initialisation, a CA (serial 1) and a
    server certificate (serial 2) named after its version. Kept on disk like the real
    files: the configured files (kept if they exist), or a directory per version.
    Returns (key path, certificate chain path) or None.
    """
    directory = Path(DATA_DIRECTORY) / version

    def generate():
        prefix = f"MySQL_Server_{version}_Auto_Generated_"
        created = past_date(30, 700)
        ca, ca_key = make_cert(prefix + "CA_Certificate", serial=1, not_before=created,
                               extensions=[(x509.BasicConstraints(ca=True, path_length=None), True)])
        cert, key = make_cert(prefix + "Server_Certificate", issuer=(ca, ca_key), serial=2, not_before=created,
                              extensions=[(x509.BasicConstraints(ca=False, path_length=None), True)])
        return key, [cert, ca]

    if not (key_path and cert_path):
        key_path, cert_path = directory / "server-key.pem", directory / "server-cert.pem"
    return ensure_files(key_path, cert_path, generate)


def mysql_rsa_key(version, directory=DATA_DIRECTORY):
    """RSA key pair of caching_sha2_password / sha256_password, created with the data directory."""
    path = Path(directory) / version / "private_key.pem"
    try:
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(pem(key))
        except OSError:
            pass
        return key


class MysqlProtocol(StartTLS, BaseProtocol):
    '''based on https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase.html'''

    # Thread ids are sequential on a real server, starting low after its last restart
    connection_ids = itertools.count(random.randint(20, 5000))

    def __init__(self, config=None, family=None, tls=None, rsa_key=None):
        self.config = config or {}
        self.protocol_name = "mysql"
        if family is None:
            self.config["version"], family = parse_version(self.config.get("version") or DEFAULT_VERSION) \
                or parse_version(DEFAULT_VERSION)
        self.family = family
        self.tls = tls
        self.rsa_key = rsa_key
        self.mysql = family[0] == "MySQL"
        self.auth_plugin = self.config.get("auth_plugin") or (SHA2 if self.mysql and family[1] >= (8, 0) else NATIVE)

    def connection_made(self, transport):
        super().connection_made(transport)
        self.state = "handshake"
        self.encrypted = False
        self.username = ""
        self.password = None
        self.scramble = self.new_scramble()
        self.transport.write(self.build_packet(self.initial_handshake(), 0))

    def new_scramble(self):
        if self.mysql and self.family[1] >= (5, 7):
            # MySQL >= 5.7: any 7-bit character except NUL and '$'
            return bytes(random.choice([c for c in range(1, 128) if c != 0x24]) for _ in range(20))
        return bytes(random.randint(33, 126) for _ in range(20))

    def frame(self, buffer):
        # 3-byte payload length, then the sequence number
        if len(buffer) < 4:
            return None
        if self.state == "handshake" and buffer[3] != (2 if self.encrypted else 1):
            return 4  # the server checks the header before reading the payload
        return 4 + int.from_bytes(buffer[:3], "little")

    def message_received(self, message):
        handler = getattr(self, "on_" + self.state, None)
        if handler:
            handler(message[3], message[4:])

    def on_handshake(self, seq, payload):
        # the server checks the packet header before reading the payload (netcat: "Got packets out of order")
        expected = 2 if self.encrypted else 1
        if seq != expected:
            return self.reject(1156, "08S01", "Got packets out of order", expected)
        caps =int.from_bytes(payload[:4].ljust(4, b"\x00"), "little")

        if not caps & CLIENT_PROTOCOL_41:
            # pre-4.1 client: the error has no SQL state
            if self.mysql and self.family[1] == (5, 6):
                return None  # MySQL 5.6 keeps waiting
            if self.mysql and self.family[1] >= (5, 7):
                return self.reject(1043, None, "Bad handshake", seq + 1)
            client = "MySQL" if self.mysql else "MariaDB"
            return self.reject(1251, None, "Client does not support authentication protocol requested by "
                               f"server; consider upgrading {client} client", seq + 1)

        if len(payload) == 32 and caps & CLIENT_SSL and self.tls and not self.encrypted:
            # SSLRequest: the handshake response follows inside TLS
            self.encrypted = True
            self.start_tls(self.tls)
            return None

        try:
            end = payload.index(b"\x00", 32)
            self.username = payload[32:end].decode(errors="backslashreplace")
            p = end + 1
            if caps & CLIENT_LENENC_CLIENT_DATA and payload[p] == 0xFC:
                length, p = int.from_bytes(payload[p + 1:p + 3], "little"), p + 3
            else:
                length, p = payload[p], p + 1
            auth, p = payload[p:p + length], p + length
            if len(auth) != length:
                raise ValueError
            if caps & CLIENT_CONNECT_WITH_DB:
                p = payload.index(b"\x00", p) + 1
            client_plugin = None
            if caps & CLIENT_PLUGIN_AUTH:
                client_plugin = payload[p:].split(b"\x00")[0].decode(errors="replace") or None
        except (ValueError, IndexError):
            return self.reject(1043, "08S01", "Bad handshake", seq + 1)

        self.details = payload[p:].decode(errors="backslashreplace")
        self.plugin = self.auth_plugin
        if client_plugin and (client_plugin != self.plugin or self.plugin == SHA256):
            # Auth Switch Request with a new scramble
            self.scramble = self.new_scramble()
            self.state = "switch"
            self.transport.write(self.build_packet(
                b"\xfe" + self.plugin.encode() + b"\x00" + self.scramble + b"\x00", seq + 1))
            return None
        self.check_auth(seq, auth)
        return None

    def on_switch(self, seq, payload):
        if self.plugin == SHA256 and payload == b"\x01":
            return self.send_public_key(seq)
        if self.plugin == SHA256 and self.encrypted:
            return self.on_sha2_full(seq, payload)
        if self.plugin == SHA256 and len(payload) == 256:
            return self.on_sha2_rsa(seq, payload)
        self.check_auth(seq, payload)
        return None

    def send_public_key(self, seq):
        self.state = "sha2_rsa"
        pem = self.rsa_key.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo)
        self.transport.write(self.build_packet(b"\x01" + pem, seq + 1))

    def check_auth(self, seq, auth):
        if self.plugin == SHA2 and len(auth) == 32:
            # fast authentication fails: ask for the password (perform_full_authentication)
            self.password = auth.hex()
            self.state = "sha2_full"
            self.transport.write(self.build_packet(b"\x01\x04", seq + 1))
            return
        if self.plugin == "mysql_clear_password":
            self.password = auth.rstrip(b"\x00").decode(errors="backslashreplace")
        elif auth:
            self.password = auth.hex()  # password hash, in hex
        self.access_denied(seq + 1, bool(auth))

    def on_sha2_full(self, seq, payload):
        if self.encrypted:
            # inside TLS, the client sends its password in clear
            self.password = payload.rstrip(b"\x00").decode(errors="backslashreplace")
            return self.access_denied(seq + 1, True)
        if payload == b"\x02":
            return self.send_public_key(seq)  # request for the server RSA public key
        self.on_sha2_rsa(seq, payload)
        return None

    def on_sha2_rsa(self, seq, payload):
        # password XOR scramble, encrypted with the RSA public key
        try:
            clear = self.rsa_key.decrypt(payload, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),  # noqa: S303 (MySQL protocol)
                                                               algorithm=hashes.SHA1(), label=None))  # noqa: S303
            clear = bytes(c ^ self.scramble[i % 20] for i, c in enumerate(clear))
            self.password = clear.rstrip(b"\x00").decode(errors="backslashreplace")
        except ValueError:
            pass
        self.access_denied(seq + 1, True)

    def access_denied(self, seq, using_password):
        self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport,
                        extra={'username': self.username, 'password': self.password,
                               'details': getattr(self, 'details', '')})
        peer_ip = self.transport.get_extra_info('peername')[0]
        self.reject(1045, "28000", f"Access denied for user '{self.username}'@'{peer_ip}' "
                    f"(using password: {'YES' if using_password else 'NO'})", seq)

    def reject(self, code, sql_state, message, seq):
        '''ERR packet, then the server closes the connection'''
        payload = b"\xff" + struct.pack("<H", code) + (b"#" + sql_state.encode() if sql_state else b"") + message.encode()
        self.transport.write(self.build_packet(payload, seq))
        self.state = "closed"
        self.transport.close()

    def initial_handshake(self):
        # https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_handshake_v10.html
        _, _, _, caps_low, charset, caps_high, mariadb_caps, _ = self.family
        version = self.config["version"]
        if distro_mariadb(version) and major_minor(version) < (11, 6):
            # upstream's default charset before 11.6 is latin1: Debian and the docker images use utf8mb4
            charset = 8
        return (
            b"\x0a" + self.config["version"].encode() + b"\x00"
            + struct.pack("<I", next(self.connection_ids) & 0xFFFFFFFF)
            + self.scramble[:8] + b"\x00"
            + struct.pack("<HBHHB", caps_low, charset, 0x0002, caps_high, 21)
            + b"\x00" * 6 + struct.pack("<I", mariadb_caps)
            + self.scramble[8:] + b"\x00"
            + self.auth_plugin.encode() + b"\x00"
        )

    def build_packet(self, payload, seq):
        '''3-byte payload length, 1-byte sequence id, payload'''
        return struct.pack("<I", len(payload))[:3] + bytes([seq & 0xFF]) + payload


class MysqlHoneypot(BaseHoneypot):
    service_name = "mysql"

    def __init__(self, config, logger, bindaddr='0.0.0.0'):
        super().__init__(config, logger, bindaddr)
        parsed = parse_version(config.get("version") or DEFAULT_VERSION)
        if parsed is None:
            logging.warning(f"mysql: unsupported version {config.get('version')!r}, using {DEFAULT_VERSION}")
            parsed = parse_version(DEFAULT_VERSION)
        config["version"], family = parsed

        tls, rsa_key = None, None
        number = re.match(r"\d+\.\d+\.\d+", config["version"]).group(0)
        key, cert = config.get("key"), config.get("certificate")
        if family[7] == "mysql":
            # the server's files live together: next to the configured key, if any
            rsa_key = mysql_rsa_key(number, Path(key).parent if key else DATA_DIRECTORY)
        if family[7] == "mariadb":
            tls = mariadb_tls(key, cert)
        elif family[7]:
            paths = mysql_tls(number, key, cert)
            tls = server_context(paths[1], paths[0], max_tls12=family[1] == (5, 7)) if paths else None

        self.handler = self.factory(MysqlProtocol, config=config, family=family, tls=tls, rsa_key=rsa_key)
