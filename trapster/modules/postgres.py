import base64
import hashlib
import logging
import os
import re
import struct

from trapster.libs.tls import StartTLS, server_context, snakeoil
from trapster.modules.base import BaseHoneypot, BaseProtocol

DEFAULT_VERSION = "16"

# Captured from the official docker images. Per major version:
#   (lowest protocol supported, highest 3.x minor, auth.c line of "password authentication failed",
#    source file of the startup errors, line of "no user name", line of "unsupported frontend protocol")
VERSIONS = {
    "9.6": ("1.0", 0, 308, "postmaster.c", 2194, 2063),
    "10":  ("2.0", 0, 329, "postmaster.c", 2230, 2099),
    "11":  ("2.0", 0, 337, "postmaster.c", 2181, 2050),
    "12":  ("2.0", 0, 330, "postmaster.c", 2270, 2120),
    "13":  ("2.0", 0, 339, "postmaster.c", 2291, 2141),
    "14":  ("3.0", 0, 343, "postmaster.c", 2294, 2165),
    "15":  ("3.0", 0, 334, "postmaster.c", 2349, 2220),
    "16":  ("3.0", 0, 331, "postmaster.c", 2294, 2169),
    "17":  ("3.0", 0, 329, "backend_startup.c", 819, 698),
    "18":  ("3.0", 2, 317, "backend_startup.c", 877, 756),
}

CANCEL_REQUEST = 80877102
SSL_REQUEST = 80877103
GSSENC_REQUEST = 80877104
MAX_STARTUP_PACKET = 10000

MD5, SCRAM, PASSWORD = "md5", "scram-sha-256", "password"


def major_version(version):
    """"16", "16.4", "9.6.24" -> "16", "16", "9.6"; None if not a captured version."""
    match = re.match(r"(9\.6|\d+)", str(version or ""))
    return match.group(1) if match and match.group(1) in VERSIONS else None


def message(kind, payload):
    return kind + struct.pack("!I", len(payload) + 4) + payload


class PostgresProtocol(StartTLS, BaseProtocol):
    '''based on https://www.postgresql.org/docs/current/protocol-flow.html'''

    def __init__(self, config=None, tls=None, seed=b""):
        self.config = config or {}
        self.protocol_name = "postgres"
        self.tls = tls
        self.seed = seed
        self.version = major_version(self.config.get("version")) or DEFAULT_VERSION
        (self.min_protocol, self.max_minor, self.auth_line,
         self.startup_file, self.no_user_line, self.protocol_line) = VERSIONS[self.version]
        # pg_hba.conf default of the version, unless the configuration sets one
        self.auth = self.config.get("auth") or (SCRAM if int(self.version.split(".")[0]) >= 14 else MD5)

    def connection_made(self, transport):
        super().connection_made(transport)
        self.state = "startup"
        self.encrypted = False
        self.username = ""
        self.password = None
        self.details = None

    def frame(self, buffer):
        if self.state == "gss":
            return len(buffer)  # the client's token, whatever it is: the server closes
        if self.state == "startup":
            # startup packets have no type byte: 4-byte length, itself included
            if len(buffer) < 4:
                return None
            length = int.from_bytes(buffer[:4], "big")
            if length < 8 or length > MAX_STARTUP_PACKET:
                raise ValueError("invalid length of startup packet")  # only logged by the server
            return length
        # type byte, then a 4-byte length, itself included
        if len(buffer) < 5:
            return None
        length = int.from_bytes(buffer[1:5], "big")
        if length < 4:
            raise ValueError("invalid message length")
        return 1 + length

    def message_received(self, message):
        handler = getattr(self, "on_" + self.state, None)
        if handler:
            handler(message)

    # --- startup phase ---------------------------------------------------------

    def on_startup(self, data):
        code = struct.unpack("!I", data[4:8])[0]

        if code == SSL_REQUEST and not self.encrypted:
            if self.tls:
                self.transport.write(b"S")
                self.encrypted = True
                self.start_tls(self.tls)
            else:
                self.transport.write(b"N")
            return None
        if code == GSSENC_REQUEST and self.version not in ("9.6", "10", "11"):
            # compiled with GSSAPI (docker and distribution packages): accepted, then
            # the client's token fails without a keytab and the server closes
            self.transport.write(b"G")
            self.state = "gss"
            return None
        if code == CANCEL_REQUEST:
            return self.close()

        major, minor = code >> 16, code & 0xFFFF
        if major != 3:
            if major < int(self.min_protocol[0]) or major > 3:
                return self.fatal("0A000", f"unsupported frontend protocol {major}.{minor}: server supports "
                                  f"{self.min_protocol} to 3.{self.max_minor}",
                                  self.startup_file, self.protocol_line, "ProcessStartupPacket")
            return self.close()

        params = data[8:].split(b"\x00")
        params = dict(zip(params[0::2], params[1::2], strict=False))
        self.startup = {k.decode(errors="backslashreplace"): v.decode(errors="backslashreplace") for k, v in params.items() if k}
        self.username = self.startup.get("user", "")
        if not self.username:
            return self.fatal("28000", "no PostgreSQL user name specified in startup packet",
                              self.startup_file, self.no_user_line, "ProcessStartupPacket")

        out = b""
        unknown_options = [k.encode() for k in self.startup if k.startswith("_pq_.")]
        if minor > self.max_minor or unknown_options:
            # NegotiateProtocolVersion: newest minor supported, then the options it ignores
            out += message(b"v", struct.pack("!II", (3 << 16) | min(minor, self.max_minor), len(unknown_options))
                           + b"".join(o + b"\x00" for o in unknown_options))
        out += self.auth_request()
        self.transport.write(out)
        return None

    def on_gss(self, data):
        self.close()

    # --- authentication --------------------------------------------------------

    def auth_request(self):
        if self.auth == MD5:
            self.salt = os.urandom(4)
            self.state = "password"
            return message(b"R", struct.pack("!I", 5) + self.salt)
        if self.auth == SCRAM:
            self.state = "sasl_initial"
            return message(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\x00\x00")
        self.state = "password"
        return message(b"R", struct.pack("!I", 3))  # AuthenticationCleartextPassword

    def on_password(self, data):
        if data[:1] != b"p":
            return self.close()
        self.password = data[5:].split(b"\x00")[0].decode(errors="backslashreplace")
        if self.auth == MD5:
            # crackable offline with the user name and the salt (hashcat -m 11100)
            self.details = f"salt={self.salt.hex()}"
        self.auth_failed()
        return None

    def on_sasl_initial(self, data):
        try:
            if data[:1] != b"p":
                raise ValueError
            _, rest = data[5:].split(b"\x00", 1)
            client_first = rest[4:4 + struct.unpack("!i", rest[:4])[0]].decode()
            client_nonce = client_first.split("r=", 1)[1].split(",")[0]
        except (ValueError, IndexError, struct.error, UnicodeDecodeError):
            return self.close()
        # Like a stored SCRAM secret (and the server's mock for unknown users), the salt
        # is stable for a user name; the server nonce is 18 random bytes
        salt = hashlib.sha256(self.seed + self.username.encode()).digest()[:16]
        self.server_first = (f"r={client_nonce}{base64.b64encode(os.urandom(18)).decode()},"
                             f"s={base64.b64encode(salt).decode()},i=4096")
        self.client_first = client_first
        self.state = "sasl_final"
        self.transport.write(message(b"R", struct.pack("!I", 11) + self.server_first.encode()))
        return None

    def on_sasl_final(self, data):
        client_final = data[5:].decode(errors="backslashreplace")
        # candidate passwords can be checked offline against the proof with the whole exchange (salt,
        # iterations, messages), kept in details; hashcat -m 28600 wants the server's stored key instead
        self.password = client_final.rsplit("p=", 1)[-1]
        self.details = f"client-first={self.client_first} server-first={self.server_first} client-final={client_final}"
        self.auth_failed()

    def auth_failed(self):
        extra = {"username": self.username, "password": self.password}
        if self.details:
            extra["details"] = self.details
        self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra=extra)
        self.fatal("28P01", f'password authentication failed for user "{self.username}"',
                   "auth.c", self.auth_line, "auth_failed")

    # --- replies -----------------------------------------------------------------

    def fatal(self, code, text, file, line, routine):
        '''ErrorResponse with the fields of the real server, then close'''
        fields = [b"SFATAL", b"VFATAL", b"C" + code.encode(), b"M" + text.encode(),
                  b"F" + file.encode(), b"L" + str(line).encode(), b"R" + routine.encode()]
        self.transport.write(message(b"E", b"\x00".join(fields) + b"\x00\x00"))
        self.close()

    def close(self):
        self.state = "closed"
        self.transport.close()


class PostgresHoneypot(BaseHoneypot):
    service_name = "postgres"

    def __init__(self, config, logger, bindaddr='0.0.0.0'):
        super().__init__(config, logger, bindaddr)
        if config.get("version") and not major_version(config["version"]):
            logging.warning(f"postgres: unsupported version {config['version']!r}, using {DEFAULT_VERSION}")
        if config.get("auth") not in (None, MD5, SCRAM, PASSWORD):
            logging.warning(f"postgres: unknown auth {config['auth']!r}, using the version's default")
            config["auth"] = None

        tls = None
        if config.get("ssl", True):
            # ssl = on with the host's snakeoil certificate, as Debian/Ubuntu packages do
            paths = snakeoil(config)
            tls = server_context(paths[1], paths[0]) if paths else None
        seed = os.urandom(16)

        self.handler = self.factory(PostgresProtocol, config=config, tls=tls, seed=seed)
