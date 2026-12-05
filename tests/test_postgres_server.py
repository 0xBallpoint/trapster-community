import base64
import struct
from unittest.mock import MagicMock

import pytest

from trapster.modules.postgres import PostgresProtocol, VERSIONS, DEFAULT_VERSION

from .base import connect


def make_protocol(version=None, **config):
    return connect(PostgresProtocol(config={"version": version, **config}, seed=b"seed"))


def startup(params, version=196608):
    body = struct.pack("!I", version) + b"".join(k + b"\0" + v + b"\0" for k, v in params.items()) + b"\0"
    return struct.pack("!I", len(body) + 4) + body


def written(transport):
    return b"".join(c.args[0] for c in transport.write.call_args_list)


def error_fields(data):
    assert data[:1] == b"E" and struct.unpack("!I", data[1:5])[0] == len(data) - 1
    return dict((f[:1].decode(), f[1:].decode()) for f in data[5:].split(b"\0") if f)


def logged_login(protocol):
    return [c.kwargs["extra"] for c in protocol.logger.log.call_args_list if c.args[0] == "postgres." + protocol.logger.LOGIN]


# Captured from the official docker images: (auth.c line, startup file, no user line,
# unsupported protocol line, supported range)
CAPTURED = {
    "9.6": ("308", "postmaster.c", "2194", "2063", "1.0 to 3.0"),
    "10": ("329", "postmaster.c", "2230", "2099", "2.0 to 3.0"),
    "11": ("337", "postmaster.c", "2181", "2050", "2.0 to 3.0"),
    "12": ("330", "postmaster.c", "2270", "2120", "2.0 to 3.0"),
    "13": ("339", "postmaster.c", "2291", "2141", "2.0 to 3.0"),
    "14": ("343", "postmaster.c", "2294", "2165", "3.0 to 3.0"),
    "15": ("334", "postmaster.c", "2349", "2220", "3.0 to 3.0"),
    "16": ("331", "postmaster.c", "2294", "2169", "3.0 to 3.0"),
    "17": ("329", "backend_startup.c", "819", "698", "3.0 to 3.0"),
    "18": ("317", "backend_startup.c", "877", "756", "3.0 to 3.2"),
}


@pytest.mark.parametrize("version", CAPTURED)
def test_startup_errors_match_real_server(version):
    _, file, no_user_line, protocol_line, supported = CAPTURED[version]

    protocol, transport = make_protocol(version)
    protocol.data_received(startup({b"user": b"x"}, version=(65363 << 16) | 19778))
    assert error_fields(written(transport)) == {
        "S": "FATAL", "V": "FATAL", "C": "0A000",
        "M": f"unsupported frontend protocol 65363.19778: server supports {supported}",
        "F": file, "L": protocol_line, "R": "ProcessStartupPacket"}
    transport.close.assert_called()

    protocol, transport = make_protocol(version)
    protocol.data_received(startup({b"database": b"postgres"}))
    assert error_fields(written(transport)) == {
        "S": "FATAL", "V": "FATAL", "C": "28000", "M": "no PostgreSQL user name specified in startup packet",
        "F": file, "L": no_user_line, "R": "ProcessStartupPacket"}


@pytest.mark.parametrize("version", CAPTURED)
def test_gssenc_request(version):
    protocol, transport = make_protocol(version)
    protocol.data_received(struct.pack("!II", 8, 80877104))
    if version in ("9.6", "10", "11"):
        assert error_fields(written(transport))["M"].startswith("unsupported frontend protocol 1234.5680")
    else:
        assert written(transport) == b"G"
        transport.close.assert_not_called()
        protocol.data_received(struct.pack("!I", 20) + b"x" * 16)  # GSSAPI token, no keytab
        transport.close.assert_called()


@pytest.mark.parametrize("data", [
    b"GET / HTTP/1.0\r\n\r\n",                     # invalid length
    struct.pack("!I", 2),                          # too short
    struct.pack("!IIII", 16, 80877102, 1, 2),      # CancelRequest
])
def test_silent_close(data):
    protocol, transport = make_protocol("16")
    protocol.data_received(data)
    assert written(transport) == b""
    transport.close.assert_called()


@pytest.mark.parametrize("version, newest", [("16", 0), ("18", 2)])
def test_negotiate_protocol_version(version, newest):
    protocol, transport = make_protocol(version)
    protocol.data_received(startup({b"user": b"postgres", b"_pq_.test": b"1"}, version=(3 << 16) | 9))
    out = written(transport)
    assert out.startswith(b"v" + struct.pack("!IIIi", 22, (3 << 16) | newest, 1, 0)[:-4] + b"_pq_.test\0")
    assert out[23:24] == b"R"


def test_ssl_request():
    protocol, transport = make_protocol("16")
    protocol.data_received(struct.pack("!II", 8, 80877103))
    assert written(transport) == b"N"  # no TLS context

    protocol, transport = connect(PostgresProtocol(config={"version": "16"}, tls=MagicMock()))
    protocol.start_tls = MagicMock()
    protocol.data_received(struct.pack("!II", 8, 80877103))
    assert written(transport) == b"S"
    protocol.start_tls.assert_called_once()


def test_md5_before_14():
    protocol, transport = make_protocol("13")
    protocol.data_received(startup({b"user": b"postgres", b"database": b"postgres"}))
    request = written(transport)
    assert request[:9] == b"R" + struct.pack("!II", 12, 5) and len(request) == 13
    salt = request[9:13]
    protocol.data_received(b"p" + struct.pack("!I", 40) + b"md5" + b"a" * 32 + b"\0")
    assert logged_login(protocol) == [{"username": "postgres", "password": "md5" + "a" * 32, "details": f"salt={salt.hex()}"}]
    fields = error_fields(written(transport)[13:])
    assert (fields["C"], fields["M"], fields["F"], fields["L"]) == (
        "28P01", 'password authentication failed for user "postgres"', "auth.c", "339")


def test_scram_from_14():
    protocol, transport = make_protocol("16")
    protocol.data_received(startup({b"user": b"admin", b"database": b"postgres"}))
    assert written(transport) == b"R" + struct.pack("!II", 23, 10) + b"SCRAM-SHA-256\0\0"

    first = b"n,,n=,r=clientnonce"
    protocol.data_received(b"p" + struct.pack("!I", 4 + 14 + 4 + len(first)) + b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first)
    server_first = written(transport)[24:]
    assert server_first[:9] == b"R" + struct.pack("!I", len(server_first) - 1) + struct.pack("!I", 11)
    attrs = dict(a.split("=", 1) for a in server_first[9:].decode().split(","))
    assert attrs["r"].startswith("clientnonce") and len(attrs["r"]) == len("clientnonce") + 24
    assert len(base64.b64decode(attrs["s"])) == 16 and attrs["i"] == "4096"

    final = f"c=biws,r={attrs['r']},p=PROOF".encode()
    protocol.data_received(b"p" + struct.pack("!I", len(final) + 4) + final)
    login = logged_login(protocol)[0]
    assert login["password"] == "PROOF" and "server-first=r=clientnonce" in login["details"]
    assert error_fields(written(transport)[24 + len(server_first):])["L"] == "331"

    # same user, same salt (as a stored secret)
    other, other_transport = make_protocol("16")
    other.data_received(startup({b"user": b"admin"}))
    other.data_received(b"p" + struct.pack("!I", 4 + 14 + 4 + len(first)) + b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first)
    assert f"s={attrs['s']}" in written(other_transport).decode(errors="replace")


def test_cleartext_password_option():
    protocol, transport = make_protocol("16", auth="password")
    protocol.data_received(startup({b"user": b"postgres"}))
    assert written(transport) == b"R" + struct.pack("!II", 8, 3)
    protocol.data_received(b"p" + struct.pack("!I", 12) + b"Secret1\0")
    assert logged_login(protocol) == [{"username": "postgres", "password": "Secret1"}]


@pytest.mark.parametrize("version", [None, "8.4", "19", "nonsense"])
def test_unknown_version_uses_default(version):
    protocol, _ = make_protocol(version)
    assert protocol.version == DEFAULT_VERSION


def test_minor_versions_accepted():
    assert make_protocol("16.4")[0].version == "16"
    assert make_protocol("9.6.24")[0].version == "9.6"
    assert set(CAPTURED) == set(VERSIONS)
