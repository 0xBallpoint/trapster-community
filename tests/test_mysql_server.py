import os
import struct

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from trapster.modules.mysql import DEFAULT_VERSION, MysqlProtocol, parse_version

from .base import connect

# Greeting fields captured from the official docker images (default configuration)
#   version: (capabilities low, charset, capabilities high, reserved bytes, auth plugin)
CAPTURED = {
    "5.5.64-MariaDB-1~trusty": (0xF7FF, 8, 0xA00F, "00000000000000000000", "mysql_native_password"),
    "5.5.5-10.0.38-MariaDB-1~xenial": (0xF7FF, 8, 0xA03F, "00000000000000000000", "mysql_native_password"),
    "5.5.5-10.1.48-MariaDB-1~bionic": (0xF7FF, 8, 0xA03F, "00000000000000000000", "mysql_native_password"),
    "5.5.5-10.2.44-MariaDB-1:10.2.44+maria~bionic": (0xF7FE, 8, 0x81BF, "00000000000007000000", "mysql_native_password"),
    "5.5.5-10.3.39-MariaDB-1:10.3.39+maria~ubu2004": (0xF7FE, 8, 0x81BF, "00000000000007000000", "mysql_native_password"),
    "5.5.5-10.4.34-MariaDB-1:10.4.34+maria~ubu2004": (0xF7FE, 8, 0x81FF, "00000000000007000000", "mysql_native_password"),
    "5.5.5-10.5.29-MariaDB-ubu2004": (0xF7FE, 45, 0x81FF, "0000000000000f000000", "mysql_native_password"),
    "5.5.5-10.6.28-MariaDB-ubu2204": (0xF7FE, 45, 0x81FF, "0000000000001d000000", "mysql_native_password"),
    "5.5.5-10.11.20-MariaDB-ubu2204": (0xF7FE, 45, 0x81FF, "0000000000001d000000", "mysql_native_password"),
    "11.3.2-MariaDB-1:11.3.2+maria~ubu2204": (0xF7FE, 45, 0x81FF, "0000000000001d000000", "mysql_native_password"),
    "11.4.14-MariaDB-ubu2404": (0xFFFE, 45, 0x81FF, "0000000000001d000000", "mysql_native_password"),
    "11.5.2-MariaDB-ubu2404": (0xFFFE, 45, 0x81FF, "0000000000003d000000", "mysql_native_password"),
    "12.1.2-MariaDB-ubu2404": (0xFFFE, 45, 0x81FF, "0000000000003d000000", "mysql_native_password"),
    "5.5.62": (0xF7FF, 8, 0x800F, "00000000000000000000", "mysql_native_password"),
    "5.6.51": (0xF7FF, 8, 0x807F, "00000000000000000000", "mysql_native_password"),
    "5.7.44": (0xFFFF, 8, 0xC1FF, "00000000000000000000", "mysql_native_password"),
    "8.0.46": (0xFFFF, 255, 0xDFFF, "00000000000000000000", "caching_sha2_password"),
    "8.4.13": (0xFFFF, 255, 0xDFFF, "00000000000000000000", "caching_sha2_password"),
    "9.7.4": (0xFFFF, 255, 0xDFFF, "00000000000000000000", "caching_sha2_password"),
}


def make_protocol(version, rsa_key=None):
    return connect(MysqlProtocol(config={"version": version}, rsa_key=rsa_key), peer=("192.0.2.7", 51000))


def packet(payload, seq):
    return struct.pack("<I", len(payload))[:3] + bytes([seq]) + payload


def written(transport):
    """Packets written by the server: [(seq, payload)]"""
    out = []
    for call in transport.write.call_args_list:
        data = call.args[0]
        out.append((data[3], data[4:]))
    return out


def handshake_response(user, auth, plugin):
    caps = 0x0001 | 0x0200 | 0x8000 | 0x80000
    return struct.pack("<IIB", caps, 16777216, 33) + b"\x00" * 23 + user + b"\x00" + bytes([len(auth)]) + auth + plugin + b"\x00"


@pytest.mark.parametrize("version", CAPTURED)
def test_mysql_greeting_matches_real_server(version):
    protocol, transport = make_protocol(version)
    greeting = written(transport)[0][1]

    assert greeting[0] == 0x0a
    end = greeting.index(b"\x00", 1)
    assert greeting[1:end].decode() == version
    p = end + 1 + 4  # connection id
    scramble = greeting[p:p + 8]
    p += 9  # scramble part 1 + filler
    caps_low, charset, status, caps_high, auth_len = struct.unpack("<HBHHB", greeting[p:p + 8])
    fields = (caps_low, charset, caps_high, greeting[p + 8:p + 18].hex(), greeting[p + 31:-1].decode())
    assert fields == CAPTURED[version]
    assert status == 2 and auth_len == 21
    scramble += greeting[p + 18:p + 30]
    if version[0] in "89" or version.startswith("5.7"):
        assert all(1 <= c <= 127 and c != 0x24 for c in scramble)
    else:
        assert all(33 <= c <= 126 for c in scramble)


@pytest.mark.parametrize("configured, sent", [
    ("10.11.20-MariaDB", "5.5.5-10.11.20-MariaDB"),     # prefix added for MariaDB 10.x
    ("5.5.5-11.4.14-MariaDB", "11.4.14-MariaDB"),        # and removed from 11.x
    ("8.0.46", "8.0.46"),
])
def test_version_prefix(configured, sent):
    assert parse_version(configured)[0] == sent


@pytest.mark.parametrize("version", ["5.4.1", "5.1.73", "4.1.22", "13.0.1-MariaDB", "10.11", "nonsense"])
def test_unknown_version_falls_back_to_default(version):
    assert parse_version(version) is None
    protocol, transport = make_protocol(version)
    assert protocol.config["version"] == DEFAULT_VERSION


def test_access_denied_then_close():
    protocol, transport = make_protocol("5.5.5-10.11.20-MariaDB")
    protocol.data_received(packet(handshake_response(b"root", os.urandom(20), b"mysql_native_password"), 1))
    assert written(transport)[1] == (2, b"\xff\x15\x04#28000Access denied for user 'root'@'192.0.2.7' (using password: YES)")
    transport.close.assert_called()


@pytest.mark.parametrize("version, reply", [
    ("5.5.5-10.11.20-MariaDB", b"\xff\xe3\x04Client does not support authentication protocol requested by server; consider upgrading MariaDB client"),
    ("5.5.62", b"\xff\xe3\x04Client does not support authentication protocol requested by server; consider upgrading MySQL client"),
    ("5.6.51", None),
    ("8.0.46", b"\xff\x13\x04Bad handshake"),
])
def test_pre41_client(version, reply):
    protocol, transport = make_protocol(version)
    protocol.data_received(packet(struct.pack("<H", 0x0005) + b"\xff\xff\xffroot\x00ABCDEFGH\x00", 1))
    assert written(transport)[1:] == ([(2, reply)] if reply else [])


def test_bad_handshake():
    protocol, transport = make_protocol("8.4.13")
    protocol.data_received(packet(b"\x01\x02\x03", 1))
    assert written(transport)[1] == (2, b"\xff\x13\x04#08S01Bad handshake")
    transport.close.assert_called()


def test_packets_out_of_order():
    # captured from mariadb:10.11 with `printf 'adza\n' | nc`: the header announces sequence 0x61
    protocol, transport = make_protocol("5.5.5-10.11.19-MariaDB-0+deb12u1")
    protocol.data_received(b"adza\n")
    assert written(transport)[1] == (1, b"\xff\x84\x04#08S01Got packets out of order")
    transport.close.assert_called()


def test_plugin_switch():
    protocol, transport = make_protocol("5.7.44")
    protocol.data_received(packet(handshake_response(b"root", os.urandom(32), b"caching_sha2_password"), 1))
    seq, switch = written(transport)[1]
    assert seq == 2 and switch.startswith(b"\xfemysql_native_password\x00") and len(switch) == 44
    protocol.data_received(packet(b"", 3))
    assert written(transport)[2] == (4, b"\xff\x15\x04#28000Access denied for user 'root'@'192.0.2.7' (using password: NO)")


def test_caching_sha2_captures_cleartext_password():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    protocol, transport = make_protocol("8.4.13", rsa_key=rsa_key)
    protocol.data_received(packet(handshake_response(b"root", os.urandom(32), b"caching_sha2_password"), 1))
    assert written(transport)[1] == (2, b"\x01\x04")
    protocol.data_received(packet(b"\x02", 3))
    seq, pem = written(transport)[2]
    assert seq == 4 and pem.startswith(b"\x01-----BEGIN PUBLIC KEY-----")
    key = serialization.load_pem_public_key(pem[1:])
    clear = bytes(c ^ protocol.scramble[i % 20] for i, c in enumerate(b"Secret123!\x00"))
    protocol.data_received(packet(key.encrypt(clear, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),
                                                                  algorithm=hashes.SHA1(), label=None)), 5))
    assert written(transport)[3][0] == 6
    login = [c for c in protocol.logger.log.call_args_list if c.args[0] == "mysql." + protocol.logger.LOGIN]
    assert login[0].kwargs["extra"]["password"] == "Secret123!"


def test_unknown_user_answers_1045():
    protocol, transport = make_protocol("5.5.5-10.11.20-MariaDB-ubu2204")
    transport.get_extra_info.return_value = ("172.17.0.1", 40000)
    protocol.data_received(packet(handshake_response(b"admin", os.urandom(20), b"mysql_native_password"), 1))
    assert written(transport)[1][1][1:3] == struct.pack("<H", 1045)


@pytest.mark.parametrize("version, charset", [("5.5.5-10.5.29-MariaDB", 8), ("11.8.10-MariaDB", 45),
                                              ("5.5.5-10.11.19-MariaDB-0+deb12u1", 45)])
def test_distro_mariadb_charset(version, charset):
    # upstream builds default to latin1 before 11.6; Debian builds with utf8mb4
    greeting = written(make_protocol(version)[1])[0][1]
    p = greeting.index(b"\x00", 1) + 1 + 4 + 9
    assert greeting[p + 2] == charset
