"""Attacker bytes: garbage, truncated and oversized input never crashes a parser or a module."""

import asyncio
import json
import random
import socket
import struct
import threading
from pathlib import Path

import pytest
from pyasn1.codec.ber import encoder

from trapster.libs import dns, ldapasn1, ntlm
from trapster.modules import (
    DnsHoneypot,
    FtpHoneypot,
    HttpHoneypot,
    HttpsHoneypot,
    LdapHoneypot,
    LdapsHoneypot,
    MssqlHoneypot,
    MysqlHoneypot,
    PostgresHoneypot,
    RdpHoneypot,
    RsyncHoneypot,
    SshHoneypot,
    TelnetHoneypot,
    VncHoneypot,
)
from trapster.modules.ldap import LdapProtocol
from trapster.modules.rdp import RdpProtocol

from .base import HOST, RecordingLogger, connect, converse, serve

SHIPPED_CONFIG = json.loads((Path(__file__).parent.parent / "trapster" / "data" / "trapster.conf").read_text())


def service_config(name):
    """The service's entry of the shipped trapster.conf, with the global keys TrapsterManager merges in."""
    global_keys = {k: SHIPPED_CONFIG[k] for k in ("hostname", "domain", "trusted_proxies")}
    return {**global_keys, **SHIPPED_CONFIG["services"][name][0]}


# --- parsers -----------------------------------------------------------------

def mutations(valid, seed):
    """Every truncation, 200 single-byte corruptions and 200 random inputs."""
    rng = random.Random(seed)
    yield from (valid[:n] for n in range(len(valid)))
    for _ in range(200):
        data = bytearray(valid)
        data[rng.randrange(len(data))] = rng.randrange(256)
        yield bytes(data)
    for _ in range(200):
        yield rng.randbytes(rng.randrange(128))


def run(function, data, time_limit=2):
    """function(data) in a thread, failing if it hangs: the exception it raised, or None."""
    outcome = {}

    def target():
        try:
            function(data)
        except Exception as exc:
            outcome["exception"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(time_limit)
    assert not thread.is_alive(), f"{function.__qualname__} still running after {time_limit}s on {data!r}"
    return outcome.get("exception")


def dns_query(name="www.corp.local"):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!2H", 1, 1)


def ntlm_type3(username="alice", domain="CORP"):
    user, dom = username.encode("utf-16-le"), domain.encode("utf-16-le")
    nt_response = bytes(range(48))
    header = 72
    dom_off = header + len(nt_response)
    return (b"NTLMSSP\x00" + struct.pack("<I", 3)
            + struct.pack("<HHI", 0, 0, header)  # LM response
            + struct.pack("<HHI", len(nt_response), len(nt_response), header)
            + struct.pack("<HHI", len(dom), len(dom), dom_off)
            + struct.pack("<HHI", len(user), len(user), dom_off + len(dom))
            + struct.pack("<HHI", 0, 0, header)  # workstation
            + struct.pack("<HHI", 0, 0, header)  # session key
            + struct.pack("<I", 0x01)  # flags: unicode
            + b"\x00" * 8  # version
            + nt_response + dom + user)


def ldap_simple_bind(name="cn=admin,dc=corp,dc=local", password="secret"):
    message = ldapasn1.LDAPMessage()
    message["messageID"] = 1
    bind = message["protocolOp"].getComponentByName("bindRequest")
    bind["version"] = 3
    bind["name"] = name
    bind["authentication"]["simple"] = password
    return encoder.encode(message)


def test_dns_decoder_only_raises_what_the_modules_catch():
    assert dns.decode_dns_message(dns_query())["questions"][0]["domain_name"] == ["www", "corp", "local"]
    for data in mutations(dns_query(), seed=1):
        exc = run(dns.decode_dns_message, data)
        assert exc is None or isinstance(exc, ValueError | IndexError | struct.error), f"{exc!r} on {data!r}"


def test_dns_compression_pointer_loop_is_rejected():
    looping = struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!2H", 1, 1)
    assert isinstance(run(dns.decode_dns_message, looping), ValueError)


def test_ntlm_parsers_never_raise():
    assert ntlm.parse_ntlm_type3(ntlm_type3()) == ("alice", "CORP")
    rdp = RdpProtocol(config={})
    assert rdp._parse_ntlm_type3(ntlm_type3())["username"] == "alice"
    for data in mutations(ntlm_type3(), seed=2):
        for function in (ntlm.parse_ntlm_type3, ntlm.extract_ntlm, rdp._parse_ntlm_type3):
            exc = run(function, data)
            assert exc is None, f"{function.__qualname__} raised {exc!r} on {data!r}"


def test_ldap_handler_returns_on_any_input():
    # data_received loops while bytes remain: a parse that consumes nothing would spin forever
    def feed(data):
        connect(LdapProtocol(config={}))[0].data_received(data)

    for data in [ldap_simple_bind(), *mutations(ldap_simple_bind(), seed=3)]:
        exc = run(feed, data)
        assert exc is None, f"raised {exc!r} on {data!r}"


# --- modules -----------------------------------------------------------------

TCP_MODULES = {
    "ftp": FtpHoneypot, "http": HttpHoneypot, "https": HttpsHoneypot, "ssh": SshHoneypot,
    "telnet": TelnetHoneypot, "vnc": VncHoneypot, "mysql": MysqlHoneypot, "mssql": MssqlHoneypot,
    "postgres": PostgresHoneypot, "ldap": LdapHoneypot, "ldaps": LdapsHoneypot, "rdp": RdpHoneypot,
    "rsync": RsyncHoneypot,
}

_random = random.Random(1337)
GARBAGE = [
    _random.randbytes(512),
    b"\x00",
    b"\x16\x03\x01\x02\x00\x01",  # truncated TLS ClientHello
    b"\x03\x00\x00",  # truncated TPKT
    b"\x30\x84\xff\xff\xff\xff\x02\x01",  # BER with a 4 GiB length
    b"\x00\x00\x00\x08\x04\xd2\x16\x2f",  # postgres SSLRequest
    b"\xff\xff\xff\x7f" + b"A" * 16,  # length field larger than the packet
    b"A" * 70_000 + b"\r\n",
    _random.randbytes(1 << 20),
    b"USER \xff\xfe\xfd\r\n",  # invalid UTF-8
]


async def hang_up(port):
    _, writer = await asyncio.open_connection(HOST, port)
    writer.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("name", TCP_MODULES)
async def test_module_survives_garbage(name, tmp_path, monkeypatch, loop_errors):
    monkeypatch.chdir(tmp_path)  # generated certificates and keys land here
    config = {**service_config(name), "key": str(tmp_path / "key.pem"), "certificate": str(tmp_path / "cert.pem")}
    async with serve(TCP_MODULES[name], config, RecordingLogger()) as (honeypot, port):
        await asyncio.gather(*(converse(port, [payload]) for payload in GARBAGE),
                             *(hang_up(port) for _ in range(5)))
        assert not honeypot.task.done(), f"{name} server stopped"
        await converse(port)  # still accepts clients


@pytest.mark.asyncio
async def test_dns_drops_truncated_udp_packets(loop_errors):
    logger = RecordingLogger()
    async with serve(DnsHoneypot, service_config("dns"), logger, udp=True) as (honeypot, port):
        query = dns_query("www")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for packet in (b"", b"\x00", query[:11], query[:15], query[:-2]):
                sock.sendto(packet, (HOST, port))
        await asyncio.sleep(0.3)
        assert not honeypot.task.done()
    assert logger.events == []
