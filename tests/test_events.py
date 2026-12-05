"""One attacker action gives one event, with the credentials decoded: alerts are built on them."""

import asyncio
import base64
import struct

import pytest
from scapy.asn1.asn1 import ASN1_OID
from scapy.layers.snmp import SNMP, SNMPget, SNMPvarbind

from trapster.modules import (
    DnsHoneypot,
    FtpHoneypot,
    HttpHoneypot,
    LdapHoneypot,
    MssqlHoneypot,
    MysqlHoneypot,
    RsyncHoneypot,
    SnmpHoneypot,
)

from .base import HOST, RecordingLogger, converse, send_udp, serve
from .test_http_server import raw_http
from .test_mysql_server import handshake_response, packet
from .test_robustness import dns_query, service_config

SNMP_GET = bytes(SNMP(community="public", PDU=SNMPget(varbindlist=[SNMPvarbind(oid=ASN1_OID("1.3.6.1.2.1.1.1.0"))])))


def ber(tag, value):
    return bytes([tag, len(value)]) + value


def ldap_simple_bind(dn, password):
    return ber(0x30, ber(0x02, b"\x01") + ber(0x60, ber(0x02, b"\x03") + ber(0x04, dn) + ber(0x80, password)))


def mssql_login7(username, password):
    """TDS LOGIN7 with only the username and password, the password obfuscated like a client does
    (nibbles swapped, then XOR 0xA5)."""
    user = username.encode("utf-16-le")
    secret = bytes((((b << 4) & 0xF0) | (b >> 4)) ^ 0xA5 for b in password.encode("utf-16-le"))
    body = bytearray(94)
    struct.pack_into("<HHHH", body, 40, 94, len(username), 94 + len(user), len(password))
    body += user + secret
    struct.pack_into("<I", body, 0, len(body))
    return struct.pack(">BBHHBB", 0x10, 0x01, 8 + len(body), 0, 1, 0) + body


def counts(logger):
    kinds = [logtype.rsplit(".", 1)[1] for logtype in logger.logtypes()]
    return {kind: kinds.count(kind) for kind in kinds}


@pytest.mark.asyncio
@pytest.mark.parametrize("honeypot_class, name, payloads, expected", [
    (MssqlHoneypot, "mssql", [mssql_login7("sa", "hunter2")], {"username": "sa", "password": "hunter2"}),
    (LdapHoneypot, "ldap", [ldap_simple_bind(b"cn=admin,dc=corp", b"hunter2")],
     {"username": "cn=admin,dc=corp", "password": "hunter2"}),
    (RsyncHoneypot, "rsync", [b"@RSYNCD: 31.0\n", b"Backup\n", b"root 0123abcd\n"],
     {"username": "root", "password": "0123abcd"}),
], ids=["mssql", "ldap", "rsync"])
async def test_one_login_event(honeypot_class, name, payloads, expected, tmp_path, monkeypatch, loop_errors):
    monkeypatch.chdir(tmp_path)  # generated certificates land here
    logger = RecordingLogger()
    async with serve(honeypot_class, service_config(name), logger) as (_, port):
        await converse(port, payloads, greeting_wait=1.0)
        await asyncio.sleep(0.2)
    found = counts(logger)
    assert (found.get("connection"), found.get("login")) == (1, 1), logger.logtypes()
    login = logger.logins()[0]
    assert {key: login.get(key) for key in expected} == expected
    if name == "rsync":
        assert found.get("query") == 1  # asking for the module


@pytest.mark.asyncio
async def test_rsync_malformed_response_has_username_and_password(loop_errors):
    logger = RecordingLogger()
    async with serve(RsyncHoneypot, service_config("rsync"), logger) as (_, port):
        await converse(port, [b"@RSYNCD: 31.0\n", b"Backup\n", b"rootonly\n"], greeting_wait=1.0)
        await asyncio.sleep(0.2)
    assert logger.logins() == [{"username": "rootonly", "password": ""}]


@pytest.mark.asyncio
async def test_dns_udp_query_is_one_event(loop_errors):
    logger = RecordingLogger()
    async with serve(DnsHoneypot, service_config("dns"), logger, udp=True) as (_, port):
        await send_udp(port, dns_query("www.example.com"))
    assert logger.logtypes() == ["dns.query"]
    assert logger.events[0]["extra"]["query"]["questions"][0]["domain_name"] == ["www", "example", "com"]


@pytest.mark.asyncio
async def test_snmp_get_is_one_event(loop_errors):
    logger = RecordingLogger()
    async with serve(SnmpHoneypot, service_config("snmp"), logger, udp=True) as (_, port):
        await send_udp(port, SNMP_GET)
    assert logger.logtypes() == ["snmp.query"]
    extra = logger.events[0]["extra"]
    assert (extra["community"], extra["varbind"]) == ("public", "1.3.6.1.2.1.1.1.0")


@pytest.mark.asyncio
async def test_whitelisted_ip_creates_no_event(tmp_path, monkeypatch, loop_errors):
    # each module reads the source address its own way: transport, HTTP scope, UDP datagram
    monkeypatch.chdir(tmp_path)
    logger = RecordingLogger(whitelist_ips=[HOST])
    async with (serve(FtpHoneypot, service_config("ftp"), logger) as (_, ftp),
                serve(MysqlHoneypot, {}, logger) as (_, mysql),
                serve(HttpHoneypot, service_config("http"), logger) as (_, http),
                serve(DnsHoneypot, service_config("dns"), logger, udp=True) as (_, dns),
                serve(SnmpHoneypot, service_config("snmp"), logger, udp=True) as (_, snmp)):
        await converse(ftp, [b"USER root\r\n", b"PASS toor\r\n"])
        await converse(mysql, [packet(handshake_response(b"root", b"", b"mysql_native_password"), 1)])
        basic = "Authorization: Basic " + base64.b64encode(b"admin:hunter2").decode()
        await raw_http(http, "GET / HTTP/1.1", headers=[basic])
        await send_udp(dns, dns_query())
        await send_udp(snmp, SNMP_GET)
    assert logger.events == []
