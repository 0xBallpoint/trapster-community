"""nmap service detection: its probes and match lines, from nmap-service-probes."""

import asyncio
import re
import ssl

import pytest

from trapster.modules import LdapsHoneypot, MssqlHoneypot
from trapster.modules.ldap import LdapProtocol

from .base import HOST, RecordingLogger, connect, converse, read_for, serve
from .test_events import ldap_simple_bind
from .test_robustness import service_config

# Probe TCP ms-sql-s: PRELOGIN with VERSION, ENCRYPTION, INSTOPT, THREADID (no MARS)
MSSQL_PROBE = bytes.fromhex(
    "1201003400000000000015000601001b000102001c000c0300280004ff080001550000004d5353514c53657276657200480f0000"
)
MSSQL_2019 = re.compile(
    rb"^\x04\x01\x00\x25\x00\x00\x01\x00\x00\x00\x15\x00\x06\x01\x00\x1b\x00\x01\x02\x00\x1c\x00\x01"
    rb"\x03\x00\x1d\x00\x00\xff\x0f\x00(..)", re.S)

# Probe TCP SSLSessionReq: an SSLv3 ClientHello, and the "ssl" match on a TLS alert
SSL_SESSION_REQ = (
    b"\x16\x03\x00\x00S\x01\x00\x00O\x03\x00?G\xd7\xf7\xba,\xee\xea\xb2`~\xf3\x00\xfd\x82{\xb9\xd5\x96\xc8w"
    b"\x9b\xe6\xc4\xdb<=\xdbo\xef\x10n\x00\x00(\x00\x16\x00\x13\x00\x0a\x00f\x00\x05\x00\x04\x00e\x00d\x00"
    b"c\x00b\x00a\x00`\x00\x15\x00\x12\x00\x09\x00\x14\x00\x11\x00\x08\x00\x06\x00\x03\x01\x00"
)
SSL_ALERT = re.compile(rb"^\x15\x03[\x00-\x04]\0\x02\x02[\nF\x28]")

# Probe TCP LDAPSearchReq (rootDSE) and the Active Directory match
LDAP_SEARCH_REQ = (
    b"0\x84\x00\x00\x00-\x02\x01\x07c\x84\x00\x00\x00$\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x00\x02\x01d"
    b"\x01\x01\x00\x87\x0bobjectClass0\x84\x00\x00\x00\x00"
)
AD_ROOTDSE = re.compile(
    rb"^0\x84\0\0..\x02\x01.*dsServiceName1\x84\0\0\0.\x04.CN=NTDS\x20Settings,CN=([^,]+),CN=Servers,"
    rb"CN=([^,]+),CN=Sites,CN=Configuration,DC=([^,]+),DC=([^,\x84]+)[01]\x84\0", re.S)


def client_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


@pytest.mark.asyncio
async def test_mssql_prelogin_matches_nmap(loop_errors):
    async with serve(MssqlHoneypot, service_config("mssql"), RecordingLogger()) as (_, port):
        _, reply = await converse(port, [MSSQL_PROBE])
    match = MSSQL_2019.match(reply)
    assert match, reply.hex(" ")
    assert len(reply) == 0x25


@pytest.mark.asyncio
async def test_mssql_prelogin_echoes_mars_when_asked(loop_errors):
    # VERSION, ENCRYPTION (off), MARS (off), like an ODBC driver
    probe = bytes.fromhex("1201001f00000000" "000010000601001600010400170001ff" "0000000000000000")
    async with serve(MssqlHoneypot, service_config("mssql"), RecordingLogger()) as (_, port):
        _, reply = await converse(port, [probe])
    assert reply[2:4] == b"\x00\x2b"
    assert reply[8 + 20:8 + 25] == bytes.fromhex("0400220001")


@pytest.mark.asyncio
async def test_ldaps_is_detected_as_ssl_then_active_directory(tmp_path, monkeypatch, loop_errors):
    monkeypatch.chdir(tmp_path)  # generated certificates land here
    logger = RecordingLogger()
    async with serve(LdapsHoneypot, service_config("ldaps"), logger) as (_, port):
        _, alert = await converse(port, [SSL_SESSION_REQ])
        assert SSL_ALERT.match(alert), alert

        reader, writer = await asyncio.open_connection(HOST, port, ssl=client_context())
        writer.write(LDAP_SEARCH_REQ)
        rootdse = await read_for(reader, 0.5)
        writer.close()
    assert AD_ROOTDSE.match(rootdse), rootdse[:64]
    assert logger.logtypes()[0] == "ldaps.connection"  # after the handshake, not for the SSLv3 hello


@pytest.mark.asyncio
async def test_ldaps_login_event(tmp_path, monkeypatch, loop_errors):
    monkeypatch.chdir(tmp_path)
    logger = RecordingLogger()
    async with serve(LdapsHoneypot, service_config("ldaps"), logger) as (_, port):
        reader, writer = await asyncio.open_connection(HOST, port, ssl=client_context())
        writer.write(ldap_simple_bind(b"cn=admin,dc=corp", b"hunter2"))
        reply = await read_for(reader, 0.5)
        writer.close()
        await asyncio.sleep(0.2)
    assert reply.startswith(b"0\x84")
    assert logger.logins() == [{"username": "cn=admin,dc=corp", "password": "hunter2"}]


# nmap 7.93 and earlier: the last DC= group runs to the last "0\x84\0" before a comma
AD_ROOTDSE_793 = re.compile(
    rb"^0\x84\0\0..\x02\x01.*dsServiceName1\x84\0\0\0.\x04.CN=NTDS\x20Settings,CN=([^,]+),CN=Servers,"
    rb"CN=([^,]+),CN=Sites,CN=Configuration,DC=([^,]+),DC=([^,]+)0\x84\0", re.S)


@pytest.mark.parametrize("signature", [AD_ROOTDSE_793, AD_ROOTDSE], ids=["nmap-7.93", "nmap-7.98"])
def test_ldap_domain_as_nmap_reads_it(signature):
    protocol, transport = connect(LdapProtocol(config={"hostname": "srv01", "domain": "corp.local"}))
    protocol.data_received(LDAP_SEARCH_REQ)
    match = signature.match(transport.write.call_args_list[0].args[0])
    assert match and match.groups() == (b"srv01", b"Default-First-Site-Name", b"corp", b"local")
