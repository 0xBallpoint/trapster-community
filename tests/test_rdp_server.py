import struct

import pytest

from trapster.modules.rdp import PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX, PROTOCOL_RDP, PROTOCOL_SSL, RdpProtocol

from .base import connect


def connection_request(protocols=None):
    """X.224 Connection Request with an mstshash cookie and, unless None, an RDP Negotiation Request."""
    body = b"\xe0\x00\x00\x00\x00\x00Cookie: mstshash=alice\r\n"
    if protocols is not None:
        body += struct.pack("<BBHI", 0x01, 0x00, 8, protocols)
    x224 = bytes([len(body)]) + body
    return struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224


def negotiation(version, protocols):
    protocol, transport = connect(RdpProtocol(config={"version": version}))
    protocol.data_received(connection_request(protocols))
    reply = transport.write.call_args_list[0].args[0]
    return reply[11:], transport  # after TPKT + X.224 CC fixed part


@pytest.mark.parametrize("protocols", [PROTOCOL_RDP, PROTOCOL_SSL])
def test_nla_required_without_credssp(protocols):
    # What netexec checks: a client offering only TLS (or standard RDP security) is refused
    neg, transport = negotiation("2019", protocols)
    assert neg == struct.pack("<BBHI", 0x03, 0x00, 8, 0x05)  # HYBRID_REQUIRED_BY_SERVER
    transport.close.assert_called()


@pytest.mark.parametrize("protocols, selected", [
    (PROTOCOL_SSL | PROTOCOL_HYBRID, PROTOCOL_HYBRID),
    (PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX, PROTOCOL_HYBRID_EX),
])
def test_credssp_client_is_accepted(protocols, selected):
    neg, _ = negotiation("2019", protocols)
    assert neg[0] == 0x02 and struct.unpack("<I", neg[4:8])[0] == selected


def test_windows_7_accepts_tls_only():
    neg, _ = negotiation("win7", PROTOCOL_SSL)
    assert neg[0] == 0x02 and struct.unpack("<I", neg[4:8])[0] == PROTOCOL_SSL


def test_username_logged_when_refused():
    protocol, _ = connect(RdpProtocol(config={"version": "2019"}))
    protocol.data_received(connection_request(PROTOCOL_SSL))
    logins = [c.kwargs["extra"] for c in protocol.logger.log.call_args_list if "extra" in c.kwargs]
    assert logins == [{"username": "alice", "password": ""}]
