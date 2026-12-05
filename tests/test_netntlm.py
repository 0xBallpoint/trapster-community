"""NetNTLM hashes of NTLM logins, in hashcat's format (LDAP, MSSQL, RDP)."""

import struct

import pytest

from trapster.libs.ntlm import netntlm_hash
from trapster.modules.ldap import LdapProtocol
from trapster.modules.mssql import MssqlProtocol
from trapster.modules.rdp import RdpProtocol

from .base import connect

CHALLENGE = bytes.fromhex("1122334455667788")
NT_V2 = bytes(range(16)) + bytes(range(100, 132))  # NTProofStr + client blob
NT_V1 = bytes(range(24))
LM_V1 = bytes(range(50, 74))


def authenticate(nt, lm=b"", username="alice", domain="CORP"):
    """NTLM Type 3 (Authenticate), unicode."""
    user, dom = username.encode("utf-16-le"), domain.encode("utf-16-le")
    header = 72
    payload = lm + nt + dom + user
    offsets = [header, header + len(lm), header + len(lm) + len(nt), header + len(lm) + len(nt) + len(dom)]
    return (b"NTLMSSP\x00" + struct.pack("<I", 3)
            + struct.pack("<HHI", len(lm), len(lm), offsets[0])
            + struct.pack("<HHI", len(nt), len(nt), offsets[1])
            + struct.pack("<HHI", len(dom), len(dom), offsets[2])
            + struct.pack("<HHI", len(user), len(user), offsets[3])
            + struct.pack("<HHI", 0, 0, header + len(payload))  # workstation
            + struct.pack("<HHI", 0, 0, header + len(payload))  # session key
            + struct.pack("<I", 0x01)  # flags: unicode
            + bytes(8)  # version
            + payload)


def ber(tag, value):
    n = len(value)
    length = bytes([n]) if n < 0x80 else b"\x82" + n.to_bytes(2, "big")
    return bytes([tag]) + length + value


def ldap_bind(message_id, authentication):
    return ber(0x30, ber(0x02, bytes([message_id])) + ber(0x60, ber(0x02, b"\x03") + ber(0x04, b"") + authentication))


def logged_extra(protocol):
    return [c.kwargs["extra"] for c in protocol.logger.log.call_args_list if "password" in c.kwargs.get("extra", {})]


def test_netntlmv2_hashcat_5600():
    expected = f"alice::CORP:1122334455667788:{NT_V2[:16].hex()}:{NT_V2[16:].hex()}"
    assert netntlm_hash(authenticate(NT_V2), CHALLENGE) == expected


def test_netntlmv1_hashcat_5500():
    expected = f"alice::CORP:{LM_V1.hex()}:{NT_V1.hex()}:1122334455667788"
    assert netntlm_hash(authenticate(NT_V1, LM_V1), CHALLENGE) == expected


@pytest.mark.parametrize("message, challenge", [
    (authenticate(b"", username=""), CHALLENGE),  # anonymous
    (authenticate(NT_V2), None),  # no challenge sent
    (authenticate(NT_V2)[:30], CHALLENGE),  # truncated
    (authenticate(NT_V2)[:-20], CHALLENGE),  # NT response cut short
])
def test_no_hash(message, challenge):
    assert netntlm_hash(message, challenge) == ""


def test_ldap_sicily_logs_hash():
    protocol, _ = connect(LdapProtocol(config={"hostname": "DC01", "domain": "corp.local"}))
    protocol.data_received(ldap_bind(1, ber(0x8a, b"NTLMSSP\x00\x01\x00\x00\x00" + bytes(24))))
    challenge = protocol._ntlm_challenge
    protocol.data_received(ldap_bind(2, ber(0x8b, authenticate(NT_V2))))
    assert logged_extra(protocol) == [{"username": "alice", "domain": "CORP", "password": netntlm_hash(authenticate(NT_V2), challenge)}]
    assert challenge.hex() in logged_extra(protocol)[0]["password"]


def test_ldap_sicily_package_discovery():
    # ldap3 (ldapsearch-ad, netexec) starts its NTLM bind with it
    protocol, transport = connect(LdapProtocol(config={"hostname": "DC01", "domain": "corp.local"}))
    protocol.data_received(ldap_bind(1, ber(0x89, b"")))
    reply = transport.write.call_args.args[0]
    assert reply.endswith(b"\x0a\x01\x00\x04\x04NTLM\x04\x00")  # success, matchedDN "NTLM"
    transport.close.assert_not_called()


def test_mssql_logs_hash():
    protocol, _ = connect(MssqlProtocol(config={"version": "2019"}))
    protocol.ntlm_challenge = CHALLENGE
    message = authenticate(NT_V2)
    protocol.ntlm_authenticate(b"\x11\x01" + (8 + len(message)).to_bytes(2, "big") + bytes(4) + message)
    assert logged_extra(protocol) == [{"username": "alice", "domain": "CORP",
                                       "password": netntlm_hash(message, CHALLENGE)}]


def test_rdp_logs_hash():
    protocol = RdpProtocol(config={"version": "2019", "hostname": "srv01", "domain": ""})
    protocol, transport = connect(protocol)
    protocol.state = "NLA"
    protocol.data_received(authenticate(NT_V2))
    assert logged_extra(protocol) == [{"username": "alice", "domain": "CORP",
                                       "password": netntlm_hash(authenticate(NT_V2), protocol.ntlm_challenge)}]
