
import struct

import pytest

from trapster.modules.ldap import LdapProtocol, windows_ber

from .base import connect


def make_protocol(**config):
    return connect(LdapProtocol(config=config))


def test_windows_ber_matches_domain_controller():
    # anonymous bind response, as nmap's signature of a real DC
    assert windows_ber(bytes.fromhex("300c02010161070a010004000400")) == \
        bytes.fromhex("3084000000100201016184000000070a010004000400")


def test_anonymous_bind_and_rootdse_are_identified_as_active_directory():
    protocol, transport = make_protocol(hostname="DC01", domain="corp.local")
    # nmap probes: LDAPv2 anonymous bind, then rootDSE search for (objectClass=*)
    protocol.data_received(bytes.fromhex("300c020101600702010204008000"))
    assert transport.write.call_args.args[0] == bytes.fromhex("3084000000100201016184000000070a010004000400")

    protocol.data_received(bytes.fromhex(
        "30840000002d020107638400000024040 00a01000a0100020100020164010100870b6f626a656374436c617373308400000000".replace(" ", "")))
    entry = transport.write.call_args_list[1].args[0]
    assert entry.startswith(b"0\x84\x00\x00") and b"dsServiceName1\x84\x00\x00\x00" in entry
    assert b"CN=NTDS Settings,CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=local" in entry


@pytest.mark.parametrize("level, value", [
    ("Windows2008Domain", "3"), ("Windows2008R2Domain", "4"), ("Windows2012Domain", "5"),
    ("Windows2012R2Domain", "6"), ("WinThreshold", "7"),
])
def test_functionality_level(level, value):
    protocol, _ = make_protocol(level=level)
    assert protocol.functionality_level == value


def test_ldaps_events_are_named_ldaps():
    from trapster.modules.ldaps import LdapsProtocol
    protocol, _ = connect(LdapsProtocol(config={}))
    assert protocol.logger.log.call_args.args[0] == "ldaps." + protocol.logger.CONNECTION


def search_rootdse(*attributes):
    from .test_events import ber
    request = (ber(0x04, b"") + ber(0x0a, b"\x00") + ber(0x0a, b"\x00") + ber(0x02, b"\x00") + ber(0x02, b"\x00")
               + ber(0x01, b"\x00") + ber(0x87, b"objectClass")
               + ber(0x30, b"".join(ber(0x04, name.encode()) for name in attributes)))
    return ber(0x30, ber(0x02, b"\x02") + ber(0x63, request))


@pytest.mark.parametrize("attributes, expected", [
    ((), True),
    (("*", "+", "namingContexts"), True),  # ldap3's get_info=ALL
    (("FORESTFUNCTIONALITY",), True),
    (("namingContexts",), False),
])
def test_rootdse_attribute_selection(attributes, expected):
    protocol, transport = make_protocol(hostname="DC01", domain="corp.local")
    protocol.data_received(search_rootdse(*attributes))
    entry = transport.write.call_args_list[0].args[0]
    assert (b"forestFunctionality" in entry) == expected
    assert (b"namingContexts" in entry) == ("FORESTFUNCTIONALITY" not in attributes)


def test_rootdse_attribute_order_matches_domain_controller():
    protocol, transport = make_protocol(hostname="DC01", domain="corp.local")
    protocol.data_received(search_rootdse())
    entry = transport.write.call_args_list[0].args[0]
    names = [b"currentTime", b"subschemaSubentry", b"dsServiceName", b"namingContexts", b"defaultNamingContext",
             b"domainControllerFunctionality"]
    positions = [entry.index(b"\x04" + bytes([len(n)]) + n) for n in names]
    assert positions == sorted(positions)


def test_search_entry_and_done_in_one_write():
    # impacket (netexec) decodes one recv(): a separate SearchResultDone shifts every later reply
    from pyasn1.codec.ber import decoder

    from trapster.libs import ldapasn1
    protocol, transport = make_protocol(hostname="DC01", domain="corp.local")
    protocol.data_received(search_rootdse("dnsHostName"))
    assert transport.write.call_count == 1
    data, ops = transport.write.call_args.args[0], []
    while data:
        message, data = decoder.decode(data, asn1Spec=ldapasn1.LDAPMessage())
        ops.append(message["protocolOp"].getName())
    assert ops == ["searchResEntry", "searchResDone"]


def ntlm_type3(username, nt_response):
    """Minimal NTLM Authenticate (unicode): domain CORP, the given user and NT response."""
    domain, user = "CORP".encode("utf-16-le"), username.encode("utf-16-le")
    offset = 64
    fields = b""
    payload = b""
    for value in (b"", nt_response, domain, user, b"", b""):  # LM, NT, domain, user, workstation, session key
        fields += struct.pack("<HHI", len(value), len(value), offset + len(payload))
        payload += value
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + struct.pack("<I", 0x01) + payload


def ntlm_bind(type3):
    from pyasn1.codec.ber import encoder

    from trapster.libs import ldapasn1
    message = ldapasn1.LDAPMessage()
    message["messageID"] = 2
    bind = message["protocolOp"].setComponentByName("bindRequest").getComponent()
    bind["version"] = 3
    bind["name"] = ""
    bind["authentication"]["sicilyResponse"] = type3
    return encoder.encode(message)


def bind_result(transport):
    from pyasn1.codec.ber import decoder

    from trapster.libs import ldapasn1
    message, _ = decoder.decode(transport.write.call_args.args[0], asn1Spec=ldapasn1.LDAPMessage())
    response = message["protocolOp"]["bindResponse"]
    return int(response["resultCode"]), str(response["diagnosticMessage"])


def test_anonymous_ntlm_bind_succeeds():
    # netexec's signing check: an anonymous NTLM bind succeeds when signing isn't required
    protocol, transport = make_protocol(hostname="DC01", domain="corp.local")
    protocol.data_received(ntlm_bind(ntlm_type3("", b"")))
    assert bind_result(transport) == (0, "")


@pytest.mark.parametrize("username", [" ", "administrator", "nobody"])
def test_failed_ntlm_bind_is_logon_failure(username):
    # netexec's channel binding check expects data 52e for a failed NTLM bind
    protocol, transport = make_protocol(hostname="DC01", domain="corp.local")
    protocol.data_received(ntlm_bind(ntlm_type3(username, b"\x01" * 24)))
    code, diagnostic = bind_result(transport)
    assert code == 49 and ", data 52e, " in diagnostic


def test_message_split_across_reads_is_answered_once_complete():
    # a Kerberos bind or a large filter is larger than one TCP segment
    protocol, transport = make_protocol(hostname="DC01", domain="corp.local")
    for byte in search_rootdse("dnsHostName"):
        protocol.data_received(bytes([byte]))
    assert transport.write.call_count == 1
    assert b"DC01.corp.local" in transport.write.call_args.args[0]


def test_messages_in_one_read_are_all_answered():
    protocol, transport = make_protocol(hostname="DC01", domain="corp.local")
    first, second = search_rootdse("dnsHostName"), search_rootdse("defaultNamingContext")
    protocol.data_received(first + second[:5])
    protocol.data_received(second[5:])
    assert transport.write.call_count == 2
    assert b"DC=corp,DC=local" in transport.write.call_args_list[1].args[0]


@pytest.mark.parametrize("data", [b"GET / HTTP/1.1\r\n\r\n", b"\x30\x84\x7f\xff\xff\xff"])
def test_not_ldap_or_too_large_closes(data):
    protocol, transport = make_protocol()
    protocol.data_received(data)
    transport.close.assert_called_once()
    transport.write.assert_not_called()
