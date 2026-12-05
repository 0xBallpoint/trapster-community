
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
