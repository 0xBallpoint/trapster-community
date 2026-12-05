import struct

from trapster.libs.ntlm import build_ntlm_type2


def negotiate(flags):
    return b"NTLMSSP\x00" + struct.pack("<II", 1, flags) + bytes(16)


def parse(msg):
    """(flags, target name, version, AV pairs without the timestamp value)"""
    assert msg[:12] == b"NTLMSSP\x00\x02\x00\x00\x00"
    t_len, _, t_off, flags = struct.unpack_from("<HHII", msg, 12)
    i_len, _, i_off = struct.unpack_from("<HHI", msg, 40)
    pairs, pos = [], i_off
    while True:
        av_id, av_len = struct.unpack_from("<HH", msg, pos)
        value = msg[pos + 4:pos + 4 + av_len]
        pairs.append((av_id, len(value) if av_id == 7 else value.decode("utf-16-le")))
        pos += 4 + av_len
        if av_id == 0:
            break
    assert pos == i_off + i_len
    return flags, msg[t_off:t_off + t_len].decode("utf-16-le"), msg[48:56], pairs


def test_workgroup_mssql_matches_capture():
    # SQL Server 2022 on Windows Server 2022, workgroup, probed by nmap ms-sql-ntlm-info
    msg = build_ntlm_type2(bytes(8), "SCP-MSSQL-1", "WORKGROUP", (10, 0, 20348), negotiate(0xB201))
    flags, target, version, pairs = parse(msg)
    assert flags == 0x02828205
    assert target == "SCP-MSSQL-1"
    assert version == bytes.fromhex("0a007c4f0000000f")
    assert pairs == [(2, "SCP-MSSQL-1"), (1, "SCP-MSSQL-1"), (4, "SCP-MSSQL-1"), (3, "SCP-MSSQL-1"), (7, 8), (0, "")]


def test_workgroup_rdp_matches_capture():
    # Windows Server 2022 RDP, workgroup, probed by nmap rdp-ntlm-info
    msg = build_ntlm_type2(bytes(8), "m11854", "", (10, 0, 20348), negotiate(0xE20882B7))
    flags, target, _, pairs = parse(msg)
    assert flags == 0xE28A8235
    assert target == "M11854"
    assert pairs == [(2, "M11854"), (1, "M11854"), (4, "m11854"), (3, "m11854"), (7, 8), (0, "")]


def test_domain_joined():
    msg = build_ntlm_type2(bytes(8), "DC01", "corp.local", (10, 0, 17763), negotiate(0xB201))
    flags, target, _, pairs = parse(msg)
    assert flags & 0x00010000  # TARGET_TYPE_DOMAIN
    assert target == "CORP"
    assert pairs == [(2, "CORP"), (1, "DC01"), (4, "corp.local"), (3, "DC01.corp.local"),
                     (5, "corp.local"), (7, 8), (0, "")]
