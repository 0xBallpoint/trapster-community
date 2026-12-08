"""
Helpers for building and parsing NTLM messages (LDAP Sicily and SASL/SPNEGO, TDS SSPI, CredSSP).

References:
  [MS-NLMP] NT LAN Manager (NTLM) Authentication Protocol
  [MS-SPNG] Simple and Protected GSS-API Negotiation Mechanism (SPNEGO)
"""

import struct
import time

# ---------------------------------------------------------------------------
# DER length encoding (used by SPNEGO wrapper)
# ---------------------------------------------------------------------------

def der_len(n):
    """Encode an integer as a DER length field."""
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xff])


# ---------------------------------------------------------------------------
# NTLM message helpers
# ---------------------------------------------------------------------------

def extract_ntlm(data):
    """Find and return the raw NTLM message inside SPNEGO-wrapped data or as-is."""
    pos = data.find(b'NTLMSSP\x00')
    return data[pos:] if pos >= 0 else None


# Flags a Windows server always sets in its CHALLENGE, and those it only echoes when the
# client's NEGOTIATE asks for them (captured from Windows Server 2022: RDP and SQL Server)
_ALWAYS = (0x00000001 |   # UNICODE
           0x00000004 |   # REQUEST_TARGET
           0x00000200 |   # NTLM
           0x00800000 |   # TARGET_INFO
           0x02000000)    # VERSION
_ECHOED = (0x00000010 |   # SIGN
           0x00000020 |   # SEAL
           0x00008000 |   # ALWAYS_SIGN
           0x00080000 |   # EXTENDED_SESSIONSECURITY
           0x20000000 |   # 128
           0x40000000 |   # KEY_EXCH
           0x80000000)    # 56
_TARGET_TYPE_DOMAIN = 0x00010000
_TARGET_TYPE_SERVER = 0x00020000
# NEGOTIATE flags of a current Windows client, when the client's own can't be read
_DEFAULT_CLIENT_FLAGS = 0xE2088297


def build_ntlm_type2(challenge, hostname, domain, os_version, negotiate=None):
    """
    NTLM CHALLENGE as a Windows server sends it.

    `domain`: DNS domain when the host is domain-joined ("corp.local"); anything without
    a dot means a workgroup, where Windows puts the computer name in every domain field.
    `os_version`: (major, minor, build) of the Windows version announced in the Version field.
    `negotiate`: the client's NEGOTIATE message, whose flags are partly echoed.

    Layout: header with Version (56 bytes), TargetName, then the AV pairs in Windows' order:
    NbDomain, NbComputer, DnsDomain, DnsComputer, DnsTree (domain only), Timestamp, EOL.
    """
    def av(av_id, value):
        return struct.pack('<HH', av_id, len(value)) + value

    def utf16(text):
        return text.encode('utf-16-le')

    joined = bool(domain) and '.' in domain
    if joined:
        nb_domain, dns_domain, dns_host = domain.split('.')[0].upper(), domain, f"{hostname}.{domain}"
    else:
        nb_domain, dns_domain, dns_host = hostname.upper(), hostname, hostname

    filetime = time.time_ns() // 100 + 116444736000000000  # 100 ns since 1601-01-01
    target_info = (
        av(2, utf16(nb_domain))
        + av(1, utf16(hostname.upper()))
        + av(4, utf16(dns_domain))
        + av(3, utf16(dns_host))
        + (av(5, utf16(dns_domain)) if joined else b'')
        + av(7, struct.pack('<Q', filetime))
        + struct.pack('<HH', 0, 0)
    )
    target = utf16(nb_domain)

    client_flags = _DEFAULT_CLIENT_FLAGS
    if negotiate and len(negotiate) >= 16 and negotiate[8:12] == b'\x01\x00\x00\x00':
        client_flags = struct.unpack_from('<I', negotiate, 12)[0]
    flags = _ALWAYS | (client_flags & _ECHOED) | (_TARGET_TYPE_DOMAIN if joined else _TARGET_TYPE_SERVER)

    major, minor, build = os_version
    version = struct.pack('<BBH3xB', major, minor, build, 0x0F)  # NTLMSSP_REVISION_W2K3

    return (
        b'NTLMSSP\x00'
        + struct.pack('<I', 2)
        + struct.pack('<HHI', len(target), len(target), 56)
        + struct.pack('<I', flags)
        + challenge
        + b'\x00' * 8
        + struct.pack('<HHI', len(target_info), len(target_info), 56 + len(target))
        + version
        + target
        + target_info
    )


def wrap_spnego(ntlm_bytes):
    """
    Wrap a raw NTLM message in a minimal SPNEGO NegTokenResp for SASL responses.

    Structure (DER):
      [1] NegTokenResp
        [0] negState  ENUMERATED  accept-incomplete (1)
        [2] responseToken  OCTET STRING  <ntlm_bytes>
    """
    d = der_len
    octet = b'\x04' + d(len(ntlm_bytes)) + ntlm_bytes
    token = b'\xa2' + d(len(octet)) + octet
    state = b'\xa0\x03\x0a\x01\x01'   # negState = accept-incomplete (ENUMERATED tag 0x0a)
    seq   = b'\x30' + d(len(state + token)) + state + token
    return  b'\xa1' + d(len(seq)) + seq


def parse_ntlm_type3(data):
    """
    Extract (username, domain) from a raw NTLM Type 3 (Authenticate) message.
    Returns ('', '') on any parse error.
    """
    try:
        flags = struct.unpack_from('<I', data, 60)[0]
        enc = 'utf-16-le' if (flags & 0x01) else 'ascii'

        domain_len = struct.unpack_from('<H', data, 28)[0]
        domain_off = struct.unpack_from('<I', data, 32)[0]
        domain = data[domain_off:domain_off + domain_len].decode(enc, errors='replace')

        user_len = struct.unpack_from('<H', data, 36)[0]
        user_off = struct.unpack_from('<I', data, 40)[0]
        username = data[user_off:user_off + user_len].decode(enc, errors='replace')

        return username, domain
    except Exception:
        return '', ''


def ntlm_nt_response_len(data):
    """Length of the NT response of an NTLM Type 3 message, -1 if unparsable (0: anonymous)."""
    try:
        return struct.unpack_from('<H', data, 20)[0]
    except struct.error:
        return -1


def netntlm_hash(data, challenge):
    """
    The crackable hash of an NTLM Type 3 (Authenticate) message answering `challenge`,
    in hashcat's format: NetNTLMv2 (mode 5600) or NetNTLMv1 (mode 5500).
    Returns '' for an anonymous or unparsable message, or without a challenge.
    """
    if not challenge:
        return ''
    try:
        lm_len, _, lm_off = struct.unpack_from('<HHI', data, 12)
        nt_len, _, nt_off = struct.unpack_from('<HHI', data, 20)
    except struct.error:
        return ''
    lm, nt = data[lm_off:lm_off + lm_len], data[nt_off:nt_off + nt_len]
    username, domain = parse_ntlm_type3(data)
    if not username or len(nt) != nt_len:
        return ''
    if nt_len > 24:
        return f"{username}::{domain}:{challenge.hex()}:{nt[:16].hex()}:{nt[16:].hex()}"
    if nt_len == 24:
        return f"{username}::{domain}:{lm.hex()}:{nt.hex()}:{challenge.hex()}"
    return ''
