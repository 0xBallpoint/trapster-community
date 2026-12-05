import os
import ssl

from trapster.libs.ntlm import build_ntlm_type2, extract_ntlm, netntlm_hash, parse_ntlm_type3
from trapster.libs.tls import ensure_self_signed, server_context
from trapster.modules.base import BaseHoneypot, BaseProtocol

# PRELOGIN option tokens / ENCRYPTION values (MS-TDS 2.2.6.5)
PL_VERSION = 0x00
PL_ENCRYPTION = 0x01
PL_INSTOPT = 0x02
PL_THREADID = 0x03
PL_MARS = 0x04
PL_TERMINATOR = 0xFF
ENCRYPT_OFF = 0x00
ENCRYPT_ON = 0x01
ENCRYPT_NOT_SUP = 0x02
ENCRYPT_REQ = 0x03

TDS_PRELOGIN = 0x12
TDS_HEADER_LEN = 8

class MssqlProtocol(BaseProtocol):

    def __init__(self, config=None, tls=None):
        self.protocol_name = "mssql"
        self.config = config or {}
        self.tls_ctx = tls
        self.config.setdefault("version", "2012")
        self.config.setdefault("hostname", "SQL01")

        # major.minor.build of the latest update of each version (production servers are patched)
        self.versions = {
            "2008": "0A001A9E",  # SQL Server 2008 SP4 GDR    10.0.6814
            "2012": "0B001D58",  # SQL Server 2012 SP4 GDR    11.0.7512
            "2014": "0C001931",  # SQL Server 2014 SP3 CU4    12.0.6449
            "2016": "0D001964",  # SQL Server 2016 SP3 GDR    13.0.6500
            "2017": "0E000DF2",  # SQL Server 2017 CU31       14.0.3570
            "2019": "0F00119E",  # SQL Server 2019 CU32       15.0.4510
            "2022": "100010E5",  # SQL Server 2022 CU28       16.0.4325
        }
        self.version = self.versions.get(self.config.get("version", "2012"), self.versions["2012"])
        # Windows release a SQL Server version is usually installed on (NTLM Version field)
        self.os_version = {
            "2008": (6, 1, 7601), "2012": (6, 3, 9600), "2014": (6, 3, 9600), "2016": (10, 0, 14393),
            "2017": (10, 0, 14393), "2019": (10, 0, 17763), "2022": (10, 0, 20348),
        }.get(self.config.get("version", "2012"), (6, 3, 9600))
        self.hostname = self.config.get("hostname", "SQL01")
        self.domain = self.config.get("domain") or "WORKGROUP"  # no dot: standalone server, like RDP
        self.ntlm_challenge = None

        # TLS-in-TDS state (a stock SQL Server always offers TLS for the login packet)
        self.buffer = b""
        self.tls = None
        self.tls_in = None
        self.tls_out = None
        self.tls_state = None      # None | "handshake" | "established"
        self.full_encryption = False

    def connection_made(self, transport):
        self.transport = transport
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)

    def data_received(self, data):
        self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)
        if len(data) < 1:
            self.transport.close()
            return

        if self.tls_state == "established":
            # LOGIN7 (or everything, with full encryption) arrives as raw TLS records
            self.tls_receive(data)
            return

        if self.tls_state == "handshake" and not self.buffer and data[0] in (0x14, 0x15, 0x17):
            # Some clients send their last handshake flight unwrapped, with the LOGIN7 record
            self.tls_handshake(data, wrap=False)
            return

        self.buffer += data
        while len(self.buffer) >= TDS_HEADER_LEN:
            length = int.from_bytes(self.buffer[2:4], "big")
            if length < TDS_HEADER_LEN:
                self.transport.close()
                return
            if len(self.buffer) < length:
                return
            packet, self.buffer = self.buffer[:length], self.buffer[length:]
            self.handle_packet(packet)
            if self.tls_state == "established" and self.buffer:
                pending, self.buffer = self.buffer, b""
                self.tls_receive(pending)
                return

        # Not a TDS packet (e.g. a raw TLS ClientHello without PRELOGIN wrapping)
        if self.buffer and self.buffer[0] not in (0x01, 0x02, 0x03, 0x04, 0x06, 0x07, 0x0E, 0x10, 0x11, 0x12):
            self.transport.close()

    def handle_packet(self, data):
        packet_type = data[0]

        if packet_type == TDS_PRELOGIN:
            if self.tls_state == "handshake":
                self.tls_handshake(data[TDS_HEADER_LEN:])
            else:
                self.pre_login(data)
        elif packet_type == 0x10:  # LOGIN7
            self.login(data)
        elif packet_type == 0x11:  # SSPI (NTLM AUTHENTICATE)
            self.ntlm_authenticate(data)
        else:
            # Unknown packet type
            self.transport.close()

    def client_options(self, data):
        """Options of the client's PRELOGIN, as {token: value}."""
        payload = data[TDS_HEADER_LEN:]
        options = {}
        pos = 0
        while pos + 5 <= len(payload) and payload[pos] != PL_TERMINATOR:
            token = payload[pos]
            offset = int.from_bytes(payload[pos + 1:pos + 3], "big")
            length = int.from_bytes(payload[pos + 3:pos + 5], "big")
            options[token] = payload[offset:offset + length]
            pos += 5
        return options

    def pre_login(self, data):
        options = self.client_options(data)
        client_enc = options[PL_ENCRYPTION][0] if options.get(PL_ENCRYPTION) else None

        # Same negotiation table as a default SQL Server (Force Encryption = No)
        if client_enc == ENCRYPT_NOT_SUP:
            server_enc = ENCRYPT_NOT_SUP
        elif client_enc in (ENCRYPT_ON, ENCRYPT_REQ):
            server_enc = ENCRYPT_ON
        else:
            server_enc = ENCRYPT_OFF

        # VERSION, ENCRYPTION, INSTOPT, THREADID (empty), and MARS (off) when the client sent it
        reply = [
            (PL_VERSION, bytes.fromhex(self.version) + b"\x00\x00"),
            (PL_ENCRYPTION, bytes([server_enc])),
            (PL_INSTOPT, b"\x00"),
            (PL_THREADID, b""),
        ]
        if PL_MARS in options:
            reply.append((PL_MARS, b"\x00"))
        offset = len(reply) * 5 + 1
        table, values = b"", b""
        for token, value in reply:
            table += bytes([token]) + offset.to_bytes(2, "big") + len(value).to_bytes(2, "big")
            offset += len(value)
            values += value
        payload = table + bytes([PL_TERMINATOR]) + values
        self.transport.write(b"\x04\x01" + (len(payload) + TDS_HEADER_LEN).to_bytes(2, "big") + b"\x00\x00\x01\x00" + payload)

        if server_enc != ENCRYPT_NOT_SUP and self.start_tls():
            self.full_encryption = server_enc == ENCRYPT_ON
            self.tls_state = "handshake"

    # --- TLS wrapped in TDS ---------------------------------------------------

    def start_tls(self):
        if self.tls_ctx is None:
            return False
        self.tls_in = ssl.MemoryBIO()
        self.tls_out = ssl.MemoryBIO()
        self.tls = self.tls_ctx.wrap_bio(self.tls_in, self.tls_out, server_side=True)
        return True

    def tls_handshake(self, payload, wrap=True):
        self.tls_in.write(payload)
        try:
            self.tls.do_handshake()
            self.tls_state = "established"
            if not wrap:
                out = self.tls_out.read()
                if out:
                    self.transport.write(out)
                self.tls_receive(b"")
                return
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:
            self.transport.close()
            return

        # During the handshake, TLS records travel inside TDS PRELOGIN packets
        out = self.tls_out.read()
        if out:
            header = bytes([TDS_PRELOGIN, 0x01]) + (len(out) + TDS_HEADER_LEN).to_bytes(2, "big") + b"\x00\x00\x00\x00"
            self.transport.write(header + out)

    def tls_receive(self, data):
        self.tls_in.write(data)
        clear = b""
        try:
            while True:
                chunk = self.tls.read(65536)
                if not chunk:
                    break
                clear += chunk
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:
            self.transport.close()
            return

        if not clear:
            return

        if not self.full_encryption:
            # ENCRYPT_OFF: only the LOGIN7 packet is encrypted, the rest is cleartext
            self.tls_state = None
            self.tls = None

        self.buffer += clear
        while len(self.buffer) >= TDS_HEADER_LEN:
            length = int.from_bytes(self.buffer[2:4], "big")
            if length < TDS_HEADER_LEN or len(self.buffer) < length:
                break
            packet, self.buffer = self.buffer[:length], self.buffer[length:]
            self.handle_packet(packet)

    def send(self, data):
        if self.tls is not None and self.tls_state == "established":
            self.tls.write(data)
            data = self.tls_out.read()
        self.transport.write(data)

    def ntlm_authenticate(self, data):
        try:
            ntlm = extract_ntlm(data)
            if not ntlm:
                raise ValueError("no NTLM message in SSPI packet")
            username, domain = parse_ntlm_type3(ntlm)
            self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra={
                "username": username, "domain": domain, "password": netntlm_hash(ntlm, self.ntlm_challenge)})

            user = f"{domain}\\{username}" if domain else username
            auth_response = self.generate_login_error("Login failed for user '" + user + "'.", 18456)
            self.send(auth_response)
        except Exception:
            # If extraction fails, just log the raw data
            self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)
        finally:
            self.transport.close()

    def login(self, data):
        wait_ntlm3 = False
        try:
            ntlm = extract_ntlm(data)
            if ntlm and len(ntlm) >= 12:
                ntlm_type = int.from_bytes(ntlm[8:12], 'little')
                if ntlm_type == 1:
                    # Kept for the AUTHENTICATE step (NetNTLMv2 hash reconstruction)
                    self.ntlm_challenge = os.urandom(8)
                    type2 = build_ntlm_type2(self.ntlm_challenge, self.hostname, self.domain, self.os_version, ntlm)
                    token = b'\xed' + len(type2).to_bytes(2, 'little') + type2
                    header = b'\x04\x01' + (len(token) + 8).to_bytes(2, 'big') + b'\x00\x35\x01\x00'
                    self.send(header + token)
                    wait_ntlm3 = True
                    return
            credentials = self.extract_credentials(data)
            self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra=credentials)
            auth_response = self.generate_login_error("Login failed for user '" + credentials['username'] + "'.", 18456)
            self.send(auth_response)
        except Exception:
            # If extraction fails, just log the raw data
            self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)
        finally:
            # Always close connection after login attempt
            if not wait_ntlm3:
                self.transport.close()

    def decrypt_mssql_password(self, encrypted):
        # The decryption is done with a simple XOR and nibble swap
        # https://nvd.nist.gov/vuln/detail/CVE-2002-1872
            
        def decrypt_byte(b):
            # XOR byte with A5
            decrypted_byte = b ^ 0xA5
            # Swap nibbles
            return ((decrypted_byte & 0x0F) << 4) | ((decrypted_byte & 0xF0) >> 4)
        
        decrypted_bytes = bytearray(decrypt_byte(b) for b in encrypted)
        return decrypted_bytes.decode('utf-16-le')

    def extract_credentials(self, data):
        username_start = int.from_bytes(data[48:50], byteorder='little')
        username_length = int.from_bytes(data[50:52], byteorder='little')
        username = data[8 + username_start : 8 + username_start + (username_length * 2)].decode('utf-16-le').strip('\x00')

        password_start = int.from_bytes(data[52:54], byteorder='little')
        password_length = int.from_bytes(data[54:56], byteorder='little')
        password_encoded = data[8 + password_start : 8 + password_start + (password_length * 2)]
        password = self.decrypt_mssql_password(password_encoded)

        return {"username": username, "password": password}

    def generate_login_error(self, error_msg="", error_code=18456):
        if not error_msg:
            error_msg = "Login failed due to invalid credentials."
        
        hostname_len = len(self.hostname).to_bytes(1, 'little')
        error_msg_len = len(error_msg).to_bytes(2, 'little')
        error_code_bytes = error_code.to_bytes(4, 'little')
        
        error_token = (
            error_code_bytes
            + b'\x01\x0e'
            + error_msg_len
            + error_msg.encode('utf-16-le')
            + hostname_len
            + self.hostname.encode('utf-16-le')
            + b'\x00\x01\x00\x00\x00'
        )
        
        done_token = b'\xfd\x02' + b'\x00' * 10
        
        error_token_len = len(error_token).to_bytes(2, 'little')
        packet_data = b'\xaa' + error_token_len + error_token + done_token
        
        total_length = (len(packet_data) + 8).to_bytes(2, 'big')
        header = b'\x04\x01' + total_length + b'\x00\x35\x01\x00'
        
        return header + packet_data

class MssqlHoneypot(BaseHoneypot):
    service_name = "mssql"

    def __init__(self, config, logger, bindaddr='0.0.0.0'):
        super().__init__(config, logger, bindaddr)

        # Same certificate name as the one SQL Server creates when none is configured
        paths = ensure_self_signed(
            config.get("key") or "trapster/data/ssl/mssql/key.pem",
            config.get("certificate") or "trapster/data/ssl/mssql/certificate.pem",
            "SSL_Self_Signed_Fallback",
            years=30,
            age_days=(0.1, 30),  # regenerated at every SQL Server service start
            key_size=3072,
            serial_bytes=16,
        )
        # TDS 7.x servers negotiate TLS 1.2 at most (TLS 1.3 needs TDS 8 strict mode)
        tls = server_context(paths[1], paths[0], max_tls12=True) if paths else None

        self.handler = self.factory(MssqlProtocol, config=config, tls=tls)
