import binascii
import os
import struct

from trapster.modules.base import BaseHoneypot, BaseProtocol

#TODO add SSL support

# Emulates TightVNC 2.x on Windows: VNC authentication + Tight security type,
# and TightVNC's own failure reason.
SEC_VNC_AUTH = 2
SEC_TIGHT = 16
SECURITY_TYPES = [SEC_VNC_AUTH, SEC_TIGHT]
AUTH_FAILED_REASON = b"Authentication failed"
# Tight security: no tunnels, one auth capability (code, vendor, signature)
TIGHT_CAPS = struct.pack(">I", 0) + struct.pack(">I", 1) + struct.pack(">I", SEC_VNC_AUTH) + b"STDV" + b"VNCAUTH_"

class VncProtocol(BaseProtocol):

    # All possible version:
    versions = {
        "RFB_33" : b'RFB 003.003\n',
        "RFB_37" : b'RFB 003.007\n',
        "RFB_38" : b'RFB 003.008\n',
    }

    def __init__(self, config=None):
        self.config = config or {}
        self.config.setdefault("version", "RFB_38")
        self.protocol_name = "vnc"
        self.server_version = self.versions.get(self.config["version"], self.versions["RFB_38"])
        self.minor = int(self.server_version[8:11])
        self.challenge = None
        self.state = None

    def connection_made(self, transport):
        self.transport = transport

        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)

        self.transport.write(self.server_version)
        self.state = 'wait_pversion'

    def data_received(self, data):
        self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)

        handlers = {
            'wait_pversion': self.protocol_version,
            'wait_sectype': self.security_type,
            'wait_tight_auth': self.tight_auth,
            'wait_auth': self.authentication,
        }
        if self.state in handlers:
            handlers[self.state](data)

    def protocol_version(self, data):
        try:
            if not data.startswith(b"RFB 003.") or data[11:] != b"\n":
                raise ValueError
            minor = int(data[8:11])
        except ValueError:
            self.unrecognized_data(data)
            return

        # Negotiate down to the client's version (3.3, 3.7 or 3.8)
        if minor < 3:
            self.unrecognized_data(data)
            return
        self.minor = min(self.minor, 8 if minor >= 8 else 7 if minor == 7 else 3)

        if self.minor == 3:
            # RFB 3.3: the server picks the security type
            self.transport.write(struct.pack(">I", SEC_VNC_AUTH))
            self.send_challenge()
        else:
            self.transport.write(bytes([len(SECURITY_TYPES)] + SECURITY_TYPES))
            self.state = 'wait_sectype'

    def security_type(self, data):
        if data[0] == SEC_VNC_AUTH:
            self.send_challenge()
        elif data[0] == SEC_TIGHT:
            self.transport.write(TIGHT_CAPS)
            self.state = 'wait_tight_auth'
        else:
            # Type not offered (including invalid type 0): the client is dropped
            self.unrecognized_data(data)

    def tight_auth(self, data):
        if data[:4] == struct.pack(">I", SEC_VNC_AUTH):
            self.send_challenge()
        else:
            self.unrecognized_data(data)

    def send_challenge(self):
        self.challenge = binascii.hexlify(os.urandom(16))
        self.transport.write(binascii.unhexlify(self.challenge))
        self.state = 'wait_auth'

    def authentication(self, data):
        # needs to be truncated to 8bytes length (max password length)
        response = binascii.hexlify(data)[:16]
        challenge = self.challenge[:16]


        # https://hashcat.net/forum/thread-8833-post-46908.html
        # Clear password can be retrieved using hashcat (very long)
        # print("./hashcat.bin -m 14000 -a 3  -1 resources/VNC_ascii.hcchr --hex-charset {}:{} '?1?1?1?1?1?1?1?1'".format(
        #    response.decode(),
        #    challenge.decode()
        #    ))
        #
        # VNC_ascii.hcchr (all 95 ascii characters transfomed for VNC) with 00:
        # 8646c626a666e6169656d636b676f60e8e4ece2eae6eee1e9e5e8242c222a262e2129252d232b272f20a8a4aca2aaa6aea1a9a5a0c8c4ccc2cac6cec1c9c840224a4547ab4d4fabc7edabadebe5cdc3c7c3474fcf43a449414e46406043e00

        self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra={
            'username': '', 'password': f'{response.decode()}:{challenge.decode()}',  # hashcat -m 14000
            'response': response.decode(), 'challenge': challenge.decode()})

        result = struct.pack(">I", 1)  # SecurityResult: failed
        if self.minor >= 8:
            # Only RFB 3.8 carries a failure reason
            result += struct.pack(">I", len(AUTH_FAILED_REASON)) + AUTH_FAILED_REASON
        self.transport.write(result)
        self.unrecognized_data(data)

    def unrecognized_data(self, data):
        self.state = None
        self.transport.close()

    def connection_lost(self, exc: Exception | None) -> None:
        self.state = None
        self.transport.close()

class VncHoneypot(BaseHoneypot):
    service_name = "vnc"

    def __init__(self, config, logger, bindaddr="0.0.0.0"):
        super().__init__(config, logger, bindaddr)
        self.handler = self.factory(VncProtocol, config=config)
