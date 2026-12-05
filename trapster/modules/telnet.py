import asyncio

from trapster.modules.base import BaseHoneypot, BaseProtocol, pam_fail_delay

# Telnet command definitions
IAC  = b'\xff'  # Interpret as Command
WILL = b'\xfb'
WONT = b'\xfc'
DO   = b'\xfd'
DONT = b'\xfe'
SE   = b'\xf0'  # End of subnegotiation parameters
NOP  = b'\xf1'  # No operation
DM   = b'\xf2'  # Data mark
BRK  = b'\xf3'  # Break
IP   = b'\xf4'  # Interrupt process
AO   = b'\xf5'  # Abort output
AYT  = b'\xf6'  # Are you there
EC   = b'\xf7'  # Erase character
EL   = b'\xf8'  # Erase line
GA   = b'\xf9'  # Go ahead
SB   = b'\xfa'  # Subnegotiation of the indicated option follows

class TelnetProtocol(BaseProtocol):
    """
    Telnet Honeypot server based on https://www.rfc-editor.org/rfc/rfc854
    Banners sourced from nmap service fingerprint database (nmap-service-probes).
    Entries marked [nmap] use exact byte sequences from the database.
    Entries marked [approx] use realistic approximations for services not in the database.
    """

    # greeting: bytes sent on connect ({hostname} is substituted at connection time)
    # failure:  response after wrong credentials (login/password modes only)
    # mode:     "login"    - collect username then password
    #           "password" - collect password only (no username prompt)
    #           "menu"     - display banner and close (no credential capture)
    versions = {

        # [nmap] Backwards compatibility key — D-Link DSL router telnetd
        "D-Link DSL router": {
            "greeting": b"\xff\xfd\x01\xff\xfd\x21\xff\xfb\x01\xff\xfb\x03\r\nlogin: ",
            "failure":  b"\r\nLogin incorrect.\r\n",
            "mode":     "login",
        },
        "D-Link DSL router telnetd": {
            "greeting": b"\xff\xfd\x01\xff\xfd\x21\xff\xfb\x01\xff\xfb\x03\r\nlogin: ",
            "failure":  b"\r\nLogin incorrect.\r\n",
            "mode":     "login",
        },
        "Cisco router telnetd / IOS": {
            "greeting": (
                b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18\xff\xfd\x1f"
                b"\r\n\r\nUser Access Verification\r\n\r\nUsername: "
            ),
            "failure":  b"\r\n% Login invalid\r\n\r\n",
            "mode":     "login",
        },
        "HP JetDirect printer telnetd": {
            "greeting": b"\xff\xfc\x01\r\nHP JetDirect\r\n\r\nPassword:",
            "failure":  b"\r\nAccess denied.\r\n",
            "mode":     "password",
        },
        "IBM switch telnetd": {
            "greeting": (
                b"\x1b[1;1H\x1b[2J\x1b[8;38H\x1b[1;1H"
                b"\x1b[2;1H(C) Copyright IBM Corp. 1999\x1b[3;1HAll Rights Reserved.\r\n\r\nLogin: "
            ),
            "failure":  b"\r\nLogin incorrect.\r\n",
            "mode":     "login",
        },
        "Netgear FSM router/switch telnetd": {
            "greeting": b"\xff\xfb\x01\xff\xfb\x03\r\n(FSM7328S) \r\nUser:",
            "failure":  b"\r\nLogin incorrect.\r\n",
            "mode":     "login",
        },
        "Netgear broadband router telnetd": {
            "greeting": b"\xff\xfb\x03\xff\xfb\x01\r\nPassword: ",
            "failure":  b"\r\nLogin failed.\r\n",
            "mode":     "password",
        },
        "Siemens router telnetd": {
            "greeting": b"\r\nSiemens 3640 T1E1 [COMBO] Router (RS-130) v5.2.0 Ready\r\n\xff\xfb\x01\xff\xfb\x03\xff\xfd\x01\xff\xfe\x01Username: ",
            "failure":  b"\r\nAccess denied.\r\n",
            "mode":     "login",
        },
        "Hikvision DVR": {
            "greeting": (
                b"\r\n******************************************************************************\r\n"
                b"* Copyright (c) 2023 Hikvision Digital Technology Co., Ltd.                  *\r\n"
                b"* Without the owner's prior written consent,                                 *\r\n"
                b"* no decompiling or reverse-engineering shall be allowed.                    *\r\n"
                b"******************************************************************************\r\n"
                b"\r\nLogin: "
            ),
            "failure":  b"\r\nLogin failed.\r\n",
            "mode":     "login",
        }
    }

    def __init__(self, config=None):
        self.config = config or {}
        self.config.setdefault('version', 'Cisco router telnetd / IOS')
        self.config.setdefault('hostname', 'router')
        self.protocol_name = "telnet"
        self.username = b''
        self.password = b''
        self.state = 'USERNAME'
        self.after_cr = False

    def connection_made(self, transport):
        self.transport = transport
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)

        version_key = self.config.get('version', 'Cisco router telnetd / IOS')
        self._version = self.versions.get(version_key, self.versions['Cisco router telnetd / IOS'])

        hostname = self.config.get('hostname', 'router').encode()
        greeting = self._version["greeting"].replace(b"{hostname}", hostname)
        self.transport.write(greeting)

        mode = self._version.get("mode", "login")
        if mode == "password":
            self.state = 'PASSWORD'
        elif mode == "menu":
            self.state = 'MENU'

    def data_received(self, data):

        if IAC in data:
            self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)
            self.handle_telnet_command(data)
        else:
            self.handle_user_input(data)

    def handle_telnet_command(self, data):
        # Handle incoming Telnet commands here
        i = 0
        while i < len(data):
            if data[i] == IAC[0]:
                i += 1
                if i < len(data) and data[i] in [WILL[0], WONT[0], DO[0], DONT[0]]:
                    option = data[i]
                    i += 1
                    if i < len(data):
                        option_code = data[i]
                        # For simplicity, we'll just respond with DONT for DO and WONT for WILL
                        if option == DO[0]:
                            self.transport.write(IAC + DONT + bytes([option_code]))
                        elif option == WILL[0]:
                            self.transport.write(IAC + WONT + bytes([option_code]))
                        i += 1
                else:
                    # Handle other Telnet commands like SE, NOP, etc.
                    i += 1
            else:
                i += 1

    def handle_user_input(self, data):
        if self.state == 'MENU':
            self.transport.close()
            return

        if data == b"\x7f":  # DEL character
            self.erase_character()

        # The "\n" or "\0" closing a "\r" sent in an earlier packet
        if self.after_cr and data[:1] in (b'\n', b'\x00'):
            data = data[1:]
        self.after_cr = False

        # Clients send one key at a time (character mode) or a whole line at
        # once (line mode, bots): keep the text before each line ending.
        while data:
            ends = [i for i in (data.find(b'\r'), data.find(b'\n')) if i != -1]
            end = min(ends) if ends else len(data)
            text, data = data[:end], data[end:]

            if self.state == 'USERNAME':
                self.username += text
                self.transport.write(text)
            elif self.state == 'PASSWORD':
                self.password += text

            if not ends:
                return
            # "\r\n" and "\r\0" are one line ending
            self.after_cr = data == b'\r'
            data = data[2:] if data[:2] in (b'\r\n', b'\r\x00') else data[1:]

            if self.state == 'USERNAME':
                self.transport.write(b"\r\nPassword: ")
                self.state = 'PASSWORD'
            elif self.state == 'PASSWORD':
                self.authenticate()
                return

    def erase_character(self):
        # Intentionally not removing data from self.username or self.password, to keep informations
        # Send backspace to client
        self.transport.write(b'\b \b')

    def authenticate(self):
        username = self.username.decode('utf-8', errors='replace')
        password = self.password.decode('utf-8', errors='replace')
        self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra={"username": username, "password": password})
        self.transport.write(self._version["failure"])
        self.transport.close()

class InetutilsTelnetProtocol(BaseProtocol):
    """
    GNU inetutils telnetd + login, as installed by Debian 12's "telnetd" package.
    Captured from debian:12 with openbsd-inetd: the server negotiates in stages and waits for
    every answer before the next one, so a client that never answers never gets a prompt.
    """
    # option numbers
    BINARY, ECHO, SGA, STATUS, TM, TTYPE, NAWS, TSPEED, LFLOW, LINEMODE, XDISPLOC, AUTH, ENCRYPT, \
        OLD_ENVIRON, NEW_ENVIRON = 0, 1, 3, 5, 6, 24, 31, 32, 33, 34, 35, 37, 38, 36, 39
    STAGE1 = [(WILL, AUTH), (WILL, ENCRYPT), (DO, TTYPE), (DO, TSPEED), (DO, XDISPLOC), (DO, NEW_ENVIRON),
              (DO, OLD_ENVIRON)]
    SB_SEND = [TSPEED, XDISPLOC, NEW_ENVIRON, TTYPE]  # requested in this order, if the client agreed
    STAGE3 = [(WILL, SGA), (DO, ECHO), (DO, LINEMODE), (DO, NAWS), (WILL, STATUS), (DO, LFLOW)]
    KERNEL = "6.1.0-57-amd64"  # Debian 12's current kernel package
    FAIL_DELAY = 3.0           # pam_faildelay in Debian's /etc/pam.d/login
    MAX_TRIES = 5
    LOGIN_TIMEOUT = 60
    DATA_LOG_MAX = 65536       # bytes kept before a telnet.data event is written anyway
    ptys = set()               # pts numbers in use, like a real host's

    def __init__(self, config=None):
        self.config = config or {}
        self.protocol_name = "telnet"

    def connection_made(self, transport):
        self.transport = transport
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)
        self.hostname = (self.config.get("hostname") or "debian").encode()
        self.buffer = b""
        self.received = b""                       # client bytes not logged yet
        self.answers = {}                         # (our verb, option) -> client agreed
        self.pending = set(self.STAGE1)
        self.pending_sb = set()
        self.slc = None                           # client's LINEMODE SLC triplets
        self.state = "negotiate"
        self.line = b""
        self.username = b""
        self.tries = 0
        self.tm_answered = False
        self.timer = None
        self.pty = None
        self.send_options(self.STAGE1)

    def connection_lost(self, exc):
        self.log_received()
        if self.timer:
            self.timer.cancel()
        self.ptys.discard(self.pty)

    def log_received(self):
        # one telnet.data per line rather than per packet: a client in character mode sends a packet per key
        if self.received:
            self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=self.received)
            self.received = b""

    def send_options(self, options):
        self.transport.write(b"".join(IAC + verb + bytes([option]) for verb, option in options))

    def data_received(self, data):
        self.received += data
        if len(self.received) >= self.DATA_LOG_MAX:
            self.log_received()
        self.buffer += data
        text = b""
        while self.buffer:
            if self.buffer[0] != IAC[0]:
                end = self.buffer.find(IAC)
                end = len(self.buffer) if end < 0 else end
                text, self.buffer = text + self.buffer[:end], self.buffer[end:]
                continue
            if len(self.buffer) < 2:
                break
            command = self.buffer[1:2]
            if command == IAC:                    # escaped 0xFF
                text, self.buffer = text + IAC, self.buffer[2:]
            elif command in (WILL, WONT, DO, DONT):
                if len(self.buffer) < 3:
                    break
                self.on_option(command, self.buffer[2])
                self.buffer = self.buffer[3:]
            elif command == SB:
                end = self.buffer.find(IAC + SE)
                if end < 0:
                    break
                self.on_subnegotiation(self.buffer[2:end])
                self.buffer = self.buffer[end + 2:]
            else:
                self.buffer = self.buffer[2:]
        if text and self.state in ("username", "password"):
            self.on_text(text)

    def on_option(self, command, option):
        ours = {WILL: DO, WONT: DO, DO: WILL, DONT: WILL}[command]  # what we asked for
        if (ours, option) not in self.answers:
            self.answers[(ours, option)] = command in (WILL, DO)
        if self.state == "negotiate":
            self.pending.discard((ours, option))
            if not self.pending:
                requested = [o for o in self.SB_SEND if self.answers.get((DO, o))]
                self.transport.write(b"".join(IAC + SB + bytes([o, 1]) + IAC + SE for o in requested))
                self.pending_sb = set(requested)
                self.state = "subnegotiate"
                if not requested:
                    self.stage3()
        elif self.state == "stage3":
            self.pending.discard((ours, option))
            if not self.pending:
                self.login_prompt()
        elif (ours, option) == (DO, self.TM) and not self.tm_answered:
            # answer to the DO TIMING-MARK sent with the prompt
            self.tm_answered = True
            if command == WILL:
                self.transport.write(IAC + WONT + bytes([self.SGA]))
            else:
                self.transport.write(IAC + WILL + bytes([self.SGA]) + IAC + WILL + bytes([self.ECHO]))

    def on_subnegotiation(self, payload):
        if not payload:
            return
        if payload[0] == self.LINEMODE and payload[1:2] == b"\x03":
            self.slc = payload[2:]
        if self.state == "subnegotiate" and payload[1:2] == b"\x00":
            if payload[0] == self.TTYPE:
                self.logger.log(self.protocol_name + "." + self.logger.QUERY, self.transport,
                                extra={"terminal": payload[2:].decode(errors="replace")})
            self.pending_sb.discard(payload[0])
            if not self.pending_sb:
                self.stage3()

    def stage3(self):
        self.state = "stage3"
        self.pending = set(self.STAGE3)
        self.send_options(self.STAGE3)

    def login_prompt(self):
        linemode = self.answers.get((DO, self.LINEMODE))
        out = b""
        if linemode:
            out += IAC + SB + bytes([self.LINEMODE, 1, 3]) + IAC + SE + b"\x00"
        if self.answers.get((DO, self.LFLOW)):
            out += IAC + SB + bytes([self.LFLOW, 3]) + IAC + SE + b"\x00"
        if self.answers.get((DO, self.ECHO)):
            out += IAC + DONT + bytes([self.ECHO])
        out += IAC + WILL + bytes([self.ECHO])
        if not linemode:
            out += IAC + DO + bytes([self.TM])
        out += IAC + DO + bytes([self.BINARY])
        if linemode:
            out += IAC + DONT + bytes([self.LINEMODE])
            if self.slc:
                # acknowledge every function the client supports
                triplets = [self.slc[i:i + 3] for i in range(0, len(self.slc) - 2, 3)]
                acked = b"".join(bytes([f, flags | 0x80, v]) for f, flags, v in triplets if flags & 3)
                out += IAC + SB + bytes([self.LINEMODE, 3]) + acked + IAC + SE
        self.pty = min(set(range(len(self.ptys) + 1)) - self.ptys)
        self.ptys.add(self.pty)
        out += b"\r\nLinux %s (%s) (pts/%d)\r\n\r\n" % (self.KERNEL.encode(), self.hostname, self.pty)
        self.transport.write(out + self.hostname + b" login: ")
        self.state = "username"
        self.timer = asyncio.get_running_loop().call_later(self.LOGIN_TIMEOUT, self.timeout)

    def timeout(self):
        self.transport.write(b"\r\nLogin timed out after %d seconds.\r\n" % self.LOGIN_TIMEOUT)
        self.transport.close()

    def on_text(self, text):
        i = 0
        while i < len(text):
            c = text[i:i + 1]
            i += 1
            if c in (b"\r", b"\n"):
                if c == b"\r" and text[i:i + 1] in (b"\n", b"\x00"):
                    i += 1
                self.enter()
                if self.state == "closed":
                    return
            elif c in (b"\x7f", b"\x08"):
                if self.line:
                    self.line = self.line[:-1]
                    if self.echoing():
                        self.transport.write(b"\x08 \x08")
            else:
                self.line += c
                if self.echoing():
                    self.transport.write(c)

    def echoing(self):
        # the server echoes the user name (login turns echo off for the password), unless the client refused
        # (captured: a client refusing ECHO gets no echo for its first attempt only)
        return self.state == "username" and (self.tries > 0 or self.answers.get((WILL, self.ECHO)) is not False)

    def enter(self):
        if self.state in ("username", "password"):
            self.log_received()
        if self.state == "password" or self.echoing():
            self.transport.write(b"\r\n")
        line, self.line = self.line, b""
        if self.state == "username":
            self.username = line
            self.transport.write(b"Password: ")
            self.state = "password"
        elif self.state == "password":
            self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport,
                            extra={"username": self.username.decode("utf-8", errors="replace"),
                                   "password": line.decode("utf-8", errors="replace")})
            self.tries += 1
            self.state = "waiting"
            asyncio.get_running_loop().call_later(pam_fail_delay(self.FAIL_DELAY), self.login_incorrect)

    def login_incorrect(self):
        if self.transport.is_closing():
            return
        self.transport.write(b"\r\nLogin incorrect\r\n")
        if self.tries >= self.MAX_TRIES:
            self.transport.write(b"Maximum number of tries exceeded (%d)\r\n" % self.MAX_TRIES)
            self.state = "closed"
            self.transport.close()
            return
        self.transport.write(self.hostname + b" login: ")
        self.state = "username"


class TelnetHoneypot(BaseHoneypot):
    service_name = "telnet"

    def __init__(self, config, logger, bindaddr="0.0.0.0"):
        super().__init__(config, logger, bindaddr)
        protocol = InetutilsTelnetProtocol if config.get("version") == "Debian 12 telnetd" else TelnetProtocol
        self.handler = self.factory(protocol, config=config)
