from trapster.modules.base import BaseHoneypot, BaseProtocol

# Commands IIS knows (as listed by HELP); "*" marks the unimplemented ones
IIS_COMMANDS = ["ABOR", "ACCT", "ADAT*", "ALLO", "APPE", "AUTH", "CCC", "CDUP", "CWD", "DELE", "ENC*", "EPRT", "EPSV", "FEAT", "HELP", "HOST", "LANG", "LIST", "MDTM", "MIC*", "MKD", "MODE", "NLST", "NOOP", "OPTS", "PASS", "PASV", "PBSZ", "PORT", "PROT", "PWD", "QUIT", "REIN", "REST", "RETR", "RMD", "RNFR", "RNTO", "SITE", "SIZE", "SMNT", "STAT", "STOR", "STOU", "STRU", "SYST", "TYPE", "USER", "XCUP", "XCWD", "XMKD", "XPWD", "XRMD"]

# Unauthenticated replies, captured from real servers.
# Uppercase keys are commands allowed before login, lowercase keys are settings.
REPLIES = {
    "iis": {  # Microsoft IIS 10 FTP service
        "USER": "331 Password required",
        "fail": "530 User cannot log in.",
        "FEAT": "211-Extended features supported:\r\n LANG EN*\r\n UTF8\r\n AUTH TLS;TLS-C;SSL;TLS-P;\r\n"
                " PBSZ\r\n PROT C;P;\r\n CCC\r\n HOST\r\n SIZE\r\n MDTM\r\n REST STREAM\r\n211 END",
        "HELP": "214-The following commands are recognized (* ==>'s unimplemented).\r\n"
                + "".join(f"    {c.rstrip('*')} {'*' if c.endswith('*') else ''}\r\n" for c in IIS_COMMANDS)
                + "214 HELP command successful.",
        "OPTS": {
            "UTF8 ON": "200 OPTS UTF8 command successful - UTF8 encoding now ON.",
            "UTF8 OFF": "200 OPTS UTF8 command successful - UTF8 encoding now OFF.",
            "": "501 Invalid number of parameters.",
            "*": "501 Option not supported.",
        },
        "SYST": "215 Windows_NT",
        "known": {c.rstrip("*") for c in IIS_COMMANDS},  # others get "500 Command not understood."
    },
    "vsftpd": {  # vsftpd 3.x: SYST/NOOP/HELP need a login, unknown commands too
        "USER": "331 Please specify the password.",
        "fail": "530 Login incorrect.",
        "FEAT": "211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End",
        "OPTS": {"UTF8 ON": "200 Always in UTF8 mode.", "*": "501 Option not understood."},
        "max_fails": 3,  # max_login_fails: disconnects after the 3rd failed login
    },
}
NEED_LOGIN = "530 Please login with USER and PASS."

class FtpProtocol(BaseProtocol):

    def __init__(self, config=None):
        self.config = config or {}
        self.config.setdefault('banner', "(vsFTPd 3.0.5)")

        self.protocol_name = "ftp"
        self.replies = REPLIES["iis" if "microsoft" in self.config['banner'].lower() else "vsftpd"]
        self.user = ""
        self.fails = 0

    def connection_made(self, transport) -> None:
        self.transport = transport
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)
        self.transport.write(b'220 ' + bytes(self.config['banner'], "utf-8") + b'\r\n')

    def data_received(self, data):
        self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)

        for line in data.split(b"\n"):
            if self.transport.is_closing():
                return
            cmd, _, arg = line.decode("utf-8", "replace").strip().partition(" ")
            self.handle_command(cmd.upper(), arg)

    def handle_command(self, cmd, arg):
        if not cmd:
            return
        if cmd == "USER":
            self.user = arg
            self.reply(self.replies["USER"])
        elif cmd == "PASS":
            if not self.user:
                self.reply("503 Login with USER first.")
                return
            self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra={"username": self.user, "password": arg})
            self.user = ""
            self.reply(self.replies["fail"])
            self.fails += 1
            if self.fails == self.replies.get("max_fails"):
                self.transport.close()
        elif cmd == "OPTS":
            opts = self.replies["OPTS"]
            self.reply(opts.get(arg.upper(), opts["*"]))
        elif cmd == "QUIT":
            self.reply("221 Goodbye.")
            self.transport.close()
        elif cmd in self.replies:
            # Allowed before login
            self.reply(self.replies[cmd])
        elif "known" in self.replies and cmd not in self.replies["known"]:
            self.reply("500 Command not understood.")
        else:
            self.reply(NEED_LOGIN)

    def reply(self, message):
        self.transport.write(message.encode() + b"\r\n")

class FtpHoneypot(BaseHoneypot):
    """common class to all trapster instance"""
    service_name = "ftp"

    def __init__(self, config, logger, bindaddr="0.0.0.0"):
        super().__init__(config, logger, bindaddr)
        self.handler = self.factory(FtpProtocol, config=config)
