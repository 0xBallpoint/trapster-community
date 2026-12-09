from unittest.mock import MagicMock

import pytest

from trapster.modules import telnet
from trapster.modules.telnet import InetutilsTelnetProtocol

from .base import connect

# Byte sequences captured from debian:12 (inetutils telnetd under openbsd-inetd, hostname srv01)
STAGE1 = b"\xff\xfb%\xff\xfb&\xff\xfd\x18\xff\xfd \xff\xfd#\xff\xfd'\xff\xfd$"
STAGE3 = b"\xff\xfb\x03\xff\xfd\x01\xff\xfd\"\xff\xfd\x1f\xff\xfb\x05\xff\xfd!"
BANNER = b"\r\nLinux 6.1.0-57-amd64 (srv01) (pts/0)\r\n\r\nsrv01 login: "


class Loop:
    """call_later recorder: timers run when the test says so"""
    def __init__(self):
        self.timers = []

    def call_later(self, delay, callback):
        timer = MagicMock()
        self.timers.append((delay, callback))
        return timer


@pytest.fixture
def session(monkeypatch):
    loop = Loop()
    monkeypatch.setattr(telnet.asyncio, "get_running_loop", lambda: loop)
    InetutilsTelnetProtocol.ptys.clear()
    protocol, transport = connect(InetutilsTelnetProtocol(config={"hostname": "srv01"}))
    yield protocol, transport, loop
    protocol.connection_lost(None)


def sent(transport):
    data = b"".join(c.args[0] for c in transport.write.call_args_list)
    transport.write.reset_mock()
    return data


def refuse(data):
    """A client answering WONT/DONT to everything (python telnetlib, most bots)"""
    out, i = b"", 0
    while i < len(data) - 2:
        if data[i] == 0xFF and data[i + 1] in (0xFD, 0xFB):
            out += bytes([0xFF, 0xFC if data[i + 1] == 0xFD else 0xFE, data[i + 2]])
            i += 3
        else:
            i += 1
    return out


def test_silent_client_gets_only_the_first_options(session):
    protocol, transport, _ = session
    assert sent(transport) == STAGE1
    protocol.data_received(b"root\r\n")  # credentials before negotiating are ignored
    assert sent(transport) == b""


def test_refusing_client(session):
    protocol, transport, _ = session
    protocol.data_received(refuse(sent(transport)))
    assert sent(transport) == STAGE3
    protocol.data_received(refuse(STAGE3))
    assert sent(transport) == b"\xff\xfb\x01\xff\xfd\x06\xff\xfd\x00" + BANNER
    protocol.data_received(refuse(b"\xff\xfb\x01\xff\xfd\x06\xff\xfd\x00"))
    assert sent(transport) == b"\xff\xfb\x03\xff\xfb\x01"
    protocol.data_received(b"test\r\n")
    assert sent(transport) == b"Password: "  # echo refused: not even the newline


def test_linux_telnet_client(session):
    # the system telnet client (linemode), captured through a proxy
    protocol, transport, _ = session
    sent(transport)
    protocol.data_received(b"\xff\xfd%\xff\xfd&\xff\xfa&\x01\xff\xf0\xff\xfb\x18\xff\xfb \xff\xfb#\xff\xfb'\xff\xfc$")
    assert sent(transport) == b"\xff\xfa \x01\xff\xf0\xff\xfa#\x01\xff\xf0\xff\xfa'\x01\xff\xf0\xff\xfa\x18\x01\xff\xf0"
    protocol.data_received(b"\xff\xfa \x0038400,38400\xff\xf0\xff\xfa#\x00alpha:0\xff\xf0"
                           b"\xff\xfa'\x00\x00DISPLAY\x01alpha:0\xff\xf0\xff\xfa\x18\x00TMUX-256COLOR\xff\xf0")
    assert sent(transport) == STAGE3
    protocol.data_received(
        b'\xff\xfd\x03\xff\xfc\x01\xff\xfb"\xff\xfa"\x03\x01\x00\x00\x03b\x03\x04\x02\x0f\x05\x00\x00\x07b\x1c'
        b'\x08\x02\x04\tB\x1a\n\x02\x7f\x0b\x02\x15\x0c\x02\x17\r\x02\x12\x0e\x02\x16\x0f\x02\x11\x10\x02\x13'
        b'\x11\x00\x00\x12\x00\x00\xff\xf0\xff\xfb\x1f\xff\xfa\x1f\x00\x00\x00\x00\xff\xf0\xff\xfd\x05\xff\xfb!')
    assert sent(transport) == (
        b'\xff\xfa"\x01\x03\xff\xf0\x00\xff\xfa!\x03\xff\xf0\x00\xff\xfb\x01\xff\xfd\x00\xff\xfe"'
        b'\xff\xfa"\x03\x03\xe2\x03\x04\x82\x0f\x07\xe2\x1c\x08\x82\x04\t\xc2\x1a\n\x82\x7f\x0b\x82\x15'
        b'\x0c\x82\x17\r\x82\x12\x0e\x82\x16\x0f\x82\x11\x10\x82\x13\xff\xf0' + BANNER)
    protocol.data_received(b'\xff\xfa"\x01\x07\xff\xf0\xff\xfd\x01\xff\xfb\x00\xff\xfc"')
    protocol.data_received(b"test\r")
    assert sent(transport) == b"test\r\nPassword: "


def login(protocol, transport):
    protocol.data_received(refuse(sent(transport)))
    protocol.data_received(refuse(STAGE3))
    sent(transport)


def test_failed_logins_then_disconnect(session):
    protocol, transport, loop = session
    login(protocol, transport)
    for _ in range(1, 6):
        protocol.data_received(b"root\r\n")
        protocol.data_received(b"toor\r\n")
        delay, callback = loop.timers[-1]
        assert 1.5 <= delay <= 4.5  # pam_faildelay 3 s, +/- 50%
        callback()
    out = sent(transport)
    assert out.endswith(b"\r\nLogin incorrect\r\nMaximum number of tries exceeded (5)\r\n")
    assert out.count(b"\r\nLogin incorrect\r\nsrv01 login: ") == 4
    transport.close.assert_called_once()
    logins = [c.kwargs["extra"] for c in protocol.logger.log.call_args_list if c.args[0] == "telnet." + protocol.logger.LOGIN]
    assert logins == [{"username": "root", "password": "toor"}] * 5


def data_events(protocol):
    return [c.kwargs["data"] for c in protocol.logger.log.call_args_list if c.args[0] == "telnet." + protocol.logger.DATA]


def test_one_data_event_per_line(session):
    # a client in character mode sends a packet per key: one telnet.data per line, not per key
    protocol, transport, loop = session
    login(protocol, transport)
    for key in b"root\r\x00toor\r\x00":
        protocol.data_received(bytes([key]))
    events = data_events(protocol)
    assert len(events) == 2
    assert events[0].endswith(b"root\r") and events[1] == b"\x00toor\r"

    protocol.data_received(b"ad")
    protocol.data_received(b"min")
    protocol.connection_lost(None)
    assert data_events(protocol)[2:] == [b"\x00admin"]


def test_data_event_size_is_bounded(session):
    protocol, transport, loop = session
    login(protocol, transport)
    for _ in range(3 * protocol.DATA_LOG_MAX // 1024):
        protocol.data_received(b"A" * 1024)
    events = data_events(protocol)
    assert len(events) == 3 and all(len(e) <= protocol.DATA_LOG_MAX + 1024 for e in events)


def test_empty_lines_while_waiting_are_not_one_event_each(session):
    # during the failure delay, Enter does nothing: no telnet.data per line either
    protocol, transport, loop = session
    login(protocol, transport)
    protocol.data_received(b"root\r\n")
    protocol.data_received(b"toor\r\n")
    for _ in range(1000):
        protocol.data_received(b"\r\n")
    assert len(data_events(protocol)) == 2


def test_login_timeout(session):
    protocol, transport, loop = session
    login(protocol, transport)
    delay, callback = loop.timers[0]
    assert delay == 60
    callback()
    assert sent(transport) == b"\r\nLogin timed out after 60 seconds.\r\n"
    transport.close.assert_called_once()


def test_backspace_is_echoed_and_kept_out_of_the_username(session):
    protocol, transport, loop = session
    login(protocol, transport)  # WILL ECHO left unanswered: the user name is echoed
    protocol.data_received(b"rooo\x7ft\r\x00")
    assert sent(transport) == b"rooo\x08 \x08t\r\nPassword: "
    assert protocol.username == b"root"


@pytest.mark.parametrize("packets", [
    [b"root\r\nsecret\r\n"],                      # a whole login in one packet (bots)
    [b"root\r\x00secret\r\x00"],                  # CR NUL line endings
    [b"root\r", b"\nsecret\r", b"\n"],            # CR and LF in separate packets
    [b"r", b"o", b"o", b"t", b"\r", b"secret\n"],  # one key at a time
])
def test_generic_telnet_line_endings(packets):
    protocol, transport = connect(telnet.TelnetProtocol(config={}))
    for packet in packets:
        protocol.data_received(packet)
    logins = [c for c in protocol.logger.log.call_args_list if c.args[0] == "telnet." + protocol.logger.LOGIN]
    assert len(logins) == 1 and logins[0].kwargs["extra"] == {"username": "root", "password": "secret"}


def generic_logins(protocol):
    return [c.kwargs["extra"] for c in protocol.logger.log.call_args_list if c.args[0] == "telnet." + protocol.logger.LOGIN]


@pytest.mark.parametrize("packets", [
    [b"\xff\xfd\x01\xff\xfb\x18root\r\nsecret\r\n"],                      # option replies with the login (bots)
    [b"ro", b"\xff\xfa\x1f\x00\x50\x00\x18\xff\xf0", b"ot\r\nsecret\r\n"],  # a window resize mid-line
    [b"root\r\nsec\xff", b"\xfd\x01ret\r\n"],                              # a command split across reads
])
def test_generic_telnet_commands_mixed_with_text(packets):
    protocol, transport = connect(telnet.TelnetProtocol(config={}))
    for packet in packets:
        protocol.data_received(packet)
    assert generic_logins(protocol) == [{"username": "root", "password": "secret"}]


def test_line_ending_split_across_reads(session):
    protocol, transport, _ = session
    login(protocol, transport)
    for packet in (b"root\r", b"\n", b"toor\r", b"\n"):
        protocol.data_received(packet)
    assert generic_logins(protocol) == [{"username": "root", "password": "toor"}]


def test_unterminated_subnegotiation_is_bounded(session):
    protocol, transport, _ = session
    protocol.data_received(b"\xff\xfa\x18")
    while not transport.is_closing():
        assert len(protocol.buffer) <= protocol.max_message
        protocol.data_received(b"A" * 1024)
