import pytest

from trapster.modules.base import FramedProtocol

from .base import connect


class Lines(FramedProtocol):
    """Newline-terminated messages, or a 1-byte length when the first byte is '#'."""

    max_message = 16

    def __init__(self):
        self.protocol_name = "test"
        self.messages = []

    def frame(self, buffer):
        if buffer[:1] == b"!":
            raise ValueError("not this protocol")
        if buffer[:1] == b"#":
            return 2 + buffer[1] if len(buffer) >= 2 else None
        end = buffer.find(b"\n")
        return end + 1 if end >= 0 else None

    def message_received(self, message):
        self.messages.append(message)
        if message == b"quit\n":
            self.transport.close()


def make():
    protocol, transport = connect(Lines())
    transport.close.side_effect = lambda: setattr(transport.is_closing, "return_value", True)
    return protocol, transport


def test_message_split_across_reads():
    protocol, _ = make()
    for byte in b"hello\n":
        protocol.data_received(bytes([byte]))
    assert protocol.messages == [b"hello\n"]


def test_messages_coalesced_in_one_read():
    protocol, _ = make()
    protocol.data_received(b"one\ntwo\nthr")
    protocol.data_received(b"ee\n")
    assert protocol.messages == [b"one\n", b"two\n", b"three\n"]


def test_nothing_handled_after_close():
    protocol, transport = make()
    protocol.data_received(b"quit\nafter\n")
    assert protocol.messages == [b"quit\n"]
    transport.close.assert_called_once()


@pytest.mark.parametrize("data", [
    b"!",                   # not the protocol
    b"#\xff",               # declared length over max_message: closed at once
    b"no end of line yet",  # unknown length, buffer over max_message
])
def test_closes(data):
    protocol, transport = make()
    protocol.data_received(data)
    transport.close.assert_called_once()
    assert protocol.messages == []


def test_each_read_logged_unless_disabled():
    protocol, _ = make()
    protocol.data_received(b"a\n")
    assert protocol.logger.log.call_count == 2  # connection, data
    protocol, _ = make()
    protocol.log_reads = False
    protocol.data_received(b"a\n")
    assert protocol.logger.log.call_count == 1
