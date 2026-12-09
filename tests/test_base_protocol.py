import pytest

from trapster.modules.base import BaseProtocol

from .base import connect


class Lines(BaseProtocol):
    """Newline-terminated messages."""

    max_message = 16

    def __init__(self):
        self.protocol_name = "test"
        self.messages = []

    def frame(self, buffer):
        if buffer[:1] == b"!":
            raise ValueError("not this protocol")
        end = buffer.find(b"\n")
        return end + 1 if end >= 0 else None

    def message_received(self, message):
        self.messages.append(message)
        if message == b"quit\n":
            self.transport.close()


def test_message_split_across_reads():
    protocol, _ = connect(Lines())
    for byte in b"hello\n":
        protocol.data_received(bytes([byte]))
    assert protocol.messages == [b"hello\n"]


def test_messages_coalesced_in_one_read():
    protocol, _ = connect(Lines())
    protocol.data_received(b"one\ntwo\nthr")
    protocol.data_received(b"ee\n")
    assert protocol.messages == [b"one\n", b"two\n", b"three\n"]


def test_nothing_handled_after_close():
    protocol, transport = connect(Lines())
    protocol.data_received(b"quit\nafter\n")
    assert protocol.messages == [b"quit\n"]
    transport.close.assert_called_once()


@pytest.mark.parametrize("data", [
    b"!",                    # not the protocol
    b"no end of line yet",   # unknown length, buffer over max_message
])
def test_closes(data):
    protocol, transport = connect(Lines())
    protocol.data_received(data)
    transport.close.assert_called_once()
    assert protocol.messages == []


def test_without_frame_data_is_logged_and_closed():
    protocol, transport = connect(BaseProtocol())
    protocol.data_received(b"anything")
    assert protocol.logger.log.call_count == 2  # connection, data
    transport.close.assert_called_once()
