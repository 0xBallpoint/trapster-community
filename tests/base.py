import asyncio
import contextlib
import socket
from unittest.mock import MagicMock

from trapster.logger import JsonLogger
from trapster.logger.base import BaseLogger


def connect(protocol, peer=None):
    """Open a connection on `protocol` with a mocked logger and transport: (protocol, transport)."""
    protocol.logger = MagicMock(JsonLogger('trapster-1'))
    transport = MagicMock()
    transport.is_closing.return_value = False
    transport.close.side_effect = lambda: setattr(transport.is_closing, "return_value", True)
    if peer:
        transport.get_extra_info.return_value = peer
    protocol.connection_made(transport)
    return protocol, transport


class BaseServerTest:
    def __init__(self, server_class, service_config, logger, bindaddr='127.0.0.1'):
        self.server_class = server_class
        self.service_config = service_config
        self.logger = logger
        self.bindaddr = bindaddr
        self.server_task = None
        self.server = None

    async def start_server(self):
        self.server = self.server_class(self.service_config, self.logger, bindaddr=self.bindaddr)
        self.server_task = asyncio.create_task(self.server.start())
        await asyncio.sleep(1)  # Give the server time to start

    async def stop_server(self):
        if self.server:
            await self.server.stop()
        if self.server_task:
            self.server_task.cancel()
            await self.server_task

    async def run_test(self):
        raise NotImplementedError("This method should be implemented by subclasses")

HOST = "127.0.0.1"


class RecordingLogger(BaseLogger):
    """A real logger that keeps its events (after the whitelist check) instead of printing them."""

    def __init__(self, whitelist_ips=()):
        super().__init__("trapster-test")
        self.whitelist_ips = list(whitelist_ips)
        self.events = []

    def log(self, logtype, transport, data='', extra=None):
        event = self.parse_log(logtype, transport, data, extra)
        if event:
            self.events.append(event)
        return event

    def logtypes(self):
        return [event["logtype"] for event in self.events]

    def logins(self):
        return [event["extra"] for event in self.events if event["logtype"].endswith(".login")]


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


@contextlib.asynccontextmanager
async def serve(honeypot_class, config, logger, udp=False, prepare=None):
    """Run honeypot_class on a free port of 127.0.0.1: yields (honeypot, port)."""
    port = free_port(socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    honeypot = honeypot_class({**config, "port": port}, logger, bindaddr=HOST)
    if prepare:
        prepare(honeypot)
    await honeypot.start()
    try:
        if not udp:
            for _ in range(200):
                try:
                    _, writer = await asyncio.open_connection(HOST, port)
                    writer.close()
                    break
                except OSError:
                    await asyncio.sleep(0.05)
        await asyncio.sleep(0.1)
        logger.events.clear()  # drop the readiness probe
        yield honeypot, port
    finally:
        await honeypot.stop()


async def read_for(reader, seconds):
    """Whatever the server sends within `seconds`."""
    data = b""
    deadline = asyncio.get_running_loop().time() + seconds
    while (remaining := deadline - asyncio.get_running_loop().time()) > 0:
        try:
            chunk = await asyncio.wait_for(reader.read(65536), remaining)
        except TimeoutError:
            break
        if not chunk:
            break
        data += chunk
    return data


async def converse(port, payloads=(), wait=0.3, greeting_wait=None):
    """Connect, read the greeting, then send each payload and read its reply: the replies, greeting first."""
    reader, writer = await asyncio.open_connection(HOST, port)
    replies = []
    try:
        replies.append(await read_for(reader, greeting_wait or wait))
        for payload in payloads:
            writer.write(payload)
            await writer.drain()
            replies.append(await read_for(reader, wait))
    except OSError:
        pass
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
    return replies


async def send_udp(port, *packets):
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        asyncio.DatagramProtocol, remote_addr=(HOST, port))
    try:
        for packet in packets:
            transport.sendto(packet)
        await asyncio.sleep(0.3)
    finally:
        transport.close()
