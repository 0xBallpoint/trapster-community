import asyncio
import struct
from unittest.mock import MagicMock

import pytest

from trapster.logger import JsonLogger
from trapster.modules import dns as dns_module
from trapster.modules.dns import DnsHoneypot

from .base import BaseServerTest

PORT = 28053


def query(qid, name):
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", 1, 1)


def framed(message):
    return len(message).to_bytes(2, "big") + message


async def read_framed(reader):
    length = int.from_bytes(await reader.readexactly(2), "big")
    return await reader.readexactly(length)


@pytest.mark.asyncio
async def test_dns_over_tcp_is_proxied(monkeypatch):
    # fake upstream resolver: answers each query with its id and a marker
    async def upstream(reader, writer):
        try:
            while True:
                message = await read_framed(reader)
                writer.write(framed(message[:2] + b"answer"))
        except asyncio.IncompleteReadError:
            writer.close()

    resolver = await asyncio.start_server(upstream, "127.0.0.1", 0)
    resolver_port = resolver.sockets[0].getsockname()[1]
    open_connection = asyncio.open_connection

    async def to_fake_resolver(host, port, **kw):
        return await open_connection(host, resolver_port if port == 53 else port, **kw)

    monkeypatch.setattr(dns_module.asyncio, "open_connection", to_fake_resolver)
    logger = MagicMock(JsonLogger("trapster-1"))
    test = BaseServerTest(DnsHoneypot, {"port": PORT}, logger)
    await test.start_server()
    try:
        reader, writer = await open_connection("127.0.0.1", PORT)
        # two queries in one write: answered in order on the same connection
        writer.write(framed(query(0x1111, "corp.local")) + framed(query(0x2222, "dc01.corp.local")))
        assert await asyncio.wait_for(read_framed(reader), 5) == b"\x11\x11answer"
        assert await asyncio.wait_for(read_framed(reader), 5) == b"\x22\x22answer"
        # a truncated message is logged as data and the connection closed
        writer.write(framed(b"\x00\x01"))
        assert await asyncio.wait_for(reader.read(), 5) == b""
        writer.close()
    finally:
        await test.stop_server()
        resolver.close()

    events = [c.args[0] for c in logger.log.call_args_list]
    assert events.count("dns." + logger.QUERY) == 2 and "dns." + logger.DATA in events


@pytest.mark.asyncio
@pytest.mark.parametrize("upstream", ["answers", "nothing listening", "never answers"])
async def test_dns_over_udp_proxy_releases_its_socket(monkeypatch, upstream):
    loop = asyncio.get_running_loop()
    monkeypatch.setattr(dns_module, "RESOLVER_TIMEOUT", 0.3)

    class Resolver(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            if upstream == "answers":
                self.transport.sendto(data[:2] + b"answer", addr)

    resolver, _ = await loop.create_datagram_endpoint(Resolver, local_addr=("127.0.0.1", 0))
    resolver_port = resolver.get_extra_info("sockname")[1]
    if upstream == "nothing listening":
        resolver.close()  # the port answers ICMP port unreachable

    endpoints = []
    create_datagram_endpoint = loop.create_datagram_endpoint

    async def to_fake_resolver(factory, remote_addr=None, **kw):
        if not remote_addr or remote_addr[1] != 53:  # the honeypot's own server socket
            return await create_datagram_endpoint(factory, remote_addr=remote_addr, **kw)
        endpoint = await create_datagram_endpoint(factory, remote_addr=("127.0.0.1", resolver_port), **kw)
        endpoints.append(endpoint[0])
        return endpoint

    monkeypatch.setattr(loop, "create_datagram_endpoint", to_fake_resolver)
    test = BaseServerTest(DnsHoneypot, {"port": PORT}, MagicMock(JsonLogger("trapster-1")))
    await test.start_server()
    try:
        replies = []

        class Client(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                replies.append(data)

        client, _ = await create_datagram_endpoint(Client, remote_addr=("127.0.0.1", PORT))
        client.sendto(query(0x1234, "corp.local"))
        await asyncio.sleep(0.6)
        client.close()
    finally:
        await test.stop_server()
        resolver.close()

    assert len(endpoints) == 1 and endpoints[0].is_closing()
    assert replies == ([b"\x12\x34answer"] if upstream == "answers" else [])
