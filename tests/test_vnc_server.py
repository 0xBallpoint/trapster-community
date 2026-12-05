import asyncio
import socket
import struct
from unittest.mock import MagicMock

import pytest

from trapster.logger import JsonLogger
from trapster.modules.vnc import VncHoneypot

from .base import BaseServerTest


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def recv_all(sock):
    data = b""
    while True:
        chunk = sock.recv(1024)
        if not chunk:
            return data
        data += chunk


class VNCTest(BaseServerTest):

    def connect(self):
        sock = socket.create_connection((self.bindaddr, self.service_config['port']), timeout=3)
        return sock

    def auth_attempt(self, client_version=b"RFB 003.008\n"):
        """Run one VNC auth attempt and return (server_version, sec_types, result bytes)."""
        with self.connect() as sock:
            server_version = recv_exact(sock, 12)
            sock.sendall(client_version)
            if client_version == b"RFB 003.003\n":
                sec = recv_exact(sock, 4)
            else:
                sec = recv_exact(sock, 3)
                sock.sendall(b"\x02")
            challenge = recv_exact(sock, 16)
            assert len(challenge) == 16
            sock.sendall(b"\x00" * 16)
            return server_version, sec, recv_all(sock)


def make_test(config):
    logger = MagicMock(JsonLogger('trapster-1'))
    return VNCTest(VncHoneypot, config, logger)


@pytest.mark.asyncio
async def test_vnc_libvncserver_failure():
    test = make_test({'port': 5901, 'version': 'RFB_38'})
    await test.start_server()
    try:
        version, sec, result = await asyncio.to_thread(test.auth_attempt)
        assert version == b"RFB 003.008\n"
        assert sec == b"\x02\x02\x10"
        reason = b"Authentication failed"
        assert result == struct.pack(">II", 1, len(reason)) + reason

        # Downgrade to 3.7: failure without reason string
        version, sec, result = await asyncio.to_thread(test.auth_attempt, b"RFB 003.007\n")
        assert result == struct.pack(">I", 1)

        # RFB 3.3: server selects VNC auth itself
        _, sec, result = await asyncio.to_thread(test.auth_attempt, b"RFB 003.003\n")
        assert sec == struct.pack(">I", 2)
        assert result == struct.pack(">I", 1)

        login_calls = [c for c in test.logger.log.call_args_list if 'extra' in c[1]]
        assert len(login_calls) == 3
        extra = login_calls[0][1]['extra']
        assert set(extra) == {'username', 'password', 'response', 'challenge'}
        assert extra['password'] == f"{extra['response']}:{extra['challenge']}"  # hashcat -m 14000
    finally:
        await test.stop_server()


@pytest.mark.asyncio
async def test_vnc_invalid_security_type_dropped():
    test = make_test({'port': 5902})
    await test.start_server()
    try:
        def attempt():
            with test.connect() as sock:
                recv_exact(sock, 12)
                sock.sendall(b"RFB 003.008\n")
                recv_exact(sock, 3)
                sock.sendall(b"\x00")
                return recv_all(sock)
        assert await asyncio.to_thread(attempt) == b""
    finally:
        await test.stop_server()
