import asyncio
import re
import socket
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from trapster.logger import JsonLogger
from trapster.modules.http import HttpHoneypot

from .base import BaseServerTest

PORT = 28180
SIGNATURE = f"<address>Apache/2.4.71 (Debian) Server at www.example.lan Port {PORT}</address>"
DOCTYPE = '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">'

# Error pages captured from debian:12 (apache2 2.4.71-1~deb12u1), signature port adapted
CAPTURED_404 = (f'{DOCTYPE}\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n'
                f'<p>The requested URL was not found on this server.</p>\n<hr>\n{SIGNATURE}\n</body></html>\n')
CAPTURED_405_PUT = (f'{DOCTYPE}\n<html><head>\n<title>405 Method Not Allowed</title>\n</head><body>\n'
                    f'<h1>Method Not Allowed</h1>\n<p>The requested method PUT is not allowed for this URL.</p>\n'
                    f'<hr>\n{SIGNATURE}\n</body></html>\n')
CAPTURED_501_FOO = (f'{DOCTYPE}\n<html><head>\n<title>501 Not Implemented</title>\n</head><body>\n'
                    f'<h1>Not Implemented</h1>\n<p>FOO not supported for current URL.<br />\n</p>\n'
                    f'<hr>\n{SIGNATURE}\n</body></html>\n')


def request(raw):
    with socket.create_connection(("127.0.0.1", PORT), timeout=10) as sock:
        sock.sendall(raw if isinstance(raw, bytes) else raw.encode())
        data = b""
        while chunk := sock.recv(65536):
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    status, *lines = head.decode("latin1").split("\r\n")
    return status, dict(line.split(": ", 1) for line in lines), body.decode("latin1")


def get(method, path, extra=""):
    return request(f"{method} {path} HTTP/1.1\r\nHost: www.example.lan:{PORT}\r\n{extra}Connection: close\r\n\r\n")


class DebianApacheTest(BaseServerTest):
    async def run_test(self):
        await asyncio.to_thread(self.check)

    def check(self):
        status, headers, body = get("GET", "/")
        assert status == "HTTP/1.1 200 OK"
        assert headers["Server"] == "Apache/2.4.71 (Debian)"
        assert len(body) == 10701 and "<title>Apache2 Debian Default Page: It works</title>" in body
        # ETag is Apache's size-mtime (microseconds), consistent with Last-Modified
        size, mtime_us = re.fullmatch(r'"([0-9a-f]+)-([0-9a-f]+)"', headers["ETag"]).groups()
        assert int(size, 16) == 10701
        assert datetime.fromtimestamp(int(mtime_us, 16) // 1000000, UTC).strftime(
            "%a, %d %b %Y %H:%M:%S GMT") == headers["Last-Modified"]

        status, headers, body = get("GET", "/", f'If-None-Match: {headers["ETag"]}\r\n')
        assert status == "HTTP/1.1 304 Not Modified"
        assert set(headers) == {"Server", "Last-Modified", "ETag", "Date", "Connection"}

        status, headers, body = get("GET", "/admin/login.php")
        assert (status, headers["Content-Type"], body) == (
            "HTTP/1.1 404 Not Found", "text/html; charset=iso-8859-1", CAPTURED_404)

        status, headers, body = get("PUT", "/x.txt", "Content-Length: 0\r\n")
        assert (status, headers["Allow"], body) == ("HTTP/1.1 405 Method Not Allowed", "POST,OPTIONS,HEAD,GET",
                                                    CAPTURED_405_PUT)

        status, headers, body = get("FOO", "/")
        assert (status, body) == ("HTTP/1.1 501 Not Implemented", CAPTURED_501_FOO)

        # a form body that is not UTF-8 is served like any POST (no 500)
        status, _, _ = request(f"POST / HTTP/1.1\r\nHost: www.example.lan:{PORT}\r\n"
                               "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n"
                               "Connection: close\r\n\r\n".encode() + b"u=\xff\xfe")
        assert status == "HTTP/1.1 200 OK"

        assert get("GET", "/server-status")[0] == "HTTP/1.1 403 Forbidden"
        assert get("GET", "/../../etc/passwd")[0] == "HTTP/1.1 400 Bad Request"

        status, headers, body = get("OPTIONS", "*")
        assert (status, body) == ("HTTP/1.1 200 OK", "")
        assert "Allow" not in headers and "Content-Type" not in headers


@pytest.mark.asyncio
async def test_debian_apache_skin():
    config = {"port": PORT, "basic_auth": False, "skin": "debian_apache"}
    test = DebianApacheTest(HttpHoneypot, config, MagicMock(JsonLogger("trapster-1")))
    await test.start_server()
    try:
        await test.run_test()
    finally:
        await test.stop_server()
