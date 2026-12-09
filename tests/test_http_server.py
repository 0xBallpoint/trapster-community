import asyncio
import os
import re
import socket
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from trapster.logger import JsonLogger
from trapster.modules.http import HttpHoneypot

from .base import HOST, BaseServerTest, RecordingLogger, serve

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


# --- attacker input: files outside the skin, template injection --------------

SECRET = b"trapster-test-secret-6f1c"


async def raw_http(port, request_line, headers=(), body=b"", host="test"):
    """One HTTP/1.1 request byte for byte (clients normalize paths): (status, headers, body)."""
    lines = [request_line, f"Host: {host}", *headers]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    reader, writer = await asyncio.open_connection(HOST, port)
    writer.write("\r\n".join([*lines, "Connection: close", "", ""]).encode("latin1") + body)
    response = await asyncio.wait_for(reader.read(), 10)
    writer.close()
    head, _, content = response.partition(b"\r\n\r\n")
    status, *header_lines = head.decode("latin1").split("\r\n")
    fields = {name.lower(): value for name, _, value in (line.partition(": ") for line in header_lines)}
    return int(status.split()[1]), fields, content


@pytest.mark.asyncio
async def test_static_files_never_leave_the_skin(tmp_path, loop_errors):
    files = tmp_path / "files"
    files.mkdir()
    (files / "ok.txt").write_bytes(b"public file")
    (tmp_path / "secret.txt").write_bytes(SECRET)
    os.symlink(tmp_path / "secret.txt", files / "link.txt")
    os.symlink(tmp_path, files / "dirlink")

    async with serve(HttpHoneypot, {"skin": "default_apache"}, RecordingLogger()) as (honeypot, port):
        honeypot.handler.static_folder = files
        assert (await raw_http(port, "GET /ok.txt HTTP/1.1"))[::2] == (200, b"public file")
        missing = (await raw_http(port, "GET /definitely-missing HTTP/1.1"))[::2]
        for path in ("/../secret.txt", "/..%2fsecret.txt", "/%2e%2e/secret.txt", "/%2e%2e%2fsecret.txt",
                     "/%252e%252e%252fsecret.txt", "/..%5csecret.txt", "/link.txt", "/dirlink/secret.txt",
                     "/ok.txt%00.png", "/%2fetc%2fpasswd", "//etc/passwd"):
            status, _, body = await raw_http(port, f"GET {path} HTTP/1.1")
            assert SECRET not in body and b"root:x:0:0" not in body, path
            # like any missing page, unless the HTTP parser refuses the request line first
            assert status == 400 or (status, body) == missing, path


@pytest.mark.asyncio
async def test_reflected_input_is_never_rendered_as_a_template(loop_errors):
    async with serve(HttpHoneypot, {"skin": "demo_api"}, RecordingLogger()) as (_, port):
        # /api/v1/search reflects ?q= into its JSON body
        body = (await raw_http(port, "GET /api/v1/search?q=%7B%7B7*7%7D%7D HTTP/1.1"))[2]
        assert b'"query": "{{7*7}}"' in body
        body = (await raw_http(port, "GET /api/v1/search?q=%7B%7B''.__class__.__mro__%7D%7D HTTP/1.1"))[2]
        assert b"__mro__" in body and b"<class" not in body
        # /redirect reflects the Host header into Location
        headers = (await raw_http(port, "GET /redirect HTTP/1.1", host="{{7*7}}"))[1]
        assert headers["location"] == "https://{{7*7}}/api/v1/user?id=1"


@pytest.mark.asyncio
async def test_reflected_form_field_is_escaped(tmp_path, loop_errors):
    # a login page that puts the submitted username back in the input, like real ones do
    skin = tmp_path / "reflect"
    (skin / "files").mkdir(parents=True)
    (skin / "templates").mkdir()
    (skin / "config.yaml").write_text('name: reflect\nendpoints:\n  - "/login":\n'
                                      '    - method: POST\n      status_code: 200\n      file: login.html\n')
    (skin / "templates" / "login.html").write_text(
        '<input name="username" value="{{ request.form.get(\'username\', \'\') }}">')
    (skin / "templates" / "404.html").write_text("not found")

    def use_skin(honeypot):
        honeypot.handler.data_folder = tmp_path

    async with serve(HttpHoneypot, {"skin": "reflect"}, RecordingLogger(), prepare=use_skin) as (_, port):
        status, _, body = await raw_http(port, "POST /login HTTP/1.1",
                                         headers=["Content-Type: application/x-www-form-urlencoded"],
                                         body=b"username=%7B%7B7*7%7D%7D%22%3E%3Cscript%3E&password=x")
    assert status == 200
    assert b'value="{{7*7}}&#34;&gt;&lt;script&gt;"' in body and b'"><script>' not in body


@pytest.mark.asyncio
async def test_request_body_is_kept_up_to_1_mib(loop_errors):
    # a client can't make the honeypot hold a body of any size: the rest is read and dropped
    logger = RecordingLogger()
    async with serve(HttpHoneypot, {"skin": "default_apache"}, logger) as (_, port):
        status, _, _ = await raw_http(port, "POST / HTTP/1.1", body=b"username=admin&" + b"A" * (3 * 1024 * 1024))
    assert status == 200
    logged = bytes.fromhex(next(e["data"] for e in logger.events if e.get("data")))
    assert len(logged) == 1024 * 1024 and logged.startswith(b"username=admin&")
