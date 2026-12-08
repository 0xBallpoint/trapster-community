import asyncio

import asyncssh
import pytest

from trapster.logger import JsonLogger
from trapster.modules.ssh import SshHoneypot

from .base import BaseServerTest


class SSHTest(BaseServerTest):
    async def connect_and_login(self, port, username="invalid_user", password="invalid_pass"):
        try:
            async with asyncssh.connect(self.bindaddr, port, username=username, password=password, known_hosts=None):
                # If login succeeds, it's a failure in the test
                pytest.fail("Expected authentication to fail, but it succeeded")
        except asyncssh.PermissionDenied:
            print("Authentication failed as expected")
            # Authentication failed as expected; this is the desired outcome
            return True
        except Exception as e:
            pytest.fail(f"Unexpected error occurred: {e}")
            return False

    async def run_test(self):
        await self.connect_and_login(self.service_config['port'])


@pytest.mark.asyncio
async def test_ssh_authentication_failed():
    service_config = {
        'port': 2222,
    }
    logger = JsonLogger('trapster-1')

    # Initialize the SSH-specific test
    ssh_test = SSHTest(SshHoneypot, service_config, logger)

    # Start the server
    await ssh_test.start_server()

    try:
        # Run the SSH-specific test logic
        await ssh_test.run_test()
    finally:
        # Stop the server
        await ssh_test.stop_server()

import socket
import struct

from trapster.modules import ssh as ssh_module


def kexinit(port):
    """Server KEXINIT name-lists, as a scanner reads them"""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        buf = b""
        while b"\r\n" not in buf:
            buf += s.recv(4096)
        buf = buf.split(b"\r\n", 1)[1]
        while len(buf) < 5 or len(buf) < 4 + struct.unpack(">I", buf[:4])[0]:
            buf += s.recv(4096)
    length, pad = struct.unpack(">IB", buf[:5])
    payload, pos, lists = buf[5:4 + length - pad], 17, []
    for _ in range(10):
        size = struct.unpack(">I", payload[pos:pos + 4])[0]
        lists.append(payload[pos + 4:pos + 4 + size].decode().split(",") if size else [])
        pos += 4 + size
    return lists


@pytest.mark.asyncio
async def test_ssh_algorithms_match_debian12_openssh():
    # captured from debian:12, OpenSSH_9.2p1 Debian-2+deb12u10
    test = SSHTest(SshHoneypot, {'port': 2223}, JsonLogger('trapster-1'))
    await test.start_server()
    try:
        kex, hostkey, enc, _, mac, _, comp, _, _, _ = await asyncio.to_thread(kexinit, 2223)
    finally:
        await test.stop_server()
    assert [k for k in kex if not k.startswith("sntrup761")] == [
        "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256", "kex-strict-s-v00@openssh.com"]
    assert hostkey == ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]
    assert enc == ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr",
                   "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"]
    assert mac == ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
                   "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com",
                   "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"]
    assert comp == ["none", "zlib@openssh.com"]


@pytest.mark.asyncio
async def test_ssh_disconnects_after_max_auth_tries(monkeypatch):
    monkeypatch.setattr(ssh_module, "PAM_FAIL_DELAY", 0.0)
    test = SSHTest(SshHoneypot, {'port': 2224}, JsonLogger('trapster-1'))
    await test.start_server()
    attempts = []

    class Client(asyncssh.SSHClient):
        def password_auth_requested(self):
            attempts.append(1)
            return "wrong" if len(attempts) <= 10 else None

    try:
        with pytest.raises(asyncssh.ProtocolError, match="Too many authentication failures"):
            await asyncssh.connect("127.0.0.1", 2224, username="root", known_hosts=None, client_keys=None,
                                   agent_path=None, preferred_auth="password", client_factory=Client)
    finally:
        await test.stop_server()
    assert len(attempts) == 6


# KEXINIT lists captured from real servers (docker images, current packages on 2026-12-04)
CAPTURED_KEXINIT = {
    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13": {
        "kex": [
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
            "kex-strict-s-v00@openssh.com"
        ],
        "hostkey": [
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ssh-rsa",
            "ecdsa-sha2-nistp256",
            "ssh-ed25519"
        ],
        "enc": [
            "chacha20-poly1305@openssh.com",
            "aes128-ctr",
            "aes192-ctr",
            "aes256-ctr",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com"
        ],
        "mac": [
            "umac-64-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha1-etm@openssh.com",
            "umac-64@openssh.com",
            "umac-128@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-512",
            "hmac-sha1"
        ],
        "comp": [
            "none",
            "zlib@openssh.com"
        ]
    },
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18": {
        "kex": [
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "sntrup761x25519-sha512@openssh.com",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
            "kex-strict-s-v00@openssh.com"
        ],
        "hostkey": [
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ssh-ed25519"
        ],
        "enc": [
            "chacha20-poly1305@openssh.com",
            "aes128-ctr",
            "aes192-ctr",
            "aes256-ctr",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com"
        ],
        "mac": [
            "umac-64-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha1-etm@openssh.com",
            "umac-64@openssh.com",
            "umac-128@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-512",
            "hmac-sha1"
        ],
        "comp": [
            "none",
            "zlib@openssh.com"
        ]
    },
    "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20": {
        "kex": [
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
            "ext-info-s",
            "kex-strict-s-v00@openssh.com"
        ],
        "hostkey": [
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ssh-ed25519"
        ],
        "enc": [
            "chacha20-poly1305@openssh.com",
            "aes128-ctr",
            "aes192-ctr",
            "aes256-ctr",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com"
        ],
        "mac": [
            "umac-64-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha1-etm@openssh.com",
            "umac-64@openssh.com",
            "umac-128@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-512",
            "hmac-sha1"
        ],
        "comp": [
            "none",
            "zlib@openssh.com"
        ]
    },
    "SSH-2.0-OpenSSH_8.0": {
        "kex": [
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group14-sha1",
            "kex-strict-s-v00@openssh.com"
        ],
        "hostkey": [
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ssh-rsa",
            "ecdsa-sha2-nistp256",
            "ssh-ed25519"
        ],
        "enc": [
            "aes256-gcm@openssh.com",
            "chacha20-poly1305@openssh.com",
            "aes256-ctr",
            "aes256-cbc",
            "aes128-gcm@openssh.com",
            "aes128-ctr",
            "aes128-cbc"
        ],
        "mac": [
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha1-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-256",
            "hmac-sha1",
            "umac-128@openssh.com",
            "hmac-sha2-512"
        ],
        "comp": [
            "none",
            "zlib@openssh.com"
        ]
    },
    "SSH-2.0-OpenSSH_9.9": {
        "kex": [
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "ext-info-s",
            "kex-strict-s-v00@openssh.com"
        ],
        "hostkey": [
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ssh-ed25519"
        ],
        "enc": [
            "aes256-gcm@openssh.com",
            "chacha20-poly1305@openssh.com",
            "aes256-ctr",
            "aes128-gcm@openssh.com",
            "aes128-ctr"
        ],
        "mac": [
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha1-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-256",
            "hmac-sha1",
            "umac-128@openssh.com",
            "hmac-sha2-512"
        ],
        "comp": [
            "none",
            "zlib@openssh.com"
        ]
    },
    "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10": {
        "kex": [
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
            "kex-strict-s-v00@openssh.com"
        ],
        "hostkey": [
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ecdsa-sha2-nistp256",
            "ssh-ed25519"
        ],
        "enc": [
            "chacha20-poly1305@openssh.com",
            "aes128-ctr",
            "aes192-ctr",
            "aes256-ctr",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com"
        ],
        "mac": [
            "umac-64-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha1-etm@openssh.com",
            "umac-64@openssh.com",
            "umac-128@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-512",
            "hmac-sha1"
        ],
        "comp": [
            "none",
            "zlib@openssh.com"
        ]
    }
}


@pytest.mark.parametrize("version", CAPTURED_KEXINIT)
def test_algorithms_follow_the_announced_version(version):
    assert ssh_module.openssh_algorithms(version) == CAPTURED_KEXINIT[version]


@pytest.mark.parametrize("version, like", [
    ("SSH-2.0-OpenSSH_8.2p1", "8.2"),        # upstream build: no Terrapin backport
    ("SSH-2.0-OpenSSH_8.3p1", "8.3"),
    ("SSH-2.0-OpenSSH_8.8", "8.8"),          # VMware ESXi drops "pN" too, but is not RHEL
    ("SSH-2.0-OpenSSH_5.3", "6.6"),          # older than the table: its first release
    ("SSH-2.0-OpenSSH_99.0p1", "10.6"),      # newer: its last release
])
def test_algorithms_of_upstream_releases(version, like):
    table = ssh_module.OPENSSH_RELEASES
    assert ssh_module.openssh_algorithms(version) == table["profiles"][table["releases"][like]]


def test_other_ssh_servers_keep_asyncssh_defaults():
    assert ssh_module.openssh_algorithms("SSH-2.0-dropbear_2022.83") is None


@pytest.mark.parametrize("version, strict", [
    ("SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7", False),   # captured ubuntu:18.04: no backport
    ("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13", True),
    ("SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u7", True),     # captured debian:11
])
def test_terrapin_backport_by_distro(version, strict):
    assert ("kex-strict-s-v00@openssh.com" in ssh_module.openssh_algorithms(version)["kex"]) == strict


@pytest.mark.asyncio
async def test_debian_welcome_and_prompt():
    test = SSHTest(SshHoneypot, {'port': 2225, 'hostname': 'srv01', 'users': {'admin': 'admin'}}, JsonLogger('trapster-1'))
    await test.start_server()
    try:
        async with asyncssh.connect("127.0.0.1", 2225, username="admin", password="admin", known_hosts=None,
                                    client_keys=None, agent_path=None) as conn:
            process = await conn.create_process(term_type="xterm")
            banner = await asyncio.wait_for(process.stdout.readuntil("$ "), 10)
            process.close()
    finally:
        await test.stop_server()
    lines = banner.replace("\r\n", "\n").split("\n")
    assert lines[0] == ("Linux srv01 6.1.0-57-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.192-3 (2026-11-26) x86_64")
    assert lines[1] == "" and lines[2].startswith("The programs included with the Debian GNU/Linux system")
    assert lines[7] == "permitted by applicable law."
    assert lines[8].startswith("Last login: ") and lines[9] == "admin@srv01:~$ "


def test_last_login_date_is_ctime():
    import datetime
    assert ssh_module.ctime(datetime.datetime(2026, 12, 3, 9, 5, 7)) == "Thu Dec  3 09:05:07 2026"


@pytest.mark.asyncio
@pytest.mark.parametrize("port, version", [
    (2226, "SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7"),
    (2227, "SSH-2.0-OpenSSH_8.8"),
    (2228, "SSH-2.0-OpenSSH_8.2p1-hpn14v11"),
    (2229, "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10"),
])
async def test_key_exchange_with_or_without_strict_kex(port, version):
    """The client offers strict KEX (Terrapin): it applies only when the persona announces it too."""
    test = SSHTest(SshHoneypot, {'port': port, 'version': version}, JsonLogger('trapster-1'))
    await test.start_server()
    try:
        with pytest.raises(asyncssh.PermissionDenied):
            await asyncio.wait_for(asyncssh.connect(
                "127.0.0.1", port, username="root", password="wrong", known_hosts=None,
                client_keys=None, agent_path=None, preferred_auth="password"), 10)
    finally:
        await test.stop_server()
