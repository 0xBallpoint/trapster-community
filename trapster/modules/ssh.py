import asyncio
import datetime
import functools
import inspect
import ipaddress
import json
import logging
import os
import random
import re

import asyncssh
from asyncssh.compression import get_compression_algs
from asyncssh.constants import MSG_KEXINIT
from asyncssh.encryption import get_encryption_algs
from asyncssh.kex import get_kex_algs
from asyncssh.mac import get_mac_algs
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from trapster.modules.base import BaseHoneypot, BaseProtocol, pam_fail_delay

# Optional AI import - gracefully handle when AI dependencies aren't installed
try:
    from trapster.ai import SSHAgent
    AI_AVAILABLE = True
except ImportError:
    SSHAgent = None
    AI_AVAILABLE = False

logging.getLogger('asyncssh').setLevel(logging.WARNING)

DEFAULT_VERSION = 'SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10'

# Algorithms sshd sends in its KEXINIT, by OpenSSH release (generated from the OpenSSH sources
# by scripts/openssh_algorithms.py), adjusted for distribution builds as captured from real servers.
# Its "rhel" part is captured, not generated: RHEL family (banner without "pN"), where crypto-policies
# DEFAULT replaces the upstream lists. Captured from rockylinux:8 (OpenSSH_8.0) and rockylinux:9
# (OpenSSH_9.9; RHEL 9 shipped 8.7 then 9.9). Other vendors also drop "pN" (VMware ESXi: "OpenSSH_8.8"),
# so only these releases are taken as RHEL.
with open(os.path.join(os.path.dirname(__file__), "resources", "openssh_algorithms.json")) as f:
    OPENSSH_RELEASES = json.load(f)
EXTRA_KEX = ("ext-info-s", "kex-strict-s-v00@openssh.com")


def openssh_algorithms(version):
    """
    KEXINIT lists of the OpenSSH server announced by `version` ("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13"),
    or None for another server. A release without its own entry uses the closest earlier one.
    """
    match = re.search(r"OpenSSH_(\d+)\.(\d+)(p\d+)?", version)
    if not match:
        return None
    number = (int(match.group(1)), int(match.group(2)))
    rhel = OPENSSH_RELEASES["rhel"]
    if not match.group(3) and f"{number[0]}.{number[1]}" in rhel["releases"]:
        profile = rhel["profiles"][rhel["releases"][f"{number[0]}.{number[1]}"]]
        return {name: list(algs) for name, algs in profile.items()}
    releases = sorted((tuple(map(int, r.split("."))), index) for r, index in OPENSSH_RELEASES["releases"].items())
    index = next((i for r, i in reversed(releases) if r <= number), releases[0][1])
    algs = {name: list(values) for name, values in OPENSSH_RELEASES["profiles"][index].items()}
    distro = version[match.end():]
    if (distro.startswith(" Debian-") or (distro.startswith(" Ubuntu-") and number >= (8, 2))) and number < (9, 6):
        # security updates backport strict KEX (Terrapin), captured on Debian 11 and 12, Ubuntu 20.04
        # and 22.04; Ubuntu 18.04 (7.6p1) only got it in paid ESM packages (captured without it)
        algs["kex"].append("kex-strict-s-v00@openssh.com")
    if distro.startswith(" Debian-") and "sntrup761x25519-sha512@openssh.com" in algs["kex"] \
            and "sntrup761x25519-sha512" not in algs["kex"]:
        # Debian 12 also announces the standard name of sntrup761 (captured, deb12u10)
        algs["kex"].insert(algs["kex"].index("sntrup761x25519-sha512@openssh.com"), "sntrup761x25519-sha512")
    return algs


MAX_AUTH_TRIES = 6     # sshd default
PAM_FAIL_DELAY = 2.0   # pam_unix on Debian, randomized by PAM by up to +/- 50%
KEY_FAIL_DELAY = 0.01  # a rejected public key is answered almost at once


def _random_private_ip():
    """Return a random RFC-1918 address."""
    prefix = random.choice([(10, 0, 0, 0, 8), (192, 168, 0, 0, 16), (172, 16, 0, 0, 12)])
    base = ipaddress.IPv4Network(f"{prefix[0]}.{prefix[1]}.{prefix[2]}.{prefix[3]}/{prefix[4]}")
    return str(ipaddress.IPv4Address(
        int(base.network_address) + random.randint(1, int(base.num_addresses) - 2)
    ))

def _random_public_ip():
    while True:
        ip = ipaddress.IPv4Address(random.randint(0x01000000, 0xDFFFFFFF))
        if not ip.is_private and not ip.is_loopback and not ip.is_multicast:
            return str(ip)

def ctime(t):
    """sshd's "Last login" date (ctime): day of month padded with a space"""
    return f"{t:%a %b} {t.day:2d} {t:%H:%M:%S %Y}"


def debian_welcome(hostname, last_dt, last_ip):
    # update-motd.d/10-uname (uname -snrvm, current Debian 12 kernel), base-files' /etc/motd,
    # then sshd's last login line
    return f'''Linux {hostname} 6.1.0-57-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.192-3 (2026-11-26) x86_64

The programs included with the Debian GNU/Linux system are free software;
the exact distribution terms for each program are described in the
individual files in /usr/share/doc/*/copyright.

Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent
permitted by applicable law.
Last login: {ctime(last_dt)} from {last_ip}
'''


def ubuntu_welcome(last_dt, last_ip):
    now      = datetime.datetime.now(datetime.UTC)
    updates  = random.randint(0, 8)
    sec_upd  = random.randint(0, updates)
    load     = round(random.uniform(0.05, 2.5), 2)
    mem      = random.randint(8, 72)
    swap     = random.randint(0, 15)
    procs    = random.randint(110, 280)
    iface_ip = _random_private_ip()
    return f'''Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 6.5.0-28-generic x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

  System information as of {now.strftime('%a %b %d %H:%M:%S UTC %Y')}

  System load:  {load:<16}  Processes:             {procs}
  Usage of /:   {random.randint(20,80)}.{random.randint(0,9)}% of {random.randint(1,8)}.{random.randint(0,9)}TB   Users logged in:       {random.randint(0,3)}
  Memory usage: {mem}%               IPv4 address for eth0: {iface_ip}
  Swap usage:   {swap}%

{updates} updates can be installed immediately.
{sec_upd} of these updates are security updates.


Last login: {ctime(last_dt)} from {last_ip}
'''


async def handle_client(process: asyncssh.SSHServerProcess, config=None) -> None:
    config = config or {}
    server_name = config.get('hostname') or "ns" + str(random.randint(100000, 999999))
    # Last login: random time between 1 hour and 14 days ago
    last_dt = datetime.datetime.now(datetime.UTC) - datetime.timedelta(seconds=random.randint(3600, 3600 * 24 * 14))
    last_ip = _random_public_ip()
    if "Ubuntu" in config.get('version', DEFAULT_VERSION):
        process.stdout.write(ubuntu_welcome(last_dt, last_ip))
    else:
        process.stdout.write(debian_welcome(server_name, last_dt, last_ip))

    # some variables
    username = process.get_extra_info('username')
    peer_addr = process.get_extra_info('peername')[0]
    session_id = "ssh:" + peer_addr + ":" + username
    current_directory = "~"


    # Initialize AI agent if available
    ai_agent = SSHAgent(username=username) if AI_AVAILABLE else None

    while True:
        try:
            process.stdout.write(f'{username}@{server_name}:{current_directory}$ ')
            command = await process.stdin.readline()

            # Handle EOF (CTRL+D) or empty input
            if process.stdin.at_eof() or not command:
                process.stdout.write('logout\n')
                process.stdout.write('\n')
                process.close()
                return
                
            command = command.strip()
            if command == "":
                continue
            
            # exit command
            if command in ['exit', 'logout']:
                process.stdout.write('logout\n')
                process.close()
                return
            
            # make query to AI agent
            result = await ai_agent.make_query(session_id, command)

            # handle result
            result['directory'] = result['directory'] or "/home/guest/"
            result['command_result'] = result['command_result'] or ""

            if result['directory'] == f"/home/{username}/":
                current_directory = "~"
            else:
                current_directory = result['directory'].replace(f"/home/{username}", "~")

            if result['command_result'] == "":
                continue

            process.stdout.write(result['command_result'] + '\n')

        except asyncssh.misc.BreakReceived:
            process.stdout.write('\n')
            process.stdin.feed_eof()
            process.close()
            return
        except KeyboardInterrupt:
            process.stdout.write('^C\n')
            process.stdin.feed_eof() 
            process.close()
            return
        except asyncssh.misc.TerminalSizeChanged:
            process.stdout.write('\r')
            continue

        except Exception as e:
            process.stdout.write(f'Error: {e}\n')
            process.close()
            return

class SshProtocol(asyncssh.SSHServer, BaseProtocol):
    def __init__(self, config=None):
        self.protocol_name = "ssh"
        self.config = config or {}
        self.config.setdefault('version', DEFAULT_VERSION)
        self.config.setdefault('banner', '')
        self.config.setdefault('users', {})

    def connection_made(self, transport: asyncssh.SSHServerConnection) -> None:
        self.transport = transport
        self.transport._send_version = self.send_version
        algs = openssh_algorithms(self.config['version'])
        if algs:
            # host key algorithms in OpenSSH's order
            available = self.transport._server_host_key_algs
            self.transport._server_host_key_algs = [
                alg.encode() for alg in algs["hostkey"] if alg.encode() in available]
            extra = [alg.encode() for alg in algs["kex"] if alg in EXTRA_KEX]
            self.transport._get_extra_kex_algs = lambda: extra
            if b"kex-strict-s-v00@openssh.com" not in extra:
                self._disable_strict_kex()
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)

    def _disable_strict_kex(self) -> None:
        """
        Strict KEX (Terrapin) applies only when both sides announce it. asyncssh turns it on as soon
        as the client announces it, then resets its sequence numbers while the client does not:
        OpenSSH stops on "Bad packet length". The client KEXINIT handler of this connection resets it.
        """
        handlers = dict(self.transport._packet_handlers)
        process_kexinit = handlers[MSG_KEXINIT]

        async def process_kexinit_without_strict_kex(conn, *args):
            result = process_kexinit(conn, *args)
            if inspect.isawaitable(result):
                result = await result
            conn._strict_kex = False
            return result

        handlers[MSG_KEXINIT] = process_kexinit_without_strict_kex
        self.transport._packet_handlers = handlers

    def begin_auth(self, username: str) -> bool:
        self.failures = 0
        auth_banner = self.config.get('banner', None)
        if auth_banner:
            self.transport.send_auth_banner(auth_banner + '\r\n')
        return True

    async def failed(self, delay):
        """Fail like sshd: wait, disconnect after MaxAuthTries failures."""
        await asyncio.sleep(delay)
        self.failures += 1
        if self.failures >= MAX_AUTH_TRIES:
            self.transport.disconnect(asyncssh.DISC_PROTOCOL_ERROR, "Too many authentication failures")
        return False

    def password_auth_supported(self) -> bool:
        return True

    async def validate_password(self, username: str, password: str) -> bool:
        self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra={"username":username, "password":password})
        # Get the expected password for the username from the users dict
        expected_password = self.config.get('users', {}).get(username)
        if expected_password is not None and password == expected_password:
            return True
        return await self.failed(pam_fail_delay(PAM_FAIL_DELAY))

    def public_key_auth_supported(self) -> bool:
        return True
    
    async def validate_public_key(self, username, key):
        key_type = key.get_algorithm()
        key_data = key.export_public_key().decode()
        fingerprint = key.get_fingerprint()
        
        self.logger.log(self.protocol_name + "." + self.logger.LOGIN, self.transport, extra={
            "username":username, 
            "password": "",
            "key_type":key_type,
            "key_data":key_data,
            "fingerprint": fingerprint
        })
        return await self.failed(KEY_FAIL_DELAY)

    def kbdint_auth_supported(self) -> bool:
        return False

    # from https://asyncssh.readthedocs.io/en/latest/_modules/asyncssh/connection.html
    def send_version(self) -> None:
        """Start the SSH handshake"""
        version = self.config.get('version', DEFAULT_VERSION).encode()
    
        if self.transport.is_client():
            self.transport._client_version = version
            self.transport.set_extra_info(client_version=version.decode('ascii'))
        else:
            self.transport._server_version = version
            self.transport.set_extra_info(server_version=version.decode('ascii'))

        self.transport._send(version + b'\r\n')

class SshHoneypot(BaseHoneypot):
    """common class to all trapster instance"""
    service_name = "ssh"

    def __init__(self, config, logger, bindaddr="0.0.0.0"):
        super().__init__(config, logger, bindaddr)
        self.handler = self.factory(SshProtocol, config=config)

        self.generate_keys()

    async def _start_server(self):
        try:
            # Get all available host keys
            host_keys = self.get_host_keys()
            
            if not host_keys:
                logging.error("No SSH host keys found")
                return False
            
            self.server = await asyncssh.create_server(self.handler, self.bindaddr, self.port,
                                 server_host_keys=host_keys,
                                 process_factory=functools.partial(handle_client, config=self.config),
                                 **self.algorithm_options(),
                                 )
            await self.server.serve_forever()
        except asyncio.CancelledError:
            raise
        except OSError as e:
            self._log_bind_error(e)
            return False
        except Exception as e:
            logging.error(e)
            return False

    def algorithm_options(self):
        """
        Algorithms of the announced OpenSSH release, among those asyncssh implements.
        """
        algs = openssh_algorithms(self.config.get('version') or DEFAULT_VERSION)
        if not algs:
            return {}
        supported = {"kex": get_kex_algs(), "enc": get_encryption_algs(), "mac": get_mac_algs(),
                     "comp": get_compression_algs()}
        options = {}
        for name, option in (("kex", "kex_algs"), ("enc", "encryption_algs"), ("mac", "mac_algs"),
                             ("comp", "compression_algs")):
            options[option] = [a for a in algs[name] if a.encode() in supported[name] and a not in EXTRA_KEX]
            missing = [a for a in algs[name] if a.encode() not in supported[name] and a not in EXTRA_KEX]
            if missing:
                logging.debug(f"ssh: not offering {', '.join(missing)} (not supported by asyncssh)")
        return options

    def generate_keys(self):
        """Generate multiple host key types: RSA, ECDSA, and ED25519"""
        ssh_dir = os.path.dirname(__file__) + "/../data/ssh"
        
        if not os.path.exists(ssh_dir):
            os.makedirs(ssh_dir)

        # Define key configurations
        key_configs = [
            {
                'type': 'rsa',
                'filename': 'ssh_host_rsa_key',
                'generator': lambda: rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=3072,
                    backend=default_backend()
                )
            },
            {
                'type': 'ecdsa',
                'filename': 'ssh_host_ecdsa_key',
                'generator': lambda: ec.generate_private_key(
                    curve=ec.SECP256R1(),
                    backend=default_backend()
                )
            },
            {
                'type': 'ed25519',
                'filename': 'ssh_host_ed25519_key',
                'generator': lambda: ed25519.Ed25519PrivateKey.generate()
            }
        ]

        for config in key_configs:
            private_key_path = os.path.join(ssh_dir, config['filename'])
            public_key_path = os.path.join(ssh_dir, config['filename'] + '.pub')
            
            # Skip if keys already exist
            if os.path.exists(private_key_path) and os.path.exists(public_key_path):
                continue
                
            try:
                # Generate the private key
                private_key = config['generator']()
                
                # Serialize the private key in OpenSSH format
                private_key_openssh = private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.OpenSSH,
                    encryption_algorithm=serialization.NoEncryption()
                )

                # Serialize the public key in OpenSSH format
                public_key_openssh = private_key.public_key().public_bytes(
                    encoding=serialization.Encoding.OpenSSH,
                    format=serialization.PublicFormat.OpenSSH
                )

                # Save the private and public keys
                with open(private_key_path, 'w') as private_file:
                    private_file.write(private_key_openssh.decode('utf-8'))

                with open(public_key_path, 'w') as public_file:
                    public_file.write(public_key_openssh.decode('utf-8'))
                    
            except Exception as e:
                logging.warning(f"Failed to generate {config['type']} key: {e}")
                continue

    def get_host_keys(self):
        """Get all available host key files"""
        ssh_dir = os.path.dirname(__file__) + "/../data/ssh"
        host_keys = []
        
        # List of key types to look for
        key_types = ['rsa', 'ecdsa', 'ed25519']
        
        for key_type in key_types:
            key_path = os.path.join(ssh_dir, f'ssh_host_{key_type}_key')
            if os.path.exists(key_path):
                host_keys.append(key_path)
        
        # Fallback to legacy key if no new keys exist
        legacy_key_path = os.path.join(ssh_dir, 'ssh_host_key')
        if not host_keys and os.path.exists(legacy_key_path):
            host_keys.append(legacy_key_path)
            
        return host_keys
    
