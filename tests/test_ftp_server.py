import asyncio
import socket
from unittest.mock import MagicMock

import pytest

from trapster.logger import JsonLogger
from trapster.modules.ftp import FtpHoneypot

from .base import BaseServerTest


class FTPTest(BaseServerTest):
    expected_user = "Please specify the password."
    expected_fail = "Login incorrect."

    def connect_and_login(self, port, username="username", password="randompass"):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            # Connect to the FTP server
            sock.connect((self.bindaddr, port))  

            # Read initial response
            response = sock.recv(1024).decode('utf-8')
            self.assert_response(response, 220, f"{self.service_config['banner']}\r\n")

            # Send USER command
            sock.sendall(f'USER {username}\r\n'.encode())
            response = sock.recv(1024).decode('utf-8')
            self.assert_response(response, 331, self.expected_user)

            # Send PASS command
            sock.sendall(f'PASS {password}\r\n'.encode())
            response = sock.recv(1024).decode('utf-8')
            self.assert_response(response, 530, self.expected_fail)

            # Common commands must not answer like a shallow emulator
            for cmd in ("PWD", "PASV", "NOOP", "FEAT"):
                sock.sendall(f'{cmd}\r\n'.encode())
                response = sock.recv(1024).decode('utf-8')
                assert not response.startswith("500"), f"{cmd} answered {response.strip()}"

    def assert_response(self, response, expected_code, expected_message):
        assert response.startswith(f'{expected_code}'), f"Expected {expected_code} response, got {response[:3]}"
        assert expected_message in response, f"Expected message '{expected_message}', got '{response.strip()}'"

    def validate_logger_output(self):
        """
        Validates the logger output by checking the arguments passed to the mocked log method.
        """
        # Mock the return values of the log method
        mock_return_value = {"type": "mocked_event", "extra": {}}
        self.logger.log.return_value = mock_return_value

        # After running the test, check that log was called the expected number of times
        assert self.logger.log.call_count == 8, "Expected eight log entries (connection, USER, PASS, login, 4 extra commands)"

        # check that extra contains the username/password
        connection_args = self.logger.log.call_args_list[3]          
        assert connection_args[1] == {'extra': {'password': 'randompass', 'username': 'username'}}, "Expected extra data with username/password"

    async def run_test(self):
        await asyncio.to_thread(self.connect_and_login, self.service_config['port'])
        self.validate_logger_output()

class IISFTPTest(FTPTest):
    expected_user = "Password required"
    expected_fail = "User cannot log in."


@pytest.mark.asyncio
@pytest.mark.parametrize("banner,test_class,port", [
    ("(vsFTPd 3.0.5)", FTPTest, 2121),
    ("Microsoft FTP Service", IISFTPTest, 2122),
])
async def test_ftp_authentication_failed(banner, test_class, port):
    service_config = {
        'port': port,
        'banner': banner
    }

     # Mock the logger
    mock_logger = MagicMock(JsonLogger('trapster-1'))

    # Initialize the FTP-specific test
    ftp_test = test_class(FtpHoneypot, service_config, mock_logger)

    # Start the server
    await ftp_test.start_server()

    try:
        # Run the FTP-specific test logic
        await ftp_test.run_test()
    finally:
        # Stop the server
        await ftp_test.stop_server()



@pytest.mark.asyncio
async def test_vsftpd_replies():
    ftp_test = FTPTest(FtpHoneypot, {'port': 2123}, MagicMock(JsonLogger('trapster-1')))
    await ftp_test.start_server()

    def session():
        with socket.create_connection(('127.0.0.1', 2123), timeout=3) as sock:
            f = sock.makefile('rb')
            f.readline()  # banner
            replies = {}
            sock.sendall(b'FEAT\r\n')
            replies['feat'] = b''.join(iter(f.readline, b'211 End\r\n'))
            for cmd in (b'OPTS UTF8 ON', b'OPTS utf8 on', b'OPTS UTF8 OFF'):
                sock.sendall(cmd + b'\r\n')
                replies[cmd] = f.readline()
            for _ in range(3):
                sock.sendall(b'USER a\r\nPASS b\r\n')
                f.readline()
                f.readline()
            replies['after_fails'] = f.readline()
            return replies

    try:
        replies = await asyncio.to_thread(session)
        assert b' UTF8\r\n' in replies['feat']
        assert replies[b'OPTS UTF8 ON'].startswith(b'200')
        assert replies[b'OPTS utf8 on'].startswith(b'200')
        assert replies[b'OPTS UTF8 OFF'] == b'501 Option not understood.\r\n'
        assert replies['after_fails'] == b''  # disconnected after the 3rd failure
    finally:
        await ftp_test.stop_server()


@pytest.mark.asyncio
async def test_iis_replies():
    """Replies captured from a real IIS 10 FTP service before login."""
    expected = {
        b'SYST': b'215 Windows_NT\r\n',
        b'NOOP': b'530 Please login with USER and PASS.\r\n',
        b'PWD': b'530 Please login with USER and PASS.\r\n',
        b'XYZ': b'500 Command not understood.\r\n',
        b'OPTS': b'501 Invalid number of parameters.\r\n',
        b'OPTS FOO': b'501 Option not supported.\r\n',
        b'OPTS utf8 on': b'200 OPTS UTF8 command successful - UTF8 encoding now ON.\r\n',
        b'OPTS UTF8 OFF': b'200 OPTS UTF8 command successful - UTF8 encoding now OFF.\r\n',
        b'PASS x': b'503 Login with USER first.\r\n',
        b'USER test': b'331 Password required\r\n',
    }
    help_reply = (b"214-The following commands are recognized (* ==>'s unimplemented).\r\n"
                  b"    ABOR \r\n    ACCT \r\n    ADAT *\r\n    ALLO \r\n    APPE \r\n    AUTH \r\n    CCC \r\n"
                  b"    CDUP \r\n    CWD \r\n    DELE \r\n    ENC *\r\n    EPRT \r\n    EPSV \r\n    FEAT \r\n"
                  b"    HELP \r\n    HOST \r\n    LANG \r\n    LIST \r\n    MDTM \r\n    MIC *\r\n    MKD \r\n"
                  b"    MODE \r\n    NLST \r\n    NOOP \r\n    OPTS \r\n    PASS \r\n    PASV \r\n    PBSZ \r\n"
                  b"    PORT \r\n    PROT \r\n    PWD \r\n    QUIT \r\n    REIN \r\n    REST \r\n    RETR \r\n"
                  b"    RMD \r\n    RNFR \r\n    RNTO \r\n    SITE \r\n    SIZE \r\n    SMNT \r\n    STAT \r\n"
                  b"    STOR \r\n    STOU \r\n    STRU \r\n    SYST \r\n    TYPE \r\n    USER \r\n    XCUP \r\n"
                  b"    XCWD \r\n    XMKD \r\n    XPWD \r\n    XRMD \r\n214 HELP command successful.\r\n")

    ftp_test = FTPTest(FtpHoneypot, {'port': 2124, 'banner': "Microsoft FTP Service"}, MagicMock(JsonLogger('trapster-1')))
    await ftp_test.start_server()

    def session():
        with socket.create_connection(('127.0.0.1', 2124), timeout=3) as sock:
            f = sock.makefile('rb')
            f.readline()  # banner
            replies = {}
            for cmd in expected:
                sock.sendall(cmd + b'\r\n')
                replies[cmd] = f.readline()
            sock.sendall(b'HELP\r\n')
            replies[b'HELP'] = b''.join(iter(f.readline, b'214 HELP command successful.\r\n')) + b'214 HELP command successful.\r\n'
            return replies

    try:
        replies = await asyncio.to_thread(session)
        assert replies.pop(b'HELP') == help_reply
        assert replies == expected
    finally:
        await ftp_test.stop_server()
