import asyncio
import errno
import logging
import random

# https://svn.nmap.org/nmap/nmap-service-probes


def pam_fail_delay(base):
    """PAM's failure delay: `base` spread by up to +/- 50%, the mean of three draws (pam_delay.c)."""
    return base * (1 + sum(random.random() for _ in range(3)) / 3 - 0.5)


class ProtocolError(Exception):
    pass

class UnsupportedVersion(Exception):
    pass

class UdpTransporter:
    def __init__(self, dst_ip = "0.0.0.0", dst_port=1, src_ip="0.0.0.0", src_port=1):
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.src_ip = src_ip
        self.src_port = src_port

    def get_extra_info(self, name, default=None):
        #https://docs.python.org/3/library/asyncio-protocol.html
        if name == 'sockname':
            return self.dst_ip, self.dst_port
        if name == 'peername':
            return self.src_ip, self.src_port
        return None

class BaseProtocol(asyncio.Protocol):
    """common class to all protocol handler"""
    def __init__(self):
        self.protocol_name = "base"

    def connection_made(self, transport) -> None:
        self.transport = transport
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)
        self.transport.close()
        
    def data_received(self, data):
        self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)
        self.transport.close()

    def connection_lost(self, exc: Exception | None) -> None:
        self.transport.close()

    def unrecognized_data(self, data):
        self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)
        self.transport.close()

class FramedProtocol(BaseProtocol):
    """
    For TCP protocols made of messages. A read can hold part of a message, or several:
    reads are buffered, and each complete message goes to message_received().
    Subclasses define frame(), and max_message, the most they let a client buffer.
    """

    max_message = 64 * 1024
    log_reads = True  # a DATA event for each read

    def connection_made(self, transport) -> None:
        self.transport = transport
        self.buffer = b""
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)

    def data_received(self, data):
        if self.log_reads:
            self.logger.log(self.protocol_name + "." + self.logger.DATA, self.transport, data=data)
        self.buffer += data
        while self.buffer and not self.transport.is_closing():
            try:
                length = self.frame(self.buffer)
            except ValueError:
                self.transport.close()
                return
            if (length or len(self.buffer)) > self.max_message:
                self.transport.close()
                return
            if length is None or len(self.buffer) < length:
                return
            message, self.buffer = self.buffer[:length], self.buffer[length:]
            self.message_received(message)

    def frame(self, buffer):
        """
        Length of the message starting `buffer` (at least 1), as soon as it is known,
        even if the buffer doesn't hold all of it yet; None while it isn't known.
        ValueError if the client isn't speaking the protocol.
        """
        raise NotImplementedError

    def message_received(self, message):
        raise NotImplementedError


class BaseHoneypot:
    """common class to all trapster instance"""

    service_name = "base"

    def __init__(self, config, logger, bindaddr="0.0.0.0", **kwargs):
        self.port = config['port']
        self.bindaddr = bindaddr
        self.config = config
        self.logger = logger
        self.handler = self.factory(BaseProtocol)
        self.server = None
        self.task = None

    def factory(self, protocol_class, **kwargs):
        """Protocol factory for the event loop: one protocol per connection, logging to this honeypot."""
        def make():
            protocol = protocol_class(**kwargs)
            protocol.logger = self.logger
            return protocol
        return make

    def _log_bind_error(self, exc: Exception = None):
        if isinstance(exc, OSError) and exc.errno == errno.EACCES:
            reason = "permission denied"
        elif isinstance(exc, OSError) and exc.errno == errno.EADDRINUSE:
            reason = "address already in use"
        elif isinstance(exc, OSError):
            reason = str(exc)
        else:
            reason = "address already in use"
        logging.error(f"Service {self.service_name} could not be started on {self.bindaddr}:{self.port}: {reason}")

    async def start(self):
        # Start the server in a separate task
        loop = asyncio.get_running_loop()
        self.task = loop.create_task(self._start_server())
        return self.task
    
    async def _start_server(self):
        loop = asyncio.get_running_loop()
        try:
            self.server = await loop.create_server(self.handler, host=self.bindaddr, port=self.port)
            await self.server.serve_forever()
        except asyncio.CancelledError:
            raise
        except OSError as e:
            self._log_bind_error(e)
            return False
        except Exception as e:
            logging.error(e)
            return False

    async def stop(self):
        self.task.cancel()
        try:
            await self.task
        except asyncio.CancelledError:
            logging.info(f"Server {self.bindaddr}:{self.port} is cancelled now")
