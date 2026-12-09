import asyncio
import logging
import struct

from trapster.libs import dns
from trapster.modules.base import BaseHoneypot, BaseProtocol, UdpTransporter

RESOLVER_TIMEOUT = 5  # seconds to wait for target_dns


class EchoClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, message, on_con_lost):
        self.message = message
        self.on_con_lost = on_con_lost
        self.transport = None
        self.return_data = b''

    def connection_made(self, transport):
        self.transport = transport
        self.transport.sendto(self.message)

    def datagram_received(self, data, addr):
        self.return_data = data
        self.transport.close()

    def error_received(self, exc):
        # e.g. port unreachable: no resolver on target_dns
        self.transport.close()

    def connection_lost(self, exc):
        try:
            self.on_con_lost.set_result(True)
        except asyncio.exceptions.InvalidStateError:
            pass


class DnsUdpProtocol(BaseProtocol):

    def __init__(self, config=None):
        self.protocol_name = "dns"
        self.config = config or {}
        self.config.setdefault('target_dns', "127.0.0.1")

    def connection_made(self, transport) -> None:
        self.transport = transport
        
    def datagram_received(self, data, addr):
        # decode dns packet to json
        try:
            decoded_packet = dns.decode_dns_message(data)    
        except (ValueError, IndexError, struct.error):
            return

        # proxy packet to legit dns server
        self.loop = asyncio.get_running_loop()
        self.loop.create_task(self.proxy_packet(data, addr, decoded_packet))

    async def proxy_packet(self, data, addr, decoded_packet):
        on_con_lost = self.loop.create_future()

        # need to specify src_ip and src_port because self.transport endpoint is not connected
        src_ip, src_port = addr
        dst_ip, dst_port = self.transport.get_extra_info('sockname')
        transport_udp = UdpTransporter(dst_ip, dst_port, src_ip, src_port)
        self.logger.log(self.protocol_name + "." + self.logger.QUERY, transport_udp, extra={"query": decoded_packet})


        transport, protocol = await self.loop.create_datagram_endpoint(
            lambda: EchoClientProtocol(data, on_con_lost),
            remote_addr=(self.config.get('target_dns', '127.0.0.1'), 53))

        try:
            await asyncio.wait_for(on_con_lost, RESOLVER_TIMEOUT)
        except TimeoutError:
            return
        finally:
            transport.close()
        # send back data from the legit dns server, if it answered
        if protocol.return_data:
            self.transport.sendto(protocol.return_data, addr)


class DnsTcpProtocol(BaseProtocol):
    """DNS over TCP: each message is preceded by its 2-byte length (RFC 1035 4.2.2)."""

    def __init__(self, config=None):
        self.protocol_name = "dns"
        self.config = config or {}
        self.config.setdefault('target_dns', "127.0.0.1")
        self.buffer = b""
        self.queue = asyncio.Queue()
        self.task = None

    def connection_made(self, transport) -> None:
        self.transport = transport
        self.logger.log(self.protocol_name + "." + self.logger.CONNECTION, self.transport)
        self.task = asyncio.get_running_loop().create_task(self.answer_queries())

    def data_received(self, data):
        self.buffer += data
        while len(self.buffer) >= 2:
            length = int.from_bytes(self.buffer[:2], "big")
            if len(self.buffer) < 2 + length:
                return None
            message, self.buffer = self.buffer[2:2 + length], self.buffer[2 + length:]
            try:
                decoded_packet = dns.decode_dns_message(message)
            except (ValueError, IndexError, struct.error):
                return self.unrecognized_data(message)
            self.logger.log(self.protocol_name + "." + self.logger.QUERY, self.transport,
                            extra={"query": decoded_packet})
            self.queue.put_nowait(message)
        return None

    async def answer_queries(self):
        """Forward the queries in order to the real resolver, over TCP too."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.config.get('target_dns', '127.0.0.1'), 53), RESOLVER_TIMEOUT)
        except (TimeoutError, OSError):
            self.transport.close()
            return
        try:
            while True:
                message = await self.queue.get()
                writer.write(len(message).to_bytes(2, "big") + message)
                length = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), RESOLVER_TIMEOUT), "big")
                answer = await asyncio.wait_for(reader.readexactly(length), RESOLVER_TIMEOUT)
                self.transport.write(length.to_bytes(2, "big") + answer)
        except (TimeoutError, OSError, asyncio.IncompleteReadError):
            self.transport.close()
        finally:
            writer.close()

    def connection_lost(self, exc) -> None:
        if self.task:
            self.task.cancel()
        self.transport.close()


class DnsHoneypot(BaseHoneypot):
    service_name = "dns"

    def __init__(self, config, logger, bindaddr):
        super().__init__(config, logger, bindaddr)
        # binaddr 0.0.0.0 is not accepted because real dns server is running on 127.0.0.1
        # so it mused be set in the conf file
        self.handler = self.factory(DnsTcpProtocol, config=config)
        self.handler_udp = self.factory(DnsUdpProtocol, config=config)
        self.udp_transport = None
        self.udp_protocol = None

    async def _start_server(self):
        loop = asyncio.get_running_loop()

        try:
            # Create UDP server
            self.udp_transport, self.udp_protocol = await loop.create_datagram_endpoint(self.handler_udp, 
                                        local_addr=(self.bindaddr, self.port))
            
            # Create TCP server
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
        # Close UDP transport if it exists
        if self.udp_transport:
            self.udp_transport.close()
            
        # Call parent's stop method to handle TCP server
        await super().stop()
