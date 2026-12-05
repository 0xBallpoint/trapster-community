import asyncio
import logging

from cryptography import x509

from trapster.libs.tls import ensure_self_signed, server_context
from trapster.modules.ldap import LdapHoneypot, LdapProtocol


class LdapsProtocol(LdapProtocol):
    def __init__(self, config=None):
        super().__init__(config=config)
        self.protocol_name = "ldaps"


class LdapsHoneypot(LdapHoneypot):
    service_name = "ldaps"

    def __init__(self, config, logger, bindaddr="0.0.0.0"):
        super().__init__(config, logger, bindaddr)
        self.handler = self.factory(LdapsProtocol, config=config)

        # Configured key/certificate files when both exist, otherwise a self-signed pair
        cn = f"{config.get('hostname', 'DC01')}.{config.get('domain', 'corp.local')}"
        paths = ensure_self_signed(
            config.get("key") or "trapster/data/ssl/ldaps/key.pem",
            config.get("certificate") or "trapster/data/ssl/ldaps/certificate.pem",
            cn,
            extensions=[x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])],
        )
        self.tls = server_context(paths[1], paths[0]) if paths else None

    async def _start_server(self):
        if self.tls is None:
            logging.error(f"Service {self.service_name} not started on {self.bindaddr}:{self.port}: no certificate")
            return False

        loop = asyncio.get_running_loop()
        try:
            self.server = await loop.create_server(
                self.handler, host=self.bindaddr, port=self.port, ssl=self.tls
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
