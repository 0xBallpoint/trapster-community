import logging

from cryptography import x509

from trapster.libs.tls import TLSServerProtocol, ensure_self_signed, server_context
from trapster.modules.ldap import LdapHoneypot, LdapProtocol


class LdapsProtocol(LdapProtocol):
    def __init__(self, config=None):
        super().__init__(config=config)
        self.protocol_name = "ldaps"


class LdapsHoneypot(LdapHoneypot):
    service_name = "ldaps"

    def __init__(self, config, logger, bindaddr="0.0.0.0"):
        super().__init__(config, logger, bindaddr)

        # Configured key/certificate files when both exist, otherwise a self-signed pair
        cn = f"{config.get('hostname', 'DC01')}.{config.get('domain', 'corp.local')}"
        paths = ensure_self_signed(
            config.get("key") or "trapster/data/ssl/ldaps/key.pem",
            config.get("certificate") or "trapster/data/ssl/ldaps/certificate.pem",
            cn,
            extensions=[x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])],
        )
        self.tls = server_context(paths[1], paths[0]) if paths else None
        make_ldaps = self.factory(LdapsProtocol, config=config)
        self.handler = lambda: TLSServerProtocol(make_ldaps(), self.tls)

    async def _start_server(self):
        if self.tls is None:
            logging.error(f"Service {self.service_name} not started on {self.bindaddr}:{self.port}: no certificate")
            return False
        return await super()._start_server()
