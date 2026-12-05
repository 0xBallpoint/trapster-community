from trapster.modules.http import HttpHandler, HttpHoneypot, HeaderCapitalizationMiddleware

import asyncio
from fastapi import Request
from pathlib import Path
import datetime
from trapster.libs.tls import ensure_files, make_cert, past_date, snakeoil

from cryptography import x509
from cryptography.x509.oid import NameOID


class HttpsHandler(HttpHandler):
    def __init__(self, config=None, logger=None):
        super().__init__(config, logger)
        self.protocol_name = "https"

class HttpsHoneypot(HttpHoneypot):
    """common class to all trapster instance"""
    service_name = "https"

    def __init__(self, config, logger, bindaddr="0.0.0.0"):
        super().__init__(config, logger, bindaddr)
        self.handler = HttpsHandler(config=config, logger=logger)
        self.COUNTRY_NAME = config.get("country_name") or None
        self.STATE_OR_PROVINCE_NAME = config.get("state_or_province_name") or None
        self.LOCALITY_NAME = config.get("locality_name") or None
        self.ORGANIZATION_NAME = config.get("organization_name") or None
        self.COMMON_NAME = config.get("common_name") or "server.internal"
        self.NOT_VALID_BEFORE = config.get("not_valid_before")
        self.NOT_VALID_AFTER = config.get("not_valid_after")

        self.key_path = Path(config.get("key") or "trapster/data/ssl/https/key.pem")
        self.certificate_path = Path(config.get("certificate") or "trapster/data/ssl/https/certificate.pem")

        custom = ("country_name", "state_or_province_name", "locality_name", "organization_name",
                  "common_name", "not_valid_before", "not_valid_after", "key", "certificate")
        paths = None if any(config.get(k) for k in custom) else snakeoil(config)
        if paths:
            # Default: Apache's default-ssl site, with the host's snakeoil certificate
            self.key_path, self.certificate_path = map(Path, paths)
        else:
            self.generate_certificate()
    
    async def _start_server(self):
        # TLS via Hypercorn. http_version: "2" enables ALPN h2 (falling back to
        # http/1.1); otherwise http/1.1 only. The per-request middleware adapts
        # casing/Date to whichever protocol the client negotiates.
        config = self._hypercorn_config()
        config.certfile = str(self.certificate_path)
        config.keyfile = str(self.key_path)
        # nginx's default (Apache's is close): Hypercorn's own "ECDHE+AESGCM" refuses the
        # classic suites that scanners such as nmap offer, so the port didn't even look like TLS
        config.ciphers = "HIGH:!aNULL:!MD5"
        config.alpn_protocols = ["h2", "http/1.1"] if self.handler.http2 else ["http/1.1"]
        return await self._serve_hypercorn(config)

    def generate_certificate(self):
        '''
        Use the configured key/certificate files when both already exist.
        Otherwise generate a self-signed pair from the configured fields (and write it to those paths).
        '''
        def generate():
            attributes = [
                (NameOID.COUNTRY_NAME, self.COUNTRY_NAME),
                (NameOID.STATE_OR_PROVINCE_NAME, self.STATE_OR_PROVINCE_NAME),
                (NameOID.LOCALITY_NAME, self.LOCALITY_NAME),
                (NameOID.ORGANIZATION_NAME, self.ORGANIZATION_NAME),
                (NameOID.COMMON_NAME, self.COMMON_NAME),
            ]
            cert, key = make_cert(
                x509.Name([x509.NameAttribute(oid, value) for oid, value in attributes if value]),
                not_before=datetime.datetime.fromisoformat(self.NOT_VALID_BEFORE) if self.NOT_VALID_BEFORE else past_date(30, 700),
                not_after=datetime.datetime.fromisoformat(self.NOT_VALID_AFTER) if self.NOT_VALID_AFTER else None,
                extensions=[x509.SubjectAlternativeName([x509.DNSName('localhost')])],
            )
            return key, cert

        paths = ensure_files(self.key_path, self.certificate_path, generate)
        if paths:
            self.key_path, self.certificate_path = map(Path, paths)
