"""Logger setup from trapster.conf."""

from trapster.logger import set_logger


class Transport:
    def __init__(self, src_ip):
        self.src_ip = src_ip

    def get_extra_info(self, name):
        return {"sockname": ("10.0.0.1", 21), "peername": (self.src_ip, 40000)}[name]


def test_whitelisted_sources_are_not_logged():
    logger = set_logger({"id": "trapster-1", "whitelist_ips": ["192.0.2.10"]})

    assert logger.parse_log("ftp.connection", Transport("192.0.2.10")) is None
    assert logger.parse_log("ftp.connection", Transport("192.0.2.11"))["src_ip"] == "192.0.2.11"


def test_no_whitelist_logs_every_source():
    logger = set_logger({"id": "trapster-1"})

    assert logger.parse_log("ftp.connection", Transport("127.0.0.1"))["src_ip"] == "127.0.0.1"
