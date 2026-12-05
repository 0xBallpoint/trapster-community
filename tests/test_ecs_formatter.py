from trapster.logger.formatters import EcsFormatter


def event(extra):
    return {"logtype": "rdp.login", "src_ip": "10.0.0.50", "dst_ip": "10.0.0.10", "src_port": 49152,
            "dst_port": 3389, "timestamp": "2026-05-08 10:00:00.123456", "data": "", "extra": extra}


def test_ntlm_login_domain():
    ecs = EcsFormatter("trapster-1").format(event({"username": "alice", "domain": "CORP", "password": "alice::CORP:..."}))
    assert ecs["user"] == {"name": "alice", "domain": "CORP"}
    assert ecs["source"]["user"] == {"name": "alice", "domain": "CORP"}
    assert ecs["trapster"]["login"] == {"username": "alice", "domain": "CORP", "password": "alice::CORP:..."}
    assert "rdp" not in ecs["trapster"]  # nothing left for trapster.rdp.*


def test_login_without_domain():
    ecs = EcsFormatter("trapster-1").format(event({"username": "admin", "password": "admin"}))
    assert ecs["user"] == {"name": "admin"}
    assert ecs["trapster"]["login"] == {"username": "admin", "password": "admin"}
