"""Native callback listener and payload staging."""
from __future__ import annotations

import socket
import time

from zeus.engine_service import EngineService


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_session(svc, timeout: float = 4.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = svc.listener_status()
        if status["sessions"]:
            return status
        time.sleep(0.05)
    return svc.listener_status()


def test_listener_binds_without_nc_and_captures_traffic(tmp_path):
    svc = EngineService(tmp_path / "data", tmp_path / "data" / "zeus.db")
    try:
        port = _free_port()
        started = svc.start_listener(port=port, bind_host="127.0.0.1")
        assert started["ok"] is True, started
        assert started["host"] == "127.0.0.1"
        assert started["port"] == port

        client = socket.create_connection(("127.0.0.1", port), timeout=4)
        try:
            client.sendall(b"whoami\n")
            status = _wait_session(svc)
            assert status["running"] is True
            assert status["sessions"], "accepted callback was not registered"
            session_id = status["sessions"][0]["id"]

            deadline = time.monotonic() + 4.0
            received = ""
            while time.monotonic() < deadline and "whoami" not in received:
                received = svc.listener_received(session_id)
                time.sleep(0.05)
            assert "whoami" in received

            assert svc.listener_send(session_id, "id")["ok"] is True
            client.settimeout(4)
            assert client.recv(64) == b"id\n"
        finally:
            client.close()

        stopped = svc.stop_listener()
        assert stopped["ok"] is True
        assert svc.listener_status()["running"] is False
    finally:
        svc.close()


def test_listener_refuses_an_occupied_port_instead_of_claiming_success(tmp_path):
    svc = EngineService(tmp_path / "data", tmp_path / "data" / "zeus.db")
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        result = svc.start_listener(port=port, bind_host="127.0.0.1")
        assert result["ok"] is False
        assert "cannot bind" in result["message"]
        assert svc.listener_status()["running"] is False
    finally:
        blocker.close()
        svc.close()


def test_staged_payloads_use_the_right_file_extension(tmp_path):
    factory = __import__("zeus.engine_service", fromlist=["EngineService"])._load_engine(
        __import__("zeus.constants", fromlist=["engine_path"]).engine_path())
    pf = factory.PayloadFactory("203.0.113.9", 4444)
    paths = pf.write_all(stage=tmp_path)
    suffixes = {p.name.split(".")[-1] for p in paths}
    assert "ps1" in suffixes
    assert "py" in suffixes
    assert "php" in suffixes
    assert "sh" in suffixes
    assert "built-in" in pf.render()
