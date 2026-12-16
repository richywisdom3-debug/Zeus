"""Generic VPN manager: capability probes, config detection and clean state."""
from __future__ import annotations

import pytest

from zeus.vpn import VpnError, VpnManager


def test_capabilities_reports_tools_and_privilege(tmp_path):
    manager = VpnManager(tmp_path / "vpn")
    caps = manager.capabilities()
    assert caps["ok"] is True
    assert set(caps["tools"]) >= {"openvpn", "wg", "wg_quick", "ip", "tun"}
    assert isinstance(caps["can_create_tunnel"], bool)
    assert caps["privilege"] in {"root", "sudo -n", "needs password", "unavailable"}


def test_status_without_a_tunnel_is_not_running(tmp_path):
    manager = VpnManager(tmp_path / "vpn")
    status = manager.status()
    assert status["ok"] is True
    assert status["running"] is False
    assert status["pid"] == 0


def test_detect_kind_openvpn_and_wireguard(tmp_path):
    manager = VpnManager(tmp_path / "vpn")
    ovpn = tmp_path / "htb.ovpn"
    ovpn.write_text("client\ndev tun\nremote 1.2.3.4 1194\n", encoding="utf-8")
    wg = tmp_path / "wg0.conf"
    wg.write_text(
        "[Interface]\nPrivateKey = abc\n[Peer]\nEndpoint = 1.2.3.4:51820\n",
        encoding="utf-8")
    assert manager._detect_kind(ovpn) == "openvpn"
    assert manager._detect_kind(wg) == "wireguard"


def test_up_rejects_missing_config_and_unknown_kind(tmp_path):
    manager = VpnManager(tmp_path / "vpn")
    with pytest.raises(VpnError, match="not found"):
        manager.up(tmp_path / "missing.ovpn")
    config = tmp_path / "tunnel.ovpn"
    config.write_text("client\n", encoding="utf-8")
    with pytest.raises(VpnError, match="kind"):
        manager.up(config, kind="bogus")


def test_route_rejects_blank_target_and_down_without_state(tmp_path):
    manager = VpnManager(tmp_path / "vpn")
    with pytest.raises(VpnError, match="required"):
        manager.route("   ")
    result = manager.down()
    assert result["ok"] is True and result["stopped"] is False
