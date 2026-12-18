"""Router and identification settings in config.yaml."""

from __future__ import annotations

import pytest

from src.config import AppConfig, IdentificationConfig, RouterConfig, load_config, validate_config


def _load(tmp_path, text: str) -> AppConfig:
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return load_config(str(path))


def test_defaults():
    config = AppConfig()
    assert config.routers == []
    assert config.identification == IdentificationConfig()
    assert config.identification.dhcp_listen and config.identification.wsd


def test_routers_and_identification_are_read(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_FRITZ_PASSWORD", "secret")
    config = _load(
        tmp_path,
        "routers:\n"
        "  - type: fritzbox\n    url: http://192.168.178.1:49000\n    username: ns\n"
        "    password_env: TEST_FRITZ_PASSWORD\n"
        "  - type: asuswrt\n    url: https://192.168.50.1:8443\n    username: admin\n"
        "    password: pw\n    name: ZenWiFi\n"
        "identification:\n  llmnr: false\n  dns_servers: [192.168.178.1]\n  reprobe_minutes: 5\n",
    )
    fritz, asus = config.routers
    assert (fritz.label, fritz.resolved_password(), fritz.verify_tls) == ("FRITZ!Box", "secret", False)
    assert (asus.label, asus.resolved_password()) == ("ZenWiFi", "pw")
    assert config.identification.llmnr is False
    assert config.identification.dns_servers == ["192.168.178.1"]
    assert config.identification.reprobe_minutes == 5
    assert config.identification.mdns_unicast is True


def test_missing_password_env_gives_empty_password(monkeypatch):
    monkeypatch.delenv("TEST_UNSET_PASSWORD", raising=False)
    assert (
        RouterConfig(type="fritzbox", url="http://fritz.box", password_env="TEST_UNSET_PASSWORD").resolved_password()
        == ""
    )


@pytest.mark.parametrize(
    ("router", "message"),
    [
        (RouterConfig(type="openwrt", url="http://192.168.1.1"), "type must be one of"),
        (RouterConfig(type="fritzbox", url="ftp://fritz.box"), "http:// or https://"),
        (RouterConfig(type="fritzbox", url="http://fritz.box", timeout_seconds=0), "timeout_seconds"),
    ],
)
def test_invalid_routers_are_rejected(router, message):
    config = AppConfig()
    config.routers = [router]
    with pytest.raises(ValueError, match=message):
        validate_config(config)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"timeout_seconds": 0}, "timeout_seconds"),
        ({"max_workers": 0}, "max_workers"),
        ({"reprobe_minutes": -1}, "reprobe_minutes"),
        ({"dns_servers": ["router.local"]}, "not an IP address"),
    ],
)
def test_invalid_identification_settings_are_rejected(changes, message):
    config = AppConfig()
    config.identification = IdentificationConfig(**changes)
    with pytest.raises(ValueError, match=message):
        validate_config(config)


def test_router_typos_are_reported(tmp_path, caplog):
    config = _load(tmp_path, "routers:\n  - type: fritzbox\n    url: http://fritz.box\n    pasword: x\n")
    # A broken config file falls back to defaults (existing behaviour) and logs why.
    assert config.routers == []
    assert "unknown keys: pasword" in caplog.text
