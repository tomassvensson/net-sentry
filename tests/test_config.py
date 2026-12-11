"""Tests for configuration module."""

import os
from unittest.mock import mock_open, patch

import pytest

from src.config import (
    AlertConfig,
    AppConfig,
    DatabaseConfig,
    MonitorModeConfig,
    ScanConfig,
    SnmpConfig,
    _apply_env_overrides,
    _parse_raw_config,
    load_config,
)


class TestScanConfigDefaults:
    """Tests for ScanConfig default values."""

    @pytest.mark.timeout(30)
    def test_defaults(self) -> None:
        config = ScanConfig()
        assert config.continuous is False
        assert config.interval_seconds == 60
        assert config.gap_seconds == 300
        assert config.wifi_enabled is True
        assert config.bluetooth_enabled is True
        assert config.arp_enabled is True
        assert config.mdns_enabled is True
        assert config.ssdp_enabled is True
        assert config.netbios_enabled is True
        assert config.snmp_enabled is False
        assert config.monitor_mode_enabled is False


class TestAppConfigDefaults:
    """Tests for AppConfig default values."""

    @pytest.mark.timeout(30)
    def test_defaults(self) -> None:
        config = AppConfig()
        assert isinstance(config.scan, ScanConfig)
        assert isinstance(config.snmp, SnmpConfig)
        assert isinstance(config.database, DatabaseConfig)
        assert isinstance(config.alert, AlertConfig)
        assert config.whitelist == []
        assert isinstance(config.monitor_mode, MonitorModeConfig)
        assert config.database.url == "sqlite:///net-sentry.db"
        assert config.snmp.timeout_seconds == pytest.approx(2.0)
        assert config.snmp.retries == 1
        assert config.snmp.max_hosts == 254
        assert config.snmp.subnet == ""


class TestParseRawConfig:
    """Tests for parsing raw YAML config dictionaries."""

    def test_network_ping_can_be_disabled(self) -> None:
        assert _parse_raw_config({"scan": {"network_ping_enabled": False}}).scan.network_ping_enabled is False

    @pytest.mark.timeout(30)
    def test_empty_dict(self) -> None:
        config = _parse_raw_config({})
        assert config.scan.continuous is False
        assert config.database.url == "sqlite:///net-sentry.db"

    @pytest.mark.timeout(30)
    def test_scan_section(self) -> None:
        raw = {"scan": {"continuous": True, "interval_seconds": 30}}
        config = _parse_raw_config(raw)
        assert config.scan.continuous is True
        assert config.scan.interval_seconds == 30
        assert config.scan.gap_seconds == 300  # default

    @pytest.mark.timeout(30)
    def test_database_section(self) -> None:
        raw = {"database": {"url": "sqlite:///test.db"}}
        config = _parse_raw_config(raw)
        assert config.database.url == "sqlite:///test.db"

    @pytest.mark.timeout(30)
    def test_alert_section(self) -> None:
        raw = {"alert": {"enabled": False, "log_file": "/tmp/alerts.log"}}
        config = _parse_raw_config(raw)
        assert config.alert.enabled is False
        assert config.alert.log_file == "/tmp/alerts.log"

    @pytest.mark.timeout(30)
    def test_whitelist_section(self) -> None:
        raw = {
            "whitelist": [
                {"mac_address": "AA:BB:CC:DD:EE:FF", "name": "My Phone", "trusted": True},
                {"mac_address": "11:22:33:44:55:66", "name": "Server"},
            ]
        }
        config = _parse_raw_config(raw)
        assert len(config.whitelist) == 2
        assert config.whitelist[0].mac_address == "AA:BB:CC:DD:EE:FF"
        assert config.whitelist[0].name == "My Phone"
        assert config.whitelist[1].name == "Server"

    @pytest.mark.timeout(30)
    def test_whitelist_skips_invalid(self) -> None:
        raw = {
            "whitelist": [
                {"name": "No MAC"},
                "not a dict",
                {"mac_address": "AA:BB:CC:DD:EE:FF", "name": "Valid"},
            ]
        }
        config = _parse_raw_config(raw)
        assert len(config.whitelist) == 1
        assert config.whitelist[0].name == "Valid"

    @pytest.mark.timeout(30)
    def test_snmp_section(self) -> None:
        raw = {"snmp": {"community": "private", "version": 3}}
        config = _parse_raw_config(raw)
        assert config.snmp.community == "private"
        assert config.snmp.version == 3

    @pytest.mark.timeout(30)
    def test_snmp_section_with_extended_fields(self) -> None:
        raw = {
            "snmp": {
                "enabled": True,
                "community": "private",
                "version": 2,
                "port": 1161,
                "timeout": 5,
                "retries": 3,
                "max_hosts": 32,
                "subnet": "192.168.1.0/24",
                "target_hosts": ["192.168.1.1"],
            }
        }
        config = _parse_raw_config(raw)
        assert config.snmp.enabled is True
        assert config.snmp.community == "private"
        assert config.snmp.port == 1161
        assert config.snmp.timeout_seconds == pytest.approx(5)
        assert config.snmp.retries == 3
        assert config.snmp.max_hosts == 32
        assert config.snmp.subnet == "192.168.1.0/24"
        assert config.snmp.target_hosts == ["192.168.1.1"]

    @pytest.mark.timeout(30)
    def test_removed_settings_are_ignored(self) -> None:
        """Configs written for older versions must keep loading."""
        raw = {
            "arp": {"max_concurrent": 5},
            "oui": {"auto_update": False},
            "alert": {"sound_enabled": True},
            "database": {"vacuum_on_cleanup": False},
            "monitor_mode": {"use_docker": False, "docker_image": "x"},
        }
        assert _parse_raw_config(raw).scan.wifi_enabled is True

    @pytest.mark.timeout(30)
    def test_monitor_mode_section(self) -> None:
        raw = {"monitor_mode": {"interface": "wlan1", "channel_hop": False}}
        config = _parse_raw_config(raw)
        assert config.monitor_mode.interface == "wlan1"
        assert config.monitor_mode.channel_hop is False

    def test_presence_watches_section(self) -> None:
        raw = {
            "presence_watches": [
                {
                    "hostname": "Mi-10T-Pro.fritz.box",
                    "name": "Xiaomi Mi 10T Pro",
                    "stable_minutes": 120,
                    "notify_on_appear": True,
                    "notify_on_disappear": False,
                },
            ]
        }
        config = _parse_raw_config(raw)
        assert len(config.presence_watches) == 1
        assert config.presence_watches[0].hostname == "Mi-10T-Pro.fritz.box"
        assert config.presence_watches[0].name == "Xiaomi Mi 10T Pro"
        assert config.presence_watches[0].stable_minutes == 120
        assert config.presence_watches[0].notify_on_appear is True
        assert config.presence_watches[0].notify_on_disappear is False

    def test_presence_watches_defaults(self) -> None:
        raw = {
            "presence_watches": [
                {"hostname": "phone.local"},
            ]
        }
        config = _parse_raw_config(raw)
        assert len(config.presence_watches) == 1
        assert config.presence_watches[0].stable_minutes == 180
        assert config.presence_watches[0].notify_on_appear is True
        assert config.presence_watches[0].notify_on_disappear is True

    def test_presence_watches_skips_invalid(self) -> None:
        raw = {
            "presence_watches": [
                {"name": "No hostname"},
                "not a dict",
                {"hostname": "valid.local", "name": "Valid"},
            ]
        }
        config = _parse_raw_config(raw)
        assert len(config.presence_watches) == 1
        assert config.presence_watches[0].hostname == "valid.local"


class TestApplyEnvOverrides:
    """Tests for environment variable overrides."""

    @pytest.mark.timeout(30)
    def test_database_url_override(self) -> None:
        config = AppConfig()
        with patch.dict(os.environ, {"DATABASE_URL": "sqlite:///env.db"}):
            result = _apply_env_overrides(config)
        assert result.database.url == "sqlite:///env.db"

    @pytest.mark.timeout(30)
    def test_scan_interval_override(self) -> None:
        config = AppConfig()
        with patch.dict(os.environ, {"BTWIFI_SCAN_INTERVAL": "120"}):
            result = _apply_env_overrides(config)
        assert result.scan.interval_seconds == 120

    @pytest.mark.timeout(30)
    def test_invalid_scan_interval(self) -> None:
        config = AppConfig()
        with patch.dict(os.environ, {"BTWIFI_SCAN_INTERVAL": "not_a_number"}):
            result = _apply_env_overrides(config)
        assert result.scan.interval_seconds == 60  # unchanged

    @pytest.mark.timeout(30)
    def test_continuous_override(self) -> None:
        config = AppConfig()
        with patch.dict(os.environ, {"BTWIFI_CONTINUOUS": "true"}):
            result = _apply_env_overrides(config)
        assert result.scan.continuous is True

    @pytest.mark.timeout(30)
    def test_gap_seconds_override(self) -> None:
        config = AppConfig()
        with patch.dict(os.environ, {"BTWIFI_GAP_SECONDS": "600"}):
            result = _apply_env_overrides(config)
        assert result.scan.gap_seconds == 600

    @pytest.mark.timeout(30)
    def test_invalid_gap_seconds(self) -> None:
        config = AppConfig()
        with patch.dict(os.environ, {"BTWIFI_GAP_SECONDS": "bad"}):
            result = _apply_env_overrides(config)
        assert result.scan.gap_seconds == 300


class TestLoadConfig:
    """Tests for full config loading."""

    @pytest.mark.timeout(30)
    def test_load_defaults_when_no_file(self) -> None:
        with patch("src.config.Path") as mock_path:
            mock_path.return_value.exists.return_value = False
            config = load_config("/nonexistent/config.yaml")
        assert isinstance(config, AppConfig)

    @pytest.mark.timeout(30)
    def test_load_from_yaml(self) -> None:
        yaml_content = "scan:\n  continuous: true\n  interval_seconds: 15\n"
        with (
            patch("src.config.Path") as mock_path,
            patch("builtins.open", mock_open(read_data=yaml_content)),
        ):
            mock_path.return_value.exists.return_value = True
            config = load_config("/some/config.yaml")
        assert config.scan.continuous is True
        assert config.scan.interval_seconds == 15

    @pytest.mark.timeout(30)
    def test_load_with_bad_yaml(self) -> None:
        with (
            patch("src.config.Path") as mock_path,
            patch("builtins.open", side_effect=OSError("Cannot read")),
        ):
            mock_path.return_value.exists.return_value = True
            config = load_config("/bad/config.yaml")
        assert isinstance(config, AppConfig)  # Should use defaults


class TestJwtSecretPrivacy:
    @pytest.mark.parametrize("configured_key", ["change-me-in-production-use-env-var", ""])
    def test_generated_signing_key_stays_in_memory(self, configured_key, tmp_path, monkeypatch, caplog) -> None:
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("NET_SENTRY_JWT_SECRET", raising=False)
        monkeypatch.delenv("BTWIFI_JWT_SECRET", raising=False)
        path = tmp_path / "config.yaml"
        original = f'api:\n  jwt_secret: "{configured_key}"\n'
        path.write_text(original, encoding="utf-8")

        first = load_config(str(path))
        second = load_config(str(path))

        assert len(first.api.jwt_secret) >= 43
        assert first.api.jwt_secret != configured_key
        assert second.api.jwt_secret == first.api.jwt_secret
        assert path.read_text(encoding="utf-8") == original
        assert list(tmp_path.iterdir()) == [path]
        assert first.api.jwt_secret not in caplog.text

    def test_environment_signing_key_is_preserved_without_persistence(self, tmp_path, monkeypatch) -> None:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("NET_SENTRY_JWT_SECRET", "operator-managed-test-signing-key")
        path = tmp_path / "config.yaml"
        original = "api:\n  auth_enabled: true\n"
        path.write_text(original, encoding="utf-8")
        with patch("src.config._process_jwt_secret", side_effect=AssertionError("must not generate a key")):
            config = load_config(str(path))
        assert config.api.jwt_secret == "operator-managed-test-signing-key"
        assert path.read_text(encoding="utf-8") == original
