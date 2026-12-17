from datetime import UTC, datetime, timedelta

import pytest

from src.events import catalogue as events
from src.events.preview import LINE, preview
from src.events.store import resolve
from src.models import Device, EventSetting, EventState, LineSample, Notification, ScanSample, VisibilityWindow

NOW = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=10)


def test_preview_isolated_and_respects_history(db_session):
    for minute, failed in enumerate([True, True, False, True, True]):
        db_session.add(
            ScanSample(
                at=NOW + timedelta(minutes=minute), duration_seconds=1, failures={"WiFi": "error"} if failed else None
            )
        )
    setting = resolve(db_session, events.SCANNER_FAILING)
    result = preview(db_session, setting, {"failures": 2, "cooldown_minutes": 60}, 1)
    assert result["total"] == 2
    assert result["per_day"] == 2
    assert result["samples"] == 5
    assert preview(db_session, setting, {}, 7)["total"] == 0
    assert preview(db_session, setting, {"failures": 2, "cooldown_minutes": 0}, 1)["total"] == 3
    for model in [EventSetting, EventState, Notification]:
        assert db_session.query(model).count() == 0
    assert not preview(db_session, resolve(db_session, events.NEW_PORT), {}, 1)["replay"]


@pytest.mark.parametrize("key", sorted(LINE))
def test_line_preview(db_session, key):
    for i in range(3):
        db_session.add(
            LineSample(
                at=NOW + timedelta(minutes=i), router="test", online=True, dsl_up=True, uptime=10000 if i == 0 else 10
            )
        )
    result = preview(db_session, resolve(db_session, key), {}, 7)
    assert result["samples"] == 3
    if key == events.ROUTER_CHANGED:
        assert result["total"] == 1


def test_wifi_preview(db_session):
    setting = resolve(db_session, events.EVIL_TWIN)
    with pytest.raises(ValueError, match="network"):
        preview(db_session, setting, {}, 1)
    mac = "AA:BB:CC:DD:EE:FF"
    db_session.add(Device(mac_address=mac, device_type="wifi_ap", ssid="home"))
    db_session.add(VisibilityWindow(mac_address=mac, first_seen=NOW, last_seen=NOW))
    result = preview(db_session, setting, {"networks": [{"ssid": "home", "aps": ["12:34:56:78:90:12"]}]}, 1)
    assert result["total"] == 1
    assert "home" in result["latest"][0]
