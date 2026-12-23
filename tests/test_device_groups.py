import json
from datetime import UTC, datetime, timedelta

import pytest

from src.config import AppConfig
from src.database import get_session, init_database
from src.device_groups import member_changes, mqtt_messages, rule_holds
from src.models import CollectorRun, Device, DeviceGroup, Notification, VisibilityWindow
from src.notifications import evaluate_notifications

NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
ANNA, BEN = "02:00:00:00:00:0A", "02:00:00:00:00:0B"


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ("any", [0, 1, 1, 1]),
        ("all", [0, 0, 0, 1]),
        ("none", [1, 0, 0, 0]),
        ("at_least", [0, 0, 1, 1]),
        ("majority", [0, 0, 1, 1]),
    ],
)
def test_rules_for_three_devices(rule: str, expected: list[int]) -> None:
    assert [rule_holds(rule, present, 3, 2) for present in range(4)] == [bool(value) for value in expected]


def _naive(value: datetime) -> datetime:
    return value.replace(tzinfo=None)


def test_member_changes(db_session):
    def ago(minutes):
        return _naive(NOW - timedelta(minutes=minutes))

    for start, end in [(3000, 60), (5, 0)]:
        db_session.add(CollectorRun(started_at=ago(start), last_heartbeat_at=ago(end), interval_seconds=60))
    for mac, first, last in [(ANNA, 1500, 1445), (ANNA, 120, 110), (ANNA, 100, 65), (BEN, 90, 85)]:
        db_session.add(VisibilityWindow(mac_address=mac, first_seen=ago(first), last_seen=ago(last)))
    db_session.flush()
    # Anna leaves just inside the day, returns and remains present across the collector outage.
    assert member_changes(db_session, NOW, 1, 15) == {ANNA: 2, BEN: 2}
    assert member_changes(db_session, NOW, 7, 15) == {ANNA: 3, BEN: 2}
    assert member_changes(db_session, NOW, 1, 60) == {ANNA: 2, BEN: 1}


def test_nobody_home_and_back(tmp_path) -> None:
    engine = init_database("sqlite:///" + (tmp_path / "groups.db").as_posix())
    config = AppConfig()
    with get_session(engine) as session:
        run = CollectorRun(
            started_at=_naive(NOW - timedelta(hours=2)), last_heartbeat_at=_naive(NOW), interval_seconds=60
        )
        session.add(run)
        for mac in (ANNA, BEN):
            session.add(Device(mac_address=mac, device_type="network", device_name=mac[-2:]))
            session.add(VisibilityWindow(mac_address=mac, first_seen=_naive(NOW), last_seen=_naive(NOW)))
        session.add(DeviceGroup(name="Nobody home", members=[ANNA, BEN], rule="none", away_after_minutes=15))
        session.flush()

        def check(minutes: int) -> tuple[bool, list[str]]:
            run.last_heartbeat_at = _naive(NOW + timedelta(minutes=minutes))
            session.flush()
            evaluate_notifications(session, NOW + timedelta(minutes=minutes))
            group = session.query(DeviceGroup).one()
            return group.state["active"], [n.kind for n in session.query(Notification).order_by(Notification.id)]

        assert check(1) == (False, [])  # the first check never notifies
        assert check(10) == (False, [])
        assert check(20) == (True, ["group_on"])
        sent = {m["topic"]: m["payload"] for m in mqtt_messages(session, config, NOW + timedelta(minutes=20))}
        assert sent["net-sentry/groups/1/state"] == "ON"
        assert json.loads(sent["homeassistant/binary_sensor/net_sentry_group_1/config"])["expire_after"] == 180
        # A stopped collector publishes nothing, so Home Assistant sees neither arrival nor departure.
        assert mqtt_messages(session, config, NOW + timedelta(hours=1)) == []

        session.add(
            VisibilityWindow(
                mac_address=BEN,
                first_seen=_naive(NOW + timedelta(minutes=30)),
                last_seen=_naive(NOW + timedelta(minutes=30)),
            )
        )
        assert check(30) == (False, ["group_on", "group_off"])
    engine.dispose()
