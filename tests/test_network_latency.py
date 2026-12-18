"""ICMP reply parsing and bounded measurement without network dependencies."""

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.network_discovery import NetworkDevice
from src.network_latency import PingResult, measure_network_latency, ping_latency, record_ping


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("Reply from 192.168.1.1: bytes=32 time<1ms TTL=128", (1.0, True, True, 128)),
        ("Antwort von 192.168.1.1: Bytes=32 Zeit=12ms TTL=64", (12.0, False, True, 64)),
        ("64 bytes from 192.168.1.1: icmp_seq=1 ttl=63 time=0.234 ms", (0.234, False, True, 63)),
        ("64 bytes: time=1,25 ms", (1.25, False)),
        ("Destination host unreachable.", (None, False)),
    ],
)
def test_reply_time_not_process_duration(output, expected):
    with patch("src.network_latency.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout=output)):
        assert ping_latency("192.168.1.1") == PingResult(*expected)


@pytest.mark.parametrize(
    ("system", "flags"), [("Windows", ["-n", "1", "-w", "1000"]), ("Linux", ["-n", "-c", "1", "-W", "1"])]
)
def test_single_ping_command(system, flags):
    with (
        patch("src.network_latency.platform.system", return_value=system),
        patch("src.network_latency.subprocess.run", return_value=SimpleNamespace(returncode=1)) as run,
    ):
        assert ping_latency("192.168.1.1") == PingResult(None)
        assert run.call_args.args[0] == ["ping", *flags, "192.168.1.1"]
        assert run.call_args.kwargs["timeout"] == 3


@pytest.mark.parametrize("error", [OSError(), subprocess.TimeoutExpired("ping", 3)])
def test_ping_failure(error):
    with patch("src.network_latency.subprocess.run", side_effect=error):
        assert ping_latency("192.168.1.1") == PingResult(None, attempted=False)


@pytest.mark.parametrize("address", ["example.com", "224.0.0.1", "0.0.0.0", "255.255.255.255", "::1", "--help"])
def test_only_literal_unicast_ipv4(address):
    with patch("src.network_latency.subprocess.run") as run:
        assert ping_latency(address) == PingResult(None, attempted=False)
        run.assert_not_called()


def test_duplicate_ips_probed_once_and_all_records_updated():
    devices = [
        NetworkDevice(ip_address="192.168.1.1", mac_address=mac) for mac in ("00:11:22:33:44:55", "00:11:22:33:44:66")
    ]
    with patch("src.network_latency.ping_latency", return_value=PingResult(1, True)) as ping:
        measure_network_latency(devices)
        ping.assert_called_once_with("192.168.1.1")
    assert all(device.ping_rtt_ms == 1 and device.ping_rtt_upper_bound for device in devices)
    assert all(device.ping_checked_at is not None for device in devices)
    assert all(device.ping_attempts == 1 and device.ping_replies == 1 for device in devices)
    measure_network_latency([])


def test_statistics_accumulate_without_counting_local_failures(in_memory_engine):
    from datetime import UTC, datetime

    from src.database import get_session
    from src.models import Device

    now = datetime.now(UTC)
    with get_session(in_memory_engine) as session:
        device = Device(mac_address="00:11:22:33:44:55", device_type="network")
        session.add(device)
        session.flush()
        assert device.ping_loss_percent is None
        for result in [PingResult(2), PingResult(None), PingResult(None, attempted=False), PingResult(4)]:
            record_ping(session, device, result, now)
    with get_session(in_memory_engine) as session:
        device = session.query(Device).one()
        assert device.ping_attempts == 3
        assert device.ping_replies == 2
        assert device.ping_loss_percent == 33.3
        assert device.ping_statistics_started_at.replace(tzinfo=UTC) == now


def test_atomic_updates_preserve_overlapping_observations(in_memory_engine):
    from datetime import UTC, datetime

    from sqlalchemy.orm import Session

    from src.database import get_session
    from src.models import Device, VisibilityWindow

    with get_session(in_memory_engine) as session:
        session.add(Device(mac_address="00:11:22:33:44:55", device_type="network"))
        now = datetime.now(UTC)
        session.add(VisibilityWindow(mac_address="00:11:22:33:44:55", first_seen=now, last_seen=now))
    with Session(in_memory_engine) as first, Session(in_memory_engine) as second:
        a = first.query(Device).one()
        b = second.query(Device).one()
        record_ping(first, a, PingResult(1), datetime.now(UTC))
        first.commit()
        record_ping(second, b, PingResult(None), datetime.now(UTC))
        second.commit()
    with get_session(in_memory_engine) as session:
        device = session.query(Device).one()
        assert device.ping_attempts == 2
        assert device.ping_replies == 1
        assert device.ping_loss_percent == 50

        window = session.query(VisibilityWindow).one()
        assert window.ping_attempts == 2
        assert window.ping_replies == 1
        assert window.ping_loss_percent == 50


def test_ping_counts_stay_in_their_visibility_window(in_memory_engine):
    from datetime import UTC, datetime, timedelta

    from src.database import get_session
    from src.device_tracker import update_visibility
    from src.models import Device, VisibilityWindow

    start = datetime.now(UTC) - timedelta(hours=2)
    with get_session(in_memory_engine) as session:
        device = Device(mac_address="00:11:22:33:44:55", device_type="network")
        session.add(device)
        session.flush()
        first, _, _ = update_visibility(session, device.mac_address, start)
        record_ping(session, device, PingResult(1), start, window=first)
        record_ping(session, device, PingResult(None), start + timedelta(seconds=30))
        second_time = start + timedelta(hours=1)
        second, _, _ = update_visibility(session, device.mac_address, second_time)
        record_ping(session, device, PingResult(2), second_time, window=second)
        # An out-of-window reachability attempt affects lifetime totals only.
        record_ping(session, device, PingResult(None), start + timedelta(hours=2))
    with get_session(in_memory_engine) as session:
        windows = session.query(VisibilityWindow).order_by(VisibilityWindow.first_seen).all()
        assert [(w.ping_attempts, w.ping_replies, w.ping_loss_percent) for w in windows] == [(2, 1, 50), (1, 1, 0)]
        assert session.query(Device).one().ping_attempts == 4


def test_window_lookup_obeys_configured_presence_gap(in_memory_engine):
    from datetime import UTC, datetime, timedelta

    from src.database import get_session
    from src.models import Device, VisibilityWindow

    now = datetime.now(UTC)
    with get_session(in_memory_engine) as session:
        device = Device(mac_address="00:11:22:33:44:55", device_type="network")
        window = VisibilityWindow(mac_address=device.mac_address, first_seen=now, last_seen=now)
        session.add_all([device, window])
        session.flush()
        record_ping(session, device, PingResult(1), now + timedelta(seconds=100), gap_seconds=30)
        record_ping(session, device, PingResult(1), now + timedelta(seconds=100), gap_seconds=120)
        assert window.ping_attempts == 1
        assert device.ping_attempts == 2


def test_each_check_is_kept_for_the_history(in_memory_engine):
    from datetime import UTC, datetime

    from src.database import get_session
    from src.models import Device, PingSample

    now = datetime(2030, 3, 4, 12, 0, tzinfo=UTC)
    with get_session(in_memory_engine) as session:
        device = Device(mac_address="00:11:22:33:44:55", device_type="network")
        session.add(device)
        session.flush()
        record_ping(session, device, PingResult(2.5), now)
        record_ping(session, device, PingResult(None), now)
        record_ping(session, device, PingResult(None, attempted=False), now)  # a local error is no lost ping
        record_ping(session, device, PingResult(7), now, attempts=4, replies=3)
        record_ping(session, device, PingResult(1), datetime(2030, 3, 4, 12, 5, tzinfo=UTC))  # the next 5 minutes
    with get_session(in_memory_engine) as session:
        first, second = session.query(PingSample).order_by(PingSample.at).all()
        assert (first.mac_address, first.seconds, first.at) == ("00:11:22:33:44:55", 300, datetime(2030, 3, 4, 12, 0))
        assert (first.attempts, first.replies, first.rtt_count, first.rtt_sum_ms, first.rtt_max_ms) == (6, 4, 2, 9.5, 7)
        assert (second.attempts, second.replies, second.rtt_max_ms) == (1, 1, 1)
