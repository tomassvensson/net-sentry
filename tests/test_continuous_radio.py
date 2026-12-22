"""Synthetic monitor intervals and aggregate reporting."""

from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest

from src.config import AppConfig
from src.continuous_radio import RadioWorker, Window
from src.models import RadioCapture
from src.monitor_scanner import live_radio
from src.probe_history import coverage
from src.wifi_metadata import _radio_traits, _wps_fields


def test_capabilities_and_primary_device_type():
    assert _radio_traits(255, bytes([108])) == ["EHT (Wi-Fi 7)"]
    assert _radio_traits(255, bytes([35])) == ["HE (Wi-Fi 6)"]
    assert _radio_traits(59, bytes([81, 115, 131])) == ["2.4 GHz", "5 GHz", "6 GHz"]
    assert _radio_traits(1, bytes([130, 12])) == ["1 Mbps", "6 Mbps"]
    assert _wps_fields(bytes.fromhex("0050f20410540008000a0050f2040001"))["wps_type"] == "Telephone"


def test_capture_rotates_without_double_counting():
    scapy = pytest.importorskip("scapy.all")
    pkt = (
        scapy.RadioTap(present="dBm_AntSignal", dBm_AntSignal=-47)
        / scapy.Dot11(type=0, subtype=4, addr2="02:00:00:00:00:01")
        / scapy.Dot11ProbeReq()
        / scapy.Dot11Elt(ID=0, info=b"")
        / scapy.Dot11Elt(ID=3, info=bytes([6]))
    )
    window = Window("test")
    for _ in range(2):
        window.packet(scapy.RadioTap(bytes(pkt)))
    first = window.take()
    assert first.diagnostics.probe_stats == {"requests": 2, "responses": 0, "signals": {"-50": 2}, "channels": {"6": 2}}
    assert window.take().diagnostics.frames == 0
    save = Mock()
    worker = RadioWorker(AppConfig(), save)
    worker.publish(first)
    save.assert_called_once_with(first)
    assert worker.drain() == first
    assert not worker.drain()


def test_coverage_counts_overlap_once(monkeypatch):
    now = datetime.now(UTC)
    monkeypatch.setitem(live_radio, "started", now - timedelta(seconds=90))
    good = RadioCapture(
        started_at=now - timedelta(seconds=180), completed_at=now - timedelta(seconds=60), status="complete"
    )
    failed = RadioCapture(started_at=now - timedelta(seconds=900), completed_at=now, status="failed")
    assert coverage([good, failed], now) == 20
