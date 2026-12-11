"""Radio indicators preserve missing metadata and distinguish radar reports from guesses."""

from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest

from src.database import get_session
from src.models import RadioCapture, RadioEvent
from src.radio_diagnostics import CaptureDiagnostics, import_radar_events


def test_capture_counts_flags_and_noise_only_where_reported():
    scapy = pytest.importorskip("scapy.all")
    capture = CaptureDiagnostics("test", datetime.now(UTC))
    capture.observe(
        scapy.RadioTap(
            present="Flags+Channel+dBm_AntSignal+dBm_AntNoise",
            Flags=0,
            ChannelFrequency=2412,
            dBm_AntSignal=-40,
            dBm_AntNoise=-90,
        )
        / scapy.Dot11(type=2, FCfield="retry")
    )
    capture.observe(
        scapy.RadioTap(present="Flags+dBm_AntSignal", Flags="badFCS", dBm_AntSignal=-60)
        / scapy.Dot11(type=2, FCfield="retry")
    )
    capture.observe(scapy.RadioTap() / scapy.Dot11(type=1))
    row = capture.finish()
    assert row.frames == 3
    assert row.data_management_frames == 1
    assert row.retry_frames == 1
    assert row.flags_reported_frames == 2
    assert row.bad_fcs_frames == 1
    assert row.signal_avg_dbm == -50
    assert row.noise_avg_dbm == -90
    assert row.snr_avg_db == 50
    assert row.frequencies_mhz == "2412"


def test_missing_or_zero_driver_measurements_are_unknown():
    scapy = pytest.importorskip("scapy.all")
    capture = CaptureDiagnostics("test", datetime.now(UTC))
    capture.observe(
        scapy.RadioTap(present="Channel+dBm_AntSignal", ChannelFrequency=0, dBm_AntSignal=-70) / scapy.Dot11(type=0)
    )
    capture.observe(scapy.RadioTap(present="dBm_AntNoise", dBm_AntNoise=0) / scapy.Dot11(type=0))
    row = capture.finish()
    assert row.signal_avg_dbm == -70
    assert row.noise_avg_dbm is None
    assert row.snr_avg_db is None
    assert row.frequencies_mhz is None
    assert row.flags_reported_frames == 0


def test_monitor_summary_reaches_database(in_memory_engine):
    scapy = pytest.importorskip("scapy.all")
    from src.main import _ScanData, _store_scan_results
    from src.monitor_scanner import MonitorCapture, scan_monitor_mode

    packet = scapy.RadioTap() / scapy.Dot11(type=0, subtype=8, addr2="00:11:22:33:44:55") / scapy.Dot11Beacon()

    def sniff(**kwargs):
        kwargs["prn"](packet)

    with (
        patch("src.monitor_scanner._interface_problem", return_value=None),
        patch("scapy.all.sniff", side_effect=sniff),
    ):
        result = scan_monitor_mode("test", duration_seconds=0, channel_hop=False)
    assert isinstance(result, MonitorCapture)
    data = _ScanData()
    data.monitor_devices = result
    with get_session(in_memory_engine) as session:
        _store_scan_results(session, data, MagicMock(), MagicMock(), gap=300)
    with get_session(in_memory_engine) as session:
        assert session.query(RadioCapture).one().frames == 1


def test_radar_import_ignores_ambiguity_and_deduplicates(in_memory_engine):
    text = """Dec 11 11:12:13 kernel: Radar detected on channel 100
2026-12-11T11:13:00Z hostapd: DFS-RADAR-DETECTED channel=104
Dec 11 11:14:00 kernel: no radar detected
Dec 11 11:15:00 kernel: channel switch to 36
Dec 11 11:16:00 service: Game Radar enabled
Dec 11 11:17:00 kernel: radar_detected=0
Dec 11 11:18:00 kernel: radar_detected=false
Dec 11 11:19:00 service: Game Radar detected game servers
"""
    with get_session(in_memory_engine) as session:
        assert import_radar_events(session, text, "Router") == 2
    with get_session(in_memory_engine) as session:
        assert import_radar_events(session, text, "Router") == 0
        rows = session.query(RadioEvent).order_by(RadioEvent.id).all()
        assert [row.channel for row in rows] == [100, 104]
        assert rows[0].reported_time == "Dec 11 11:12:13"
        assert rows[1].reported_time == "2026-12-11T11:13:00Z"
