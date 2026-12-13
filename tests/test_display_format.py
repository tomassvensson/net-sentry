"""Port labels and browser-local time markup."""

from datetime import UTC, datetime, timedelta, timezone

from src.api import templates
from src.port_scanner import OpenPort


def test_port_label_omits_unknown_service_name():
    assert OpenPort(5001, "5001").label == "5001"
    assert OpenPort(22, "ssh").label == "22/ssh"
    assert OpenPort(8080, "").label == "8080"


def test_local_time_renders_utc_iso_for_the_browser():
    local_time = templates.env.filters["local_time"]
    naive_utc = datetime(2026, 12, 13, 8, 1, 5, 123456)
    html = str(local_time(naive_utc))
    assert 'class="local-time"' in html
    assert 'datetime="2026-12-13T08:01:05+00:00"' in html
    assert "2026-12-13 08:01:05 UTC" in html  # fallback text when JavaScript is off
    aware = datetime(2026, 12, 13, 9, 1, tzinfo=timezone(timedelta(hours=1)))
    assert 'datetime="2026-12-13T08:01:00+00:00"' in str(local_time(aware, "minute"))
    assert str(local_time(None)) == "—"


def test_time_marker_and_epoch_treat_naive_as_utc():
    assert templates.env.filters["time_marker"](datetime(2026, 1, 2, 3, 4, 5)) == "{t:2026-01-02T03:04:05+00:00}"
    assert templates.env.filters["epoch"](datetime(1970, 1, 1, 0, 1)) == 60
    assert templates.env.filters["iso_utc"](datetime(2026, 1, 2, tzinfo=UTC)) == "2026-01-02T00:00:00+00:00"
