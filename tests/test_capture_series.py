from datetime import UTC, datetime, timedelta

from src.radio_diagnostics import CaptureDiagnostics, capture_series

START = datetime(2026, 1, 1, 12, tzinfo=UTC)


def _capture(seconds: int, retries: int, frames: int):
    sample = CaptureDiagnostics("radio", START + timedelta(seconds=seconds)).summary
    sample.frames = frames
    sample.data_management_frames = frames
    sample.retry_frames = retries
    return sample


def test_close_captures_are_combined_and_silence_breaks_the_line() -> None:
    data = capture_series([_capture(0, 0, 100), _capture(30, 30, 200), _capture(3600, 5, 50)], 180)
    assert data["frames"] == [150, None, 50]
    assert data["retry"] == [10, None, 10]  # 30 of 300 frames, not the mean of the two shares
    assert data["signal"] == [None, None, None]
