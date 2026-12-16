"""Rounding of numbers shown in the device table."""

import pytest

from src.number_format import compact_loss, compact_number


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (-85.0, "-85"),
        (59.5, "60"),
        (20.5, "21"),
        (-85.5, "-86"),
        (20.45, "20"),
        (123.4, "123"),
        (15.34, "15.3"),
        (19.94, "19.9"),
        (19.95, "20"),
        (-19.96, "-20"),
        (3.25, "3.3"),
        (3.04, "3.0"),
        (0.43, "0.4"),
        (5.0, "5"),
        (100.0, "100"),
        (0.0, "0"),
        (-0.04, "0"),
    ],
)
def test_compact_number(value, text) -> None:
    assert compact_number(value) == text


@pytest.mark.parametrize(
    ("attempts", "replies", "text"),
    [
        (10, 10, "0"),
        (10, 0, "100"),
        (200, 81, "60"),  # 59.5
        (300, 299, "0.3"),
        (10_000, 9_999, "<0.1"),
        (10_000, 4, ">99"),
        (100, 1, "99"),
        (10_000, 7_955, "20"),  # 20.45: rounded once, not via 20.5
    ],
)
def test_compact_loss(attempts, replies, text) -> None:
    assert compact_loss(attempts, replies) == text
