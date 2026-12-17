"""Numbers for the device table, without false precision.

One decimal below 20 and none from 20 up, so about two significant figures, or three where the first digit
is 1 ("slide-rule accuracy"). Halves round away from zero (59.5 -> 60, -85.5 -> -86), unlike Python's
formatting, and whole numbers get no decimal (-85.0 -> -85).
"""

from decimal import ROUND_HALF_UP, Decimal

_WHOLE_FROM = 20


def compact_number(value: float) -> str:
    """``59.5`` -> ``60``, ``15.34`` -> ``15.3``, ``-85.0`` -> ``-85``."""
    number = Decimal(str(value))
    whole = number == number.to_integral_value() or abs(number) >= _WHOLE_FROM
    shown = number.quantize(Decimal("1") if whole else Decimal("0.1"), rounding=ROUND_HALF_UP)
    if abs(shown) >= _WHOLE_FROM:  # 19.96 -> 20, not 20.0
        shown = shown.quantize(Decimal("1"))
    return "0" if shown == 0 else str(shown)


def compact_loss(attempts: int, replies: int) -> str:
    """Ping loss in percent; 0 and 100 only when exactly none or all replies were missing."""
    lost = attempts - replies
    percent = 100 * lost / attempts
    if lost > 0 and percent < 0.05:
        return "<0.1"
    if lost < attempts and percent >= 99.5:
        return ">99"
    return compact_number(percent)
