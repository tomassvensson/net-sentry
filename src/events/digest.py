"""The daily digest of low-priority alerts."""

from datetime import timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from src.events.catalogue import KIND_PREFIX
from src.events.facts import CycleFacts
from src.events.store import Alerting
from src.models import Notification
from src.notification_channels import DIGESTED, HELD_FOR_DIGEST
from src.presence_calendar import as_utc

_LISTED = 25
_LINE = 100


def check_digest(alerting: Alerting, facts: CycleFacts) -> None:
    """Send what was held, once a day from the chosen hour on."""
    try:
        zone = ZoneInfo(alerting.setting.timezone) if alerting.setting.timezone else None
    except (ZoneInfoNotFoundError, ValueError):
        zone = None
    local = as_utc(alerting.now).astimezone(zone)
    # The digest day runs from the chosen hour to the same hour on the next day.
    day = local.date()
    if local.hour < alerting.options["hour"]:
        day -= timedelta(days=1)
    state = alerting.get("day")
    alerting.put("day", {"day": day.isoformat()})
    if state is None or state["day"] >= day.isoformat():
        return
    held = (
        alerting.session.query(Notification)
        .filter(Notification.kind.startswith(KIND_PREFIX, autoescape=True), Notification.delivery == HELD_FOR_DIGEST)
        .order_by(Notification.id)
        .all()
    )
    if not held:
        return
    lines = []
    for item in held[-_LISTED:]:
        when = as_utc(item.created_at).astimezone(zone)
        lines.append(f"{when:%a %H:%M} {item.title}"[:_LINE])
    while sum(len(line) + 1 for line in lines) > 1400:
        lines.pop(0)
    if len(lines) < len(held):
        lines.insert(0, f"({len(held) - len(lines)} earlier ones are only in the history on the Alerts page)")
    for item in held:
        item.delivery = DIGESTED
    noun = "alert" if len(held) == 1 else "alerts"
    alerting.alert(f"digest|{day}", f"Daily digest: {len(held)} {noun}", "\n".join(lines))
