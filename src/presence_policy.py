"""Freshness and confidence are independent. Scores rank evidence, not probabilities."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from src.models import Device
from src.presence_calendar import as_utc

PROFILES = {"standard": 1.0, "phone": 2.0, "computer": 0.75, "wearable": 1.5, "iot": 3.0}
# Lifetime in seconds and relative confidence.
SOURCES = {
    "Wi-Fi association": (360, 100),
    "LAN association": (360, 95),
    "Latency response": (180, 90),
    "Ping reply": (120, 90),
    "Ping sweep": (120, 90),
    "NetBIOS reply": (120, 85),
    "Bluetooth": (90, 80),
    "Wi-Fi frame": (90, 75),
    "Wi-Fi access point": (150, 80),
    "mDNS": (180, 65),
    "SSDP": (180, 65),
    "IPv4 neighbour": (60, 40),
    "IPv6 neighbour": (60, 40),
}


class Preferences(BaseModel):
    profile: Literal["standard", "phone", "computer", "wearable", "iot"] = "standard"
    minimum: int = Field(default=40, ge=1, le=100)
    scale: int = Field(default=100, ge=10, le=1000)
    battery: bool = False
    threshold: int = Field(default=0, ge=0, le=100)


def _signals(data: dict[str, Any]) -> list[tuple[str, str, float]]:
    rows = [(key, key, stamp) for key, stamp in data.get("signals", {}).items()]
    for router, box in data.get("routers", {}).items():
        if box.get("confirmed"):
            kind = f"{box['link']} association"
            rows.append((f"{router} · {kind}", kind, box["confirmed"]))
        if box.get("measured"):
            rows.append((f"{router} · latency response", "Latency response", box["measured"]))
    return rows


def decision(device: Device, now: datetime | None = None) -> dict[str, Any]:
    current = as_utc(now or datetime.now(UTC)).timestamp()
    data = device.observations or {}
    prefs = Preferences.model_validate(device.preferences or {})
    offline = data.get("offline") or 0
    rows: list[dict[str, Any]] = []
    for name, kind, stamp in _signals(data):
        ttl, score = SOURCES.get(kind, (90, 40))
        expires = stamp + ttl * PROFILES[prefs.profile] * prefs.scale / 100
        reason = "Current"
        if stamp > current:
            reason = "Future timestamp"
        elif stamp < offline:
            reason = "Superseded by offline poll"
        elif score < prefs.minimum:
            reason = "Below confidence minimum"
        elif expires <= current:
            reason = "Expired"
        rows.append(
            {
                "name": name,
                "at": datetime.fromtimestamp(stamp, UTC),
                "until": datetime.fromtimestamp(expires, UTC),
                "score": score,
                "reason": reason,
            }
        )
    rows.sort(key=lambda r: r["at"], reverse=True)
    valid = [r for r in rows if r["reason"] == "Current"]
    best = max(valid, key=lambda r: r["score"], default=None)
    label = "Unknown"
    reason = "No current evidence meets this policy."
    if best:
        label = "Present" if best["score"] >= 75 else "Possible"
        reason = f"{best['name']} ({best['score']}/100)"
    elif any(
        box.get("online") is False and 0 <= current - box["checked"] < 360 for box in data.get("routers", {}).values()
    ):
        label = "Offline"
        reason = "Router reported offline within six minutes."
    return {"label": label, "reason": reason, "rows": rows, "last": valid[0]["at"] if valid else None, "prefs": prefs}
