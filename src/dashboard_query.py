"""Filtering, sorting and pagination shared by both dashboard views."""

from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import Session, aliased

from src.categorizer import CATEGORY_LABELS
from src.device_addresses import addresses_by_mac, shown_addresses
from src.device_filter import DeviceFilter, hidden_condition
from src.device_status import TRUST_STATUSES
from src.history import queries as history
from src.models import (
    Device,
    PresenceWatch,
    SavedFilter,
    VisibilityWindow,
)

_DASHBOARD_PAGE_SIZE = 50
_NOT_MERGED = Device.merged_into.is_(None)


def _ping_loss_order(model: type[Device] | type[VisibilityWindow], order: str) -> tuple[Any, ...]:
    """Sort measured loss globally, with unknown outcomes last in both directions."""
    loss = 100.0 * (model.ping_attempts - model.ping_replies) / func.nullif(model.ping_attempts, 0)
    return ((model.ping_attempts > 0).desc(), loss.asc() if order == "asc" else loss.desc())


def sort_query(sorts: dict[str, str], key: str = "", initial: str = "asc") -> str:
    """Encode validated keys in priority order, optionally applying a heading click."""
    chosen = sorts.copy()
    if key:
        chosen[key] = ("desc" if chosen[key] == "asc" else "asc") if key in chosen else initial
    return "&".join(f"sort={column}&order={direction}" for column, direction in chosen.items())


def _ip_sorted_page(
    session: Session, query: Any, page: int, order: str, before: list[Any], after: list[Any]
) -> list[int]:
    """Rank the keys before IP in SQL. A stable numeric IP sort keeps later keys within ties."""
    stored = addresses_by_mac(session)
    rank = func.dense_rank().over(order_by=before)
    devices = query.with_entities(Device.id, Device.mac_address, Device.ip_address, rank).order_by(*after)
    ranked: list[tuple[int, int, int, int]] = []
    for device_id, mac, primary, group in devices:
        try:
            address = ip_address(shown_addresses(primary, stored.get(mac, [])).first or "")
        except ValueError:
            ranked.append((group, 7, 0, device_id))  # missing after both IPv4 and IPv6
        else:
            number = int(address)
            ranked.append((group, address.version, number if order == "asc" else -number, device_id))
    ranked.sort(key=lambda row: row[:3])
    start = (page - 1) * _DASHBOARD_PAGE_SIZE
    return [row[3] for row in ranked[start : start + _DASHBOARD_PAGE_SIZE]]


def _dashboard_context(
    session: Session, page: int, sorts: dict[str, str], device_filter: DeviceFilter | None = None, *, restore: str = ""
) -> dict[str, Any]:
    """Share filtering, ordering and pagination between full-page and fragment rendering."""
    device_filter = device_filter or DeviceFilter()
    now = datetime.now(UTC)
    total = session.query(func.count(Device.id)).filter(_NOT_MERGED).scalar() or 0
    base, latest = _devices_with_latest(session)
    query = device_filter.apply(base, latest, now)
    shown = query.order_by(None).count()
    hidden = base.filter(hidden_condition(latest)).order_by(None).count()
    row_ids = restore.split(",")
    valid = len(row_ids) <= _DASHBOARD_PAGE_SIZE and all(
        value.isascii() and value.isdecimal() and len(value) <= 18 for value in row_ids
    )
    before_ip: list[Any] = []
    ordering: list[Any] = []
    if not sorts:
        ordering.append(Device.updated_at.desc())
    for key, direction in sorts.items():
        if key == "ip":
            before_ip, ordering = ordering, []
        elif key == "ping_loss":
            ordering.extend(_ping_loss_order(Device, direction))
        else:
            ordering.extend(_device_column_order(latest, key, direction))
    ordering.append(Device.id.asc())  # break ties only after every selected column
    if valid or "ip" in sorts:
        ids = (
            [int(value) for value in row_ids]
            if valid
            else _ip_sorted_page(session, query, page, sorts["ip"], before_ip, ordering)
        )
        position = {device_id: index for index, device_id in enumerate(ids)}
        devices = sorted(query.filter(Device.id.in_(ids)).all(), key=lambda row: position[row[0].id])
    else:
        devices = query.order_by(*ordering).offset((page - 1) * _DASHBOARD_PAGE_SIZE).limit(_DASHBOARD_PAGE_SIZE).all()
    macs = [device.mac_address for device, _ in devices]
    stored = addresses_by_mac(session, macs)
    # Decide across the whole dashboard, so pagination cannot hide a second AP.
    wifi_now = history.current_wifi(session, None, now)
    probe_now = history.current_probe_signal(session, macs, now)
    rows = [
        {
            "device": device,
            "window": window,
            "addresses": shown_addresses(device.ip_address, stored.get(device.mac_address, [])),
            "wifi_now": wifi_now.get(device.mac_address),
            "probe_now": probe_now.get(device.mac_address),
            "hidden": device.hidden_at is not None and (window is None or window.first_seen <= device.hidden_at),
        }
        for device, window in devices
    ]
    has_default = session.query(SavedFilter.id).filter_by(is_default=True).first() is not None
    filter_query = device_filter.query_string() or ("show=all" if has_default else "")
    return {
        "total_devices": total,
        "shown_devices": shown,
        "hidden_devices": hidden,
        "devices": rows,
        "show_ap_names": len({sample.via for sample in wifi_now.values() if sample.via}) > 1,
        "page": page,
        "pages": (shown + _DASHBOARD_PAGE_SIZE - 1) // _DASHBOARD_PAGE_SIZE,
        "device_filter": device_filter,
        # Prefix for the table's own links, so sorting and paging keep the filter.
        "filter_prefix": filter_query + "&" if filter_query else "",
        "sorts": sorts,
        "sort_query": sort_query,
        "ordering": sort_query(sorts) or "sort=recent&order=desc",
        "now": datetime.now(UTC),
        "watched_macs": {mac for (mac,) in session.query(PresenceWatch.mac_address).all()},
    }


def _devices_with_latest(session: Session) -> tuple[Any, Any]:
    """Devices that are not merged into another, each with its latest visibility window (or None)."""
    latest = aliased(VisibilityWindow)
    latest_id = (
        select(VisibilityWindow.id)
        .where(VisibilityWindow.mac_address == Device.mac_address)
        .order_by(VisibilityWindow.last_seen.desc(), VisibilityWindow.id.desc())
        .limit(1)
        .correlate(Device)
        .scalar_subquery()
    )
    query = session.query(Device, latest).outerjoin(latest, latest.id == latest_id).filter(_NOT_MERGED)
    return query, latest


def _vendor_order_value() -> Any:
    """Match the Vendor cell, including advertised company and OS fallbacks."""
    company = Device.ble_metadata["companies"][0].as_string()
    # The scanner appends a nine-character " (0xFFFF)" identifier hidden by the table.
    label = case(
        (company.like("% (0x____)"), func.substr(company, 1, func.length(company) - 9)),
        else_=company,
    )
    return func.lower(
        func.coalesce(func.nullif(Device.vendor, ""), label.concat(" · BLE"), func.nullif(Device.os_guess, ""))
    )


def _device_column_order(latest: Any, sort: str, order: str) -> tuple[Any, ...]:
    """Use underlying values, not formatted ages, badges, or percentage text."""
    name = func.coalesce(
        func.nullif(Device.device_name, ""), func.nullif(Device.ssid, ""), func.nullif(Device.hostname, "")
    )
    category = case(
        *((Device.category == key, label) for key, label in CATEGORY_LABELS.items()),
        else_=func.replace(Device.category, "_", " "),
    )

    def _count(column: Any) -> Any:
        return case(
            (column.is_(None), 0),
            (column == "", 0),
            else_=func.length(column) - func.length(func.replace(column, ",", "")) + 1,
        )

    ports = case(
        (and_(Device.open_ports.is_(None), Device.open_udp_ports.is_(None)), None),
        else_=_count(Device.open_ports) + _count(Device.open_udp_ports),
    )
    scans = case(
        (Device.ping_attempts > 0, Device.ping_replies),
        (Device.device_type != "network", latest.scan_count),
        else_=None,
    )
    signal = case((Device.device_type == "network", Device.ping_rtt_ms), else_=latest.signal_strength_dbm)
    scan_status = case(
        (Device.port_scan_requested_at.is_not(None), 2),
        (Device.ip_address.contains(".") & ~Device.ip_address.contains(":"), 1),
        else_=0,
    )
    values = {
        "mac": func.lower(Device.mac_address),
        "type": func.lower(Device.device_type),
        "category": case((Device.category == "unknown", None), else_=func.lower(category)),
        "name": func.lower(name),
        "vendor": _vendor_order_value(),
        "signal": signal,
        "last_seen": latest.last_seen,
        "first_seen": latest.first_seen,
        "scans": scans,
        "ports": ports,
        "port_scan": scan_status,
        "status": case(
            *((Device.trust_status == item.key, index) for index, item in enumerate(TRUST_STATUSES)),
            else_=0,
        ),
    }
    value = values[sort]
    direction = value.asc() if order == "asc" else value.desc()
    ordering = [value.is_not(None).desc(), direction]
    if sort == "signal":
        # Milliseconds and dBm are different measurements, so keep their units grouped.
        ordering.insert(1, case((Device.device_type == "network", 0), else_=1).asc())
    return tuple(ordering)
