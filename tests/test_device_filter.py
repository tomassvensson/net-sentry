"""Filtering the device table, and saved filters with a default. All devices are invented."""

from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.api import app, get_db, set_engine
from src.database import get_session
from src.device_filter import DeviceFilter, requested
from src.models import Base, Device, DeviceAddress, PresenceWatch, VisibilityWindow

NOW = datetime.now(UTC).replace(tzinfo=None)
# mac, name, type, status, category, ip, open ports, last seen (hours ago, None = never)
DEVICES = [
    ("02:00:00:00:00:01", "Living room TV", "network", "media", "tv", "192.0.2.10", "80,443", 0.1),
    ("02:00:00:00:00:02", "Kitchen speaker", "network", "media", None, "192.0.2.11", "", 3),
    ("02:00:00:00:00:03", "Anna's phone", "wifi_client", "family", "mobile_phone", None, None, 30),
    ("02:00:00:00:00:04", "Earbuds", "bluetooth", "not_set", None, None, None, 24 * 40),
    ("02:00:00:00:00:05", "Printer_2", "network", "printer", "printer", "192.0.2.2", None, None),
]


@pytest.fixture(autouse=True)
def reset_api_rate_limits():
    from src.api import limiter

    limiter.reset()


@pytest.fixture
def engine():
    made = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(made)
    with get_session(made) as session:
        for mac, name, kind, status, category, ip, ports, hours in DEVICES:
            session.add(
                Device(
                    mac_address=mac,
                    device_name=name,
                    device_type=kind,
                    trust_status=status,
                    category=category,
                    ip_address=ip,
                    open_ports=ports,
                    vendor="Simulated Vendor" if kind == "network" else None,
                )
            )
            if hours is not None:
                seen = NOW - timedelta(hours=hours)
                session.add(VisibilityWindow(mac_address=mac, first_seen=seen - timedelta(hours=1), last_seen=seen))
        session.add(
            DeviceAddress(
                mac_address="02:00:00:00:00:03", address="2001:db8::3", source="ndp", first_seen=NOW, last_seen=NOW
            )
        )
        session.add(PresenceWatch(mac_address="02:00:00:00:00:03"))
    yield made
    made.dispose()


@pytest.fixture
def client(engine) -> Generator[TestClient]:
    def _override_get_db() -> Generator[Session]:
        with get_session(engine) as session:
            yield session

    set_engine(engine)
    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app, base_url="http://localhost") as made:
        yield made
    app.dependency_overrides.clear()
    set_engine(None)


def names(client: TestClient, query: str) -> list[str]:
    html = client.get("/api/v1/devices-table?sort=name&order=asc&" + query).text
    return [name for _, name, *_ in DEVICES if f'data-status-name="{name}"' in html.replace("&#39;", "'")]


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("", ["Living room TV", "Kitchen speaker", "Anna's phone", "Earbuds", "Printer_2"]),
        ("q=tv", ["Living room TV"]),
        ("q=192.0.2.1", ["Living room TV", "Kitchen speaker"]),
        ("q=2001:db8", ["Anna's phone"]),  # another address of the device
        ("q=simulated+-kitchen", ["Living room TV", "Printer_2"]),  # - excludes
        ("q=printer_", ["Printer_2"]),
        ("q=r_2", ["Printer_2"]),  # _ is no wildcard
        ("q=%25", []),  # nor is %
        ("status=media&status=printer", ["Living room TV", "Kitchen speaker", "Printer_2"]),
        ("type=bluetooth", ["Earbuds"]),
        ("category=unknown", ["Kitchen speaker", "Earbuds"]),
        ("seen=1h", ["Living room TV"]),
        ("seen=24h", ["Living room TV", "Kitchen speaker"]),
        ("seen=away1d", ["Anna's phone", "Earbuds", "Printer_2"]),  # never seen counts as away
        ("seen=away30d", ["Earbuds", "Printer_2"]),
        ("ports=open", ["Living room TV"]),
        ("ports=none", ["Kitchen speaker"]),
        ("ports=unscanned", ["Anna's phone", "Earbuds", "Printer_2"]),
        ("ip=no", ["Earbuds"]),
        ("ip=yes", ["Living room TV", "Kitchen speaker", "Anna's phone", "Printer_2"]),
        ("watched=1", ["Anna's phone"]),
        ("status=media&seen=24h&q=kitchen", ["Kitchen speaker"]),  # everything must match
        ("status=nonsense&seen=forever", ["Living room TV", "Kitchen speaker", "Anna's phone", "Earbuds", "Printer_2"]),
    ],
)
def test_filters(client, query, expected) -> None:
    assert sorted(names(client, query)) == sorted(expected)


def test_page_counts_links_and_ip_sort_keep_the_filter(client) -> None:
    page = client.get("/?status=media&sort=ip&order=asc")
    assert "Showing <b>2</b> of 5 devices" in page.text
    assert 'href="/?status=media&amp;sort=ip&amp;order=asc&amp;sort=name&amp;order=asc"' in page.text
    assert 'data-refresh-url="/api/v1/devices-table?status=media&amp;page=1' in page.text
    assert page.text.index("Living room TV") < page.text.index("Kitchen speaker")  # 192.0.2.10 before .11
    assert "No devices match this filter." in client.get("/?q=nothing-like-this").text


def test_canonical_query_string() -> None:
    a = DeviceFilter.from_query_string("seen=1h&status=media&q=  tv   room &status=known&type=&bogus=1")
    b = DeviceFilter.from_query_string(a.query_string())
    assert a == b
    assert a.query_string() == "q=tv+room&status=known&status=media&seen=1h"
    assert not DeviceFilter.from_query_string("seen=&q=").active
    assert DeviceFilter.from_query_string("watched=1").describe() == ["notifications on"]
    assert requested(_Params("show=all")) and requested(_Params("q=")) and not requested(_Params("sort=name&page=2"))


class _Params:
    def __init__(self, query: str) -> None:
        self.names = [part.split("=")[0] for part in query.split("&")]

    def getlist(self, key: str) -> list[str]:
        return []

    def keys(self) -> list[str]:
        return self.names


def test_save_default_and_delete(client) -> None:
    client.get("/")  # sets the CSRF cookie
    headers = {"X-CSRFToken": client.cookies["csrftoken"]}
    assert client.post("/api/v1/filters", json={"name": "Media", "query": "status=media"}).status_code == 403
    media = client.post(
        "/api/v1/filters", json={"name": " Media ", "query": "status=media&bogus=1", "default": True}, headers=headers
    ).json()
    assert media["name"] == "Media" and media["query"] == "status=media" and media["default"]

    opened = client.get("/?sort=name&order=asc", follow_redirects=False)
    assert opened.status_code == 303
    assert opened.headers["location"] == "/?status=media&sort=name&order=asc"
    assert client.get("/", follow_redirects=False).headers["location"] == "/?status=media"
    page = client.get("/?show=all")  # an explicit "all devices"
    assert page.status_code == 200 and "Showing all 5 devices" in page.text
    assert 'href="/?show=all&amp;sort=name' in page.text  # sorting does not bring the default back
    assert client.get("/?q=tv", follow_redirects=False).status_code == 200

    # A second default replaces the first; the same name replaces the filter.
    away = client.post(
        "/api/v1/filters", json={"name": "Away", "query": "seen=away1d", "default": True}, headers=headers
    ).json()
    again = client.post("/api/v1/filters", json={"name": "media", "query": "status=media&ip=yes"}, headers=headers)
    assert again.json()["id"] == media["id"]
    listed = {f["name"]: f for f in client.get("/api/v1/filters").json()}
    assert set(listed) == {"Away", "media"}
    assert listed["Away"]["default"] and not listed["media"]["default"]
    assert listed["media"]["query"] == "status=media&ip=yes"
    page = client.get("/?seen=away1d").text
    assert (
        "Away ★ default" in page and f'value="{away["id"]}" data-query="seen=away1d" data-default="1" selected' in page
    )

    assert client.patch(f"/api/v1/filters/{away['id']}", json={"default": False}, headers=headers).status_code == 200
    assert client.get("/", follow_redirects=False).status_code == 200
    assert client.delete(f"/api/v1/filters/{media['id']}", headers=headers).json() == {"deleted": media["id"]}
    assert client.delete(f"/api/v1/filters/{media['id']}", headers=headers).status_code == 404
    assert client.patch("/api/v1/filters/999", json={"default": True}, headers=headers).status_code == 404


@pytest.mark.parametrize("body", [{"name": "Empty", "query": "seen=&bogus=1"}, {"name": "   ", "query": "q=tv"}])
def test_nothing_to_save(client, body) -> None:
    client.get("/")
    response = client.post("/api/v1/filters", json=body, headers={"X-CSRFToken": client.cookies["csrftoken"]})
    assert response.status_code == 422


def test_default_filter_cannot_redirect_off_site(client) -> None:
    client.get("/")
    client.post(
        "/api/v1/filters",
        json={"name": "Search", "query": "q=//example.invalid/path&next=//example.invalid", "default": True},
        headers={"X-CSRFToken": client.cookies["csrftoken"]},
    ).raise_for_status()
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/?q=%2F%2Fexample.invalid%2Fpath"
