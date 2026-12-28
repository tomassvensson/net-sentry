"""Playwright E2E tests for the Net Sentry dashboard.

These tests start the FastAPI application in a background thread and use
Playwright to exercise the browser UI.  They are skipped automatically
when Playwright is not installed or when the ``e2e`` marker is deselected.

Run with::

    pytest tests/e2e/ -m e2e -v --timeout=60

Or as part of the full suite::

    pytest tests/ -m "not integration and not e2e"

to skip them in unit test runs.
"""

from __future__ import annotations

import re
import socket
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from src.events.catalogue import SPECS

if TYPE_CHECKING:
    from collections.abc import Generator

    from uvicorn import Server

# Skip entire module when playwright is not installed
pytest.importorskip("playwright", reason="playwright is not installed — skipping E2E tests")

from playwright.sync_api import Page, expect, sync_playwright  # type: ignore[import]


@pytest.mark.e2e
def test_nearby_discovery_page(page: Page, base_url: str):
    page.goto(base_url)
    page.get_by_role("link", name="Nearby devices", exact=True).click()
    expect(page.get_by_role("heading", name="Nearby devices", exact=True)).to_be_visible()
    expect(page.locator("#nearby-status")).to_contain_text("No nearby scan has completed")
    expect(page.get_by_role("columnheader", name="Reported address")).to_be_visible()
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.get_by_role("link", name="Refresh", exact=True).click()
    expect(page.locator("#nearby-status")).to_be_visible()


@pytest.mark.e2e
def test_nearby_discovery_test_shows_what_was_heard(page: Page, base_url: str):
    # The real helper needs Windows radios, so the server's answers are replaced.
    report = {
        "host": "Windows",
        "endpoints": [
            {
                "source": "Wi-Fi Direct",
                "name": "<img src=x>",
                "present": False,
                "manufacturer": "",
                "model": "",
                "address": "",
            }
        ],
        "events": {"Wi-Fi Direct": 1},
        "errors": [],
        "adapters": [],
        "services": [],
        "radios": [{"name": "WLAN", "kind": "WiFi", "state": "Off"}],
        "drivers": [],
        "networks_heard": 3,
        "direct_networks": [{"name": "DIRECT-ab-Printer", "address": "", "signal": "-50 dBm"}],
        "conclusions": ["The WiFi radio is off. Switch it on in Windows."],
    }

    def answer(route):
        started = route.request.method == "POST"
        body = {"state": "done", "report": report} if started else {"state": "idle"}
        route.fulfill(status=202 if started else 200, json=body)

    page.route("**/api/v1/nearby/test*", answer)
    page.goto(f"{base_url}/nearby")
    page.get_by_role("button", name="Test discovery now").click()
    result = page.locator("#nearby-test-report")
    expect(result).to_contain_text("The WiFi radio is off")
    expect(result.get_by_role("cell", name="<img src=x>")).to_be_visible()
    expect(result).to_contain_text("no (not recorded)")
    expect(result).to_contain_text("DIRECT-ab-Printer")
    expect(page.get_by_role("button", name="Copy report")).to_be_visible()
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def _chromium_available() -> bool:
    """Return True when the Playwright Chromium binary is installed locally."""
    try:
        with sync_playwright() as playwright:
            return Path(playwright.chromium.executable_path).exists()
    except Exception:
        return False


if not _chromium_available():
    pytest.skip("Playwright Chromium browser is not installed — skipping E2E tests", allow_module_level=True)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _get_free_port() -> int:
    """Return an available TCP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_server(port: int) -> tuple[Server, threading.Thread]:
    """Launch the FastAPI app in a daemon thread on *port*."""
    import uvicorn  # type: ignore[import]

    from src.api import app

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)

    def _run() -> None:
        server.run()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()

    # Wait up to 5 s for the server to become ready
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return server, thread
        except OSError:
            time.sleep(0.05)

    raise RuntimeError(f"Test server did not start on port {port} within 5 s")


# ---------------------------------------------------------------------------
# Session-scoped server fixture
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def browser_context_args(browser_context_args):
    """Wide enough for the main page's buttons to be in the heading's line; narrower tests set their own size."""
    return {**browser_context_args, "viewport": {"width": 1920, "height": 1080}}


@pytest.fixture(scope="session")
def base_url(tmp_path_factory) -> Generator[str]:
    """Start the FastAPI server once per test session and yield the base URL."""
    from src.api import set_engine
    from src.database import init_database

    database = tmp_path_factory.mktemp("browser-db") / "net-sentry.db"
    engine = init_database("sqlite:///" + database.as_posix())
    set_engine(engine)
    port = _get_free_port()
    server, thread = _start_server(port)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        if thread.is_alive():
            pytest.fail("E2E API server did not stop within 5 seconds")
        set_engine(None)
        engine.dispose()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.e2e
@pytest.mark.timeout(60)
class TestDashboard:
    """E2E tests for the main dashboard page (/)."""

    def test_page_title(self, page: Page, base_url: str) -> None:
        """The page title should contain 'BtWiFi'."""
        page.goto(base_url)
        expect(page).to_have_title("Net Sentry Device Tracker")

    def test_header_present(self, page: Page, base_url: str) -> None:
        """The header h1 should display the application name."""
        page.goto(base_url)
        heading = page.locator(".header h1")
        expect(heading).to_have_text("Net Sentry Device Tracker")

    def test_device_table_rendered(self, page: Page, base_url: str) -> None:
        """The device table wrapper should be present in the DOM."""
        page.goto(base_url)
        table = page.locator("table:has(#device-table-body)")  # not the Bluetooth results table
        expect(table).to_be_visible()

    def test_table_has_expected_columns(self, page: Page, base_url: str) -> None:
        """The table header should contain the required column names."""
        page.goto(base_url)
        header_row = page.locator("table:has(#device-table-body) thead tr")
        expected_columns = ["MAC Address", "Type", "Vendor", "Last Seen"]
        for col in expected_columns:
            expect(header_row).to_contain_text(col)

    def test_refresh_button_present(self, page: Page, base_url: str) -> None:
        """A Refresh button should be visible in the header controls."""
        page.goto(base_url)
        refresh_btn = page.get_by_role("button", name="Refresh")
        expect(refresh_btn).to_be_visible()

    def test_theme_toggle_present(self, page: Page, base_url: str) -> None:
        """The theme cycles System -> Light -> Dark -> System; System follows the OS setting."""
        page.emulate_media(color_scheme="light")
        page.goto(base_url)
        html = page.locator("html")
        toggle = page.locator("[data-theme-toggle]")
        expect(toggle).to_be_visible()
        expect(toggle).to_have_attribute("data-mode", "system")
        expect(html).to_have_attribute("data-theme", "light")
        style = (
            "e => { const c = getComputedStyle(e); "
            "return [c.backgroundColor, c.borderRadius, c.fontSize, c.paddingTop]; }"
        )
        assert toggle.evaluate(style) == page.locator("#device-refresh").evaluate(style)  # looks like its neighbours
        toggle.click()
        expect(toggle).to_have_attribute("data-mode", "light")
        expect(html).to_have_attribute("data-theme", "light")
        toggle.click()
        expect(toggle).to_have_attribute("data-mode", "dark")
        expect(html).to_have_attribute("data-theme", "dark")
        page.reload()
        expect(html).to_have_attribute("data-theme", "dark")
        page.locator("[data-theme-toggle]").click()
        expect(page.locator("[data-theme-toggle]")).to_have_attribute("data-mode", "system")
        expect(html).to_have_attribute("data-theme", "light")
        assert page.evaluate("localStorage.getItem('net-sentry-theme')") is None
        page.emulate_media(color_scheme="dark")
        expect(html).to_have_attribute("data-theme", "dark")

    def test_no_console_errors(self, page: Page, base_url: str) -> None:
        """The page should not produce any console error messages."""
        errors: list[str] = []
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.goto(base_url)
        # Allow time for the periodic-refresh script to initialise.
        page.wait_for_timeout(1500)
        assert errors == [], f"Console errors: {errors}"

    def test_stat_total_devices(self, page: Page, base_url: str) -> None:
        """The total-devices stat counter should be present and numeric."""
        page.goto(base_url)
        stat_value = page.locator(".stat-value").first
        expect(stat_value).to_be_visible()
        text = stat_value.inner_text()
        assert text.strip().isdigit(), f"Expected numeric stat value, got: {text!r}"

    def test_dashboard_has_no_third_party_runtime_scripts(self, page: Page, base_url: str) -> None:
        """The dashboard should not execute CDN-hosted JavaScript."""
        page.goto(base_url)
        external_sources = page.locator("script[src]").evaluate_all(
            "(scripts) => scripts.map(s => s.src).filter(src => new URL(src).origin !== location.origin)"
        )
        assert external_sources == []


@pytest.mark.e2e
@pytest.mark.timeout(60)
class TestHealthEndpoint:
    """E2E sanity check for the /api/v1/health JSON endpoint."""

    def test_health_returns_200(self, page: Page, base_url: str) -> None:
        """GET /api/v1/health should return HTTP 200."""
        response = page.request.get(f"{base_url}/api/v1/health")
        assert response.status == 200

    def test_health_json_structure(self, page: Page, base_url: str) -> None:
        """Health response should have status and version keys."""
        response = page.request.get(f"{base_url}/api/v1/health")
        body = response.json()
        assert "status" in body
        assert body["status"] == "healthy"

    def test_openapi_docs_available(self, page: Page, base_url: str) -> None:
        """The /docs (Swagger UI) page should load successfully."""
        page.goto(f"{base_url}/docs")
        # Swagger UI renders a div with id="swagger-ui"
        swagger_ui = page.locator("#swagger-ui")
        expect(swagger_ui).to_be_visible(timeout=10000)


@pytest.mark.e2e
@pytest.mark.timeout(60)
class TestApiDevicesTable:
    """E2E tests for the dashboard's /api/v1/devices-table fragment."""

    def test_devices_table_fragment_returns_html(self, page: Page, base_url: str) -> None:
        """The table-fragment endpoint should return HTML content."""
        response = page.request.get(f"{base_url}/api/v1/devices-table?page=1")
        assert response.status == 200
        content_type = response.headers.get("content-type", "")
        assert "text/html" in content_type

    def test_refresh_button_requests_table_fragment(self, page: Page, base_url: str) -> None:
        """Clicking Refresh should request and update the table fragment."""
        page.goto(base_url)
        requests: list[str] = []
        page.on("request", lambda req: requests.append(req.url) if "devices-table" in req.url else None)
        page.get_by_role("button", name="Refresh").click()
        page.wait_for_timeout(1000)
        assert any("devices-table" in url for url in requests), (
            "Clicking Refresh did not trigger a request to /api/v1/devices-table"
        )


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.parametrize("deferred", [0, 1, 2])
def test_manual_port_scan_controls(page: Page, base_url: str, deferred: int) -> None:
    """The bulk control submits CSRF, displays progress, then refreshes results."""
    started = False
    polls = 0

    def handle(route):
        nonlocal started, polls
        if route.request.method == "POST":
            assert route.request.headers.get("x-csrftoken")
            started = True
            route.fulfill(status=202, json={"state": "running", "total": 2, "completed": 0, "failed": 0})
        else:
            if started:
                polls += 1
            state = "idle" if not started else ("running" if polls < 2 else "completed")
            route.fulfill(
                json={
                    "state": state,
                    "total": 2,
                    "completed": 2 if polls >= 2 else 0,
                    "failed": 0,
                    "deferred": deferred if polls >= 2 else 0,
                }
            )

    page.route(re.compile(r".*/api/v1/port-scan(\?.*)?$"), handle)
    page.goto(base_url)
    expect(page.get_by_role("columnheader", name="Open ports")).to_be_visible()
    button = page.get_by_role("button", name="Scan ports on all devices", exact=True)
    button.click()
    page.get_by_role("dialog").get_by_role("button", name="Merge", exact=True).click()
    expect(button).to_be_disabled()
    expect(page.locator("#port-scan-status")).to_contain_text("Scanning TCP ports")
    status = page.locator("#port-scan-status")
    expect(status).to_contain_text(f"{2 - deferred} of 2 devices scanned.", timeout=10000)
    if deferred:
        expect(status).to_contain_text(f"{deferred} waiting for device. The collector will retry automatically.")
    else:
        expect(status).not_to_contain_text("waiting for device")
    expect(button).to_be_enabled()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_port_scan_asks_whether_to_merge_or_replace_and_can_be_cancelled(page: Page, base_url: str) -> None:
    """The choice is sent with the scan; cancelling starts nothing."""
    sent: list[str] = []

    def handle(route):
        if route.request.method == "POST":
            sent.append(route.request.url)
            route.fulfill(status=202, json={"state": "running", "total": 1, "completed": 0, "failed": 0})
        else:
            route.fulfill(json={"state": "running" if sent else "idle", "total": 1, "completed": 0, "failed": 0})

    page.route(re.compile(r".*/api/v1/port-scan(\?.*)?$"), handle)
    page.goto(base_url)
    button = page.get_by_role("button", name="Scan ports on all devices", exact=True)
    button.click()
    page.get_by_role("dialog").get_by_role("button", name="Cancel", exact=True).click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert sent == []
    button.click()
    page.get_by_role("dialog").get_by_role("button", name="Merge", exact=True).click()
    expect(button).to_be_disabled()
    assert sent and "mode=merge" in sent[0]


@pytest.fixture
def scan_target(base_url: str) -> Generator[str]:
    """The port dialog needs one known address, scoped to this test in the shared browser database."""
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    mac = "02:E2:E0:00:00:5A"
    with get_session(_engine) as session:
        session.add(
            Device(mac_address=mac, device_type="network", device_name="Scan dialog test", ip_address="192.0.2.77")
        )
    try:
        yield mac
    finally:
        with get_session(_engine) as session:
            session.query(Device).filter_by(mac_address=mac).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.parametrize("full", [False, True])
def test_udp_scan_buttons_of_a_device_start_a_udp_scan(page: Page, base_url: str, full: bool, scan_target: str) -> None:
    mac = scan_target
    sent: list[str] = []

    def handle(route):
        if route.request.method == "POST":
            sent.append(route.request.url)
            route.fulfill(status=202, json={"state": "running", "total": 1, "completed": 0, "failed": 0, "udp": True})
        else:
            state = "running" if sent else "idle"
            route.fulfill(json={"state": state, "total": 1, "completed": 0, "failed": 0, "udp": True})

    page.route(re.compile(r".*/api/v1/port-scan(\?.*)?$"), handle)
    page.goto(f"{base_url}/devices/{mac}")
    expect(page.get_by_role("heading", name="UDP ports")).to_be_visible()
    page.get_by_role("button", name="Full UDP scan" if full else "Scan UDP ports").click()
    if full:
        dialog = page.get_by_role("dialog")
        expect(dialog).to_contain_text("65,535 UDP ports")
        dialog.get_by_role("button", name="Scan", exact=True).click()
    expect(page.locator("#port-scan-status")).to_contain_text("UDP")
    assert "udp=true" in sent[0]
    assert ("full=true" in sent[0]) is full


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_identify_services_button_reads_the_open_ports_and_shows_the_result(
    page: Page, base_url: str, scan_target: str
) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    mac = scan_target
    with get_session(_engine) as session:
        device = session.query(Device).filter_by(mac_address=mac).one()
        device.open_ports = "22/ssh,8080/http-alt"
        device.service_info = {
            "22": {"port": 22, "service": "ssh", "product": "OpenSSH_9.2", "banner": "SSH-2.0-OpenSSH_9.2"},
            "8080": {"port": 8080, "by_port": "http-alt"},
            "8189": {"service": "http", "reply": "HTTP/1.1 200 OK\n\n<h1>homenet</h1>"},
        }
    sent: list[str] = []

    def handle(route):
        if route.request.method == "POST":
            sent.append(route.request.url)
            route.fulfill(status=202, json={"state": "running", "total": 1, "completed": 0, "kind": "identify"})
        else:
            state = "running" if sent else "idle"
            route.fulfill(json={"state": state, "total": 1, "completed": 0, "failed": 0, "kind": "identify"})

    page.route(re.compile(r".*/api/v1/port-scan(\?.*)?$"), handle)
    page.goto(f"{base_url}/devices/{mac}")
    table = page.get_by_role("table", name="What answers on the open ports")
    expect(table).to_contain_text("OpenSSH_9.2")
    expect(table).to_contain_text("http-alt?")
    expect(table.get_by_role("link")).to_have_attribute("href", "http://192.0.2.77:8189/")
    table.get_by_text("Reply preview").click()
    expect(table.locator("pre")).to_contain_text("<h1>homenet</h1>")
    page.get_by_role("button", name="Identify services").click()
    expect(page.locator("#port-scan-status")).to_contain_text("Identifying services")
    assert "identify=true" in sent[0] and "mode=" not in sent[0]  # nothing to merge, so no question


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_manual_scan_error_visible(page: Page, base_url: str) -> None:
    """A refused scan leaves the control available and explains the error."""

    def handle(route):
        if route.request.method == "POST":
            route.fulfill(status=422, json={"detail": "No devices with a usable IP address to scan"})
        else:
            route.fulfill(json={"state": "idle", "total": 0, "completed": 0, "failed": 0})

    page.route(re.compile(r".*/api/v1/port-scan(\?.*)?$"), handle)
    page.goto(base_url)
    button = page.get_by_role("button", name="Scan ports on all devices", exact=True)
    button.click()
    page.get_by_role("dialog").get_by_role("button", name="Replace", exact=True).click()
    expect(page.locator("#port-scan-status")).to_contain_text("No devices with a usable IP address")
    expect(button).to_be_enabled()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_radio_page_imports_explicit_radar_reports(page: Page, base_url: str):
    from uuid import uuid4

    page.goto(base_url)
    page.get_by_role("link", name="Radio diagnostics", exact=True).click()
    expect(page.get_by_role("heading", name="Radio diagnostics", exact=True)).to_be_visible()
    log = "Dec 11 12:00:00 kernel: Radar detected on channel 100 event=" + uuid4().hex
    for count in (1, 0):
        page.get_by_label("System log", exact=True).fill(log)
        page.get_by_role("button", name="Import radar reports", exact=True).click()
        expect(page.locator("#import-status")).to_have_text(f"Imported {count} new radar reports.")
    expect(page.locator(".message").filter(has_text=log)).to_have_count(1)


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_loss_sort_survives_pagination_refresh_and_timer(page: Page, base_url: str):
    import re

    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    addresses = [f"02:AA:BB:CC:DD:{i:02X}" for i in range(55)]
    with get_session(_engine) as session:
        for i, mac in enumerate(addresses):
            session.add(
                Device(
                    mac_address=mac,
                    device_type="network",
                    ping_attempts=100,
                    ping_replies=i,
                    category="mobile" if i == 54 else "computer",
                )
            )
        session.add(Device(mac_address="02:AA:BB:CC:DD:FE", device_type="network"))
    page.clock.install()
    page.goto(base_url)
    page.get_by_role("link", name="Ping loss", exact=True).click()
    expect(page.locator("#device-table-body tr").first.locator("code")).to_have_text(addresses[0])
    page.get_by_role("link", name="Ping loss ▼", exact=True).click()
    expect(page.locator("#device-table-body tr").first.locator("code")).to_have_text(addresses[-1])
    expect(page.locator(".device-category").first).to_contain_text("Mobile Phone")
    page.wait_for_load_state("load")  # the page buttons only work once the scripts have run
    page.locator(".pagination").get_by_role("button", name="2", exact=True).click()
    expect(page.locator("#device-table-body tr").first.locator("code")).to_have_text(addresses[4])
    expect(page).to_have_url(re.compile(r"page=2.*sort=ping_loss.*order=asc"))
    page.get_by_role("button", name="Refresh", exact=True).click()
    expect(page.locator("#device-table-body tr").first.locator("code")).to_have_text(addresses[4])
    with page.expect_request(lambda request: "devices-table?page=2&sort=ping_loss&order=asc" in request.url):
        page.clock.fast_forward(30000)
    expect(page.locator("#device-table-body tr").first.locator("code")).to_have_text(addresses[4])
    expect(page.locator("#device-table-body tr").nth(5).locator("code")).to_have_text("02:AA:BB:CC:DD:FE")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_every_main_heading_toggles_sort_direction(page: Page, base_url: str):
    from urllib.parse import parse_qs, urlparse

    page.goto(base_url)
    columns = [
        "mac",
        "ip",
        "type",
        "category",
        "name",
        "vendor",
        "signal",
        "last_seen",
        "first_seen",
        "scans",
        "ping_loss",
        "ports",
        "port_scan",
    ]
    for key in columns:
        if key != columns[0]:
            page.get_by_role("link", name="Reset sort").click()
        initial = "desc" if key in ("last_seen", "first_seen", "ping_loss") else "asc"
        for direction in (initial, "asc" if initial == "desc" else "desc"):
            link = page.locator(f'thead th[data-column="{key}"] a')
            link.click()
            page.wait_for_load_state("domcontentloaded")
            assert parse_qs(urlparse(page.url).query) == {"sort": [key], "order": [direction]}
            sorted_heading = page.locator(f'th[aria-sort="{"ascending" if direction == "asc" else "descending"}"]')
            expect(sorted_heading).to_have_count(1)  # waits for the new page instead of racing it


@pytest.mark.e2e
def test_sort_priority_and_reset_keep_filters(page: Page, base_url: str, scan_target: str):
    # The type filter only offers device types represented in the database.
    page.goto(base_url + "/?type=network")
    page.locator("th[data-column=category] a").click()
    page.locator("th[data-column=name] a").click()
    page.locator("th[data-column=category] a").click()
    expect(page.locator("th[data-column=category] sup")).to_have_text("1")
    expect(page.locator("th[data-column=name] sup")).to_have_text("2")
    order = "sort=category&order=desc&sort=name&order=asc"
    expect(page.locator("#device-table-body")).to_have_attribute("data-refresh-url", re.compile(order))
    expect(page.locator('[data-quick="status"]')).to_be_enabled()
    page.get_by_role("searchbox", name="Search").fill("desk")
    page.get_by_role("searchbox", name="Search").press("Enter")
    expect(page).to_have_url(re.compile("q=desk.*" + order))
    page.get_by_role("link", name="Reset sort").click()
    expect(page).to_have_url(base_url + "/?q=desk&type=network")
    expect(page.locator("th sup")).to_have_count(0)


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_progress_error_has_time_context_and_clears_on_recovery(page: Page, base_url: str):
    import re

    offline = True

    def progress(route):
        if offline:
            route.abort("failed")
        else:
            route.fulfill(json={"state": "idle", "total": 0, "completed": 0, "failed": 0})

    page.clock.install()
    page.route("**/api/v1/port-scan", progress)
    page.goto(base_url)
    status = page.locator("#port-scan-status")
    expect(status).to_contain_text("Read port-scan progress failed (GET /api/v1/port-scan)")
    first = status.inner_text()
    assert re.match(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} — ", first)
    page.clock.fast_forward(5000)
    expect(status).to_have_text(first)
    offline = False
    page.clock.fast_forward(2000)
    expect(status).to_have_text("")


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.parametrize("failure", ["network", "http"])
def test_table_refresh_error_has_context_and_recovers(page: Page, base_url: str, failure):
    def fail(route):
        if failure == "network":
            route.abort("failed")
        else:
            route.fulfill(status=503, content_type="text/plain", body="Temporarily unavailable")

    page.goto(base_url)
    page.route("**/api/v1/devices-table*", fail)
    page.get_by_role("button", name="Refresh", exact=True).click()
    error = page.locator("#request-error")
    expect(error).to_contain_text("Refresh device list failed (GET /api/v1/devices-table")
    if failure == "http":
        expect(error).to_contain_text("HTTP 503")
    page.unroute("**/api/v1/devices-table*")
    page.get_by_role("button", name="Refresh", exact=True).click()
    expect(error).to_have_count(0)


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.parametrize(
    ("operation", "button", "status", "method", "path"),
    [
        ("Save device notes", "Save", "notes-status", "PATCH", "notes"),
        ("Upload device photo", "Upload", "photo-status", "POST", "photo"),
    ],
)
def test_device_action_errors_are_descriptive_and_remain_visible(
    page: Page, base_url: str, operation, button, status, method, path
):
    from uuid import uuid4

    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    suffix = uuid4().hex[:6]
    mac = "02:BB:CC:" + ":".join(suffix[i : i + 2] for i in range(0, 6, 2)).upper()
    with get_session(_engine) as session:
        session.add(Device(mac_address=mac, device_type="network"))
    page.clock.install()
    page.goto(base_url + "/devices/" + mac)

    def fail(route):
        assert route.request.method == method
        assert route.request.headers.get("x-csrftoken")
        route.fulfill(status=500, json={"detail": "Test request failed"})

    page.route("**/api/v1/devices/*/" + path, fail)
    if path == "photo":
        page.locator("#photo-input").set_input_files({"name": "test.png", "mimeType": "image/png", "buffer": b"test"})
    page.get_by_role("button", name=button, exact=True).click()
    message = page.locator("#" + status)
    expect(message).to_contain_text(operation + " failed (" + method + " /api/v1/devices/")
    expect(message).to_contain_text("HTTP 500")
    first = message.inner_text()
    page.clock.fast_forward(6000)
    expect(message).to_have_text(first)


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.parametrize("body", ['{"detail":"Denied"}', "null", "not json"])
def test_request_error_context_omits_query_secrets(page: Page, base_url: str, body):
    page.goto(base_url)
    page.route(
        "**/api/v1/error-test*", lambda route: route.fulfill(status=400, content_type="application/json", body=body)
    )
    message = page.evaluate("""async () => {
        try { await NetSentryRequests.fetchJson('Check API request', '/api/v1/error-test?token=secret-value'); }
        catch (error) { return error.message; }
    }""")
    assert "GET /api/v1/error-test" in message
    assert "HTTP 400" in message
    assert "secret-value" not in message
    assert "token=" not in message


# ---------------------------------------------------------------------------
# Presence calendar, notifications, local times, device settings
# ---------------------------------------------------------------------------
def _seed_presence(mac: str, name: str) -> None:
    """A device seen on and off over three weeks while the collector ran (with one outage)."""
    from datetime import UTC, datetime, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import CollectorRun, Device, VisibilityWindow

    now = datetime.now(UTC).replace(tzinfo=None, microsecond=0)
    with get_session(_engine) as session:
        session.add(Device(mac_address=mac, device_type="network", device_name=name, ip_address="192.0.2.77"))
        session.add(
            CollectorRun(
                started_at=now - timedelta(days=21), last_heartbeat_at=now - timedelta(days=3), interval_seconds=300
            )
        )
        session.add(CollectorRun(started_at=now - timedelta(days=2), last_heartbeat_at=now, interval_seconds=300))
        for day in range(1, 20):
            start = now - timedelta(days=day, hours=3)
            session.add(
                VisibilityWindow(mac_address=mac, first_seen=start, last_seen=start + timedelta(hours=2), scan_count=24)
            )


def _seed_notifications(items: list[tuple[str | None, str, str]], replace: bool = True) -> None:
    """Add notifications; by default remove earlier ones (the browser tests share one database)."""
    from datetime import UTC, datetime

    from src.api import _engine
    from src.database import get_session
    from src.models import Notification

    now = datetime.now(UTC).replace(tzinfo=None)
    with get_session(_engine) as session:
        if replace:
            session.query(Notification).delete()
        for mac, kind, title in items:
            session.add(
                Notification(
                    created_at=now,
                    event_at=now,
                    batch_id="e2e",
                    kind=kind,
                    mac_address=mac,
                    title=title,
                    message="Last seen at {t:2026-12-13T08:01:00+00:00}.",
                    channels="toast",
                )
            )


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_presence_calendar_renders_weeks_and_navigates(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:01"
    _seed_presence(mac, "Calendar phone")
    page.emulate_media(color_scheme="dark")
    page.goto(f"{base_url}/devices/{mac}/timeline")
    calendar = page.locator("#presence-calendar")
    rows = calendar.locator(".pc-row:not(.pc-head)")
    expect(rows).to_have_count(8)
    expect(calendar.locator(".pc-seg.pc-present").first).to_be_attached()
    expect(calendar.locator(".pc-seg.pc-absent").first).to_be_attached()
    expect(calendar.locator(".pc-seg.pc-collector_off").first).to_be_attached()
    expect(calendar.locator(".pc-seg.pc-no_data").first).to_be_attached()
    expect(calendar.locator(".pc-now")).to_have_count(1)
    present = calendar.locator(".pc-seg.pc-present").first.get_attribute("title")
    assert present.startswith("Present: ") and " – " in present
    expect(calendar.locator(".pc-next")).to_be_disabled()
    first_range = calendar.locator(".pc-range").inner_text()
    calendar.locator(".pc-prev").click()
    expect(calendar.locator(".pc-range")).not_to_have_text(first_range)
    expect(calendar.locator(".pc-next")).to_be_enabled()
    expect(calendar.locator(".pc-status")).to_have_text("The device was not seen in this period.")
    calendar.locator(".pc-next").click()
    expect(calendar.locator(".pc-range")).to_have_text(first_range)
    calendar.locator(".pc-prev").click()
    calendar.locator(".pc-today").click()
    expect(calendar.locator(".pc-range")).to_have_text(first_range)
    calendar.locator(".pc-weeks").select_option("4")
    expect(rows).to_have_count(4)
    page.reload()
    expect(page.locator("#presence-calendar .pc-row:not(.pc-head)")).to_have_count(4)  # remembered
    page.locator("#presence-calendar .pc-weeks").select_option("8")
    # The detailed window list is folded away but still rendered in local time.
    page.locator("details.tl-details > summary").click()
    expect(page.locator(".tl-entry").first).to_be_visible()
    assert "UTC" not in page.locator(".tl-label").first.inner_text()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_presence_calendar_reports_load_errors(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:02"
    _seed_presence(mac, "Calendar error")
    page.route("**/presence?*", lambda route: route.fulfill(status=500, json={"detail": "boom"}))
    page.goto(f"{base_url}/devices/{mac}/timeline")
    expect(page.locator("#presence-calendar .pc-status")).to_contain_text("Load presence calendar failed")


@pytest.fixture
def seeded_toasts(monkeypatch: pytest.MonkeyPatch) -> None:
    # These tests supply their own notifications. A previous test's collector
    # heartbeat can otherwise generate a new toast at any point in the test.
    monkeypatch.setattr("src.api.evaluate_notifications", lambda _session: [])


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.usefixtures("seeded_toasts")
def test_notification_toasts_group_per_device_expand_and_dismiss(page: Page, base_url: str) -> None:
    from urllib.parse import quote

    phone, tv = "02:E2:E0:00:00:03", "02:E2:E0:00:00:04"
    _seed_notifications(
        [
            (phone, "left", "Phone has left"),
            (phone, "arrived", "Phone is back"),
            (phone, "left", "Phone has left again"),
            (tv, "arrived", "TV is back"),
            (None, "collector_offline", "Collector not running"),
        ]
    )
    page.clock.install()
    page.goto(base_url)
    toasts = page.locator(".ns-toast")
    expect(toasts).to_have_count(3)  # phone, TV, collector
    phone_toast = toasts.filter(has_text="Phone has left again")
    expect(phone_toast.locator(".ns-title a")).to_have_attribute("href", f"/devices/{quote(phone, safe='')}/timeline")
    expect(phone_toast.locator(".ns-body")).not_to_contain_text("{t:")
    expect(phone_toast.locator(".ns-body")).not_to_contain_text("UTC")
    history = phone_toast.locator("details.ns-history")
    expect(history.locator("summary")).to_have_text("2 earlier changes")
    history.locator("summary").click()
    expect(history.locator("li")).to_have_count(2)
    expect(history.locator("li").first).to_contain_text("Phone is back")
    # A newer change for the phone updates its toast in place and keeps the list open.
    _seed_notifications([(phone, "arrived", "Phone is back again")], replace=False)
    page.clock.fast_forward(16000)
    expect(toasts.filter(has_text="Phone is back again").locator("details.ns-history")).to_have_attribute("open", "")
    expect(toasts).to_have_count(3)
    with page.expect_request(lambda request: request.url.endswith("/api/v1/notifications/read")):
        toasts.filter(has_text="TV is back").locator(".ns-close").click()
    expect(toasts).to_have_count(2)
    page.get_by_role("button", name="Dismiss all", exact=True).click()
    expect(toasts).to_have_count(0)
    page.reload()
    expect(page.locator(".ns-toast")).to_have_count(0)  # dismissed on the server too


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.usefixtures("seeded_toasts")
def test_dismissal_failure_and_late_alert(page: Page, base_url: str) -> None:
    _seed_notifications([(None, "collector_online", "Started"), ("02:E2:E0:00:00:05", "left", "Laptop left")])
    page.clock.install()
    page.goto(base_url)
    toasts = page.locator(".ns-toast")
    expect(toasts).to_have_count(2)
    dismiss = page.get_by_role("button", name="Dismiss all", exact=True)
    page.route("**/api/v1/notifications/read", lambda route: route.fulfill(status=503), times=1)
    dismiss.click()
    expect(page.get_by_text("Could not dismiss notifications.", exact=False)).to_be_visible()
    expect(page.locator(".ns-title")).to_have_count(2)
    _seed_notifications([(None, "alert_network_security", "New alert")], replace=False)
    dismiss.click()
    expect(toasts).to_have_count(0)
    page.reload()
    expect(toasts).to_have_count(1)
    expect(toasts).to_contain_text("New alert")
    _seed_notifications([])


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_toasts_disappear_when_dismissed_in_another_tab(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:05"
    _seed_notifications([(mac, "left", "Laptop has left")])
    page.goto(base_url)
    expect(page.locator(".ns-toast")).to_have_count(1)
    page.request.post(
        f"{base_url}/api/v1/notifications/read",
        form={"ids": "all"},
        headers={"X-CSRFToken": next(c["value"] for c in page.context.cookies() if c["name"] == "csrftoken")},
    )
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    expect(page.locator(".ns-toast")).to_have_count(0)


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_device_page_status_notifications_and_local_times(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:06"
    _seed_presence(mac, "Settings phone")
    page.goto(f"{base_url}/devices/{mac}")
    # Times are shown in the browser's zone; tooltips are built on hover.
    first_seen = page.locator("time.local-time").first
    assert "UTC" not in first_seen.inner_text()
    first_seen.hover()
    expect(first_seen).to_have_attribute("title", re.compile(r"^\S+ \d{4}-\d{2}-\d{2} \d{2}:\d{2}"))
    # Status saves immediately.
    page.locator("label[for='status-suspicious']").click()
    expect(page.locator("#status-message")).to_have_text("Saved: Suspicious.")
    # Notifications need at least one channel, and a topic for ntfy.
    form = page.locator("#watch-form")
    form.locator("input[name=channels][value=toast]").uncheck()
    form.get_by_role("button", name="Turn on notifications").click()
    expect(page.locator("#watch-message")).to_have_text("Choose at least one way to notify.")
    form.locator("input[name=channels][value=ntfy]").check()
    form.locator("#ntfy-topic").fill("bad topic!")
    form.get_by_role("button", name="Send test notification").click()
    expect(page.locator("#watch-message")).to_contain_text("Enter the ntfy topic")
    form.locator("#ntfy-topic").fill("")
    form.locator("input[name=channels][value=ntfy]").uncheck()
    form.locator("#ntfy-topic").fill("e2e-topic")  # typing a topic ticks ntfy
    expect(form.locator("input[name=channels][value=ntfy]")).to_be_checked()
    form.locator("input[name=channels][value=ntfy]").uncheck()
    form.locator("input[name=channels][value=toast]").check()
    form.get_by_role("button", name="Send test notification").click()
    expect(page.locator("#watch-message")).to_contain_text("pop-up: shown")
    expect(page.locator(".ns-toast").filter(has_text="Test notification for Settings phone")).to_be_visible()
    form.get_by_role("button", name="Turn on notifications").click()
    expect(page.get_by_role("button", name="Turn off")).to_be_visible()  # page reloads with the watch on
    page.get_by_role("button", name="Turn off").click()
    expect(page.get_by_role("button", name="Turn on notifications")).to_be_visible()
    page.goto(base_url)
    expect(page.locator(f"button.trust-icon[data-status-mac='{mac}']")).to_have_class(re.compile("trust-suspicious"))


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_full_port_scan_shows_progress_and_result(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:07"
    _seed_presence(mac, "Scan target")
    polls = 0
    started = False

    def handle(route):
        nonlocal polls, started
        if route.request.method == "POST":
            assert "full=true" in route.request.url
            started = True
            route.fulfill(status=202, json={"state": "running", "total": 1, "full": True})
            return
        if started:
            polls += 1
        running = started and polls < 3
        route.fulfill(
            json={
                "state": "running" if running else ("completed" if started else "idle"),
                "total": 1,
                "completed": 0 if running else 1,
                "failed": 0,
                "deferred": 0,
                "full": started,
                "ports_total": 65535,
                "ports_done": 30000 if running else 65535,
                "open_found": 2,
            }
        )

    page.route("**/api/v1/port-scan*", handle)
    page.goto(f"{base_url}/devices/{mac}")
    page.get_by_role("button", name="Full port scan").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("65,535 TCP ports")  # one dialog: the warning comes with the question
    dialog.get_by_role("button", name="Cancel", exact=True).click()
    expect(page.locator("#port-scan-status")).to_have_text("")  # cancelled at the confirmation
    page.get_by_role("button", name="Full port scan").click()
    dialog.get_by_role("button", name=re.compile(r"^(Scan|Replace)$")).click()
    expect(page.locator("#port-scan-status")).to_contain_text("TCP ports checked, 2 open so far")
    expect(page.locator("#port-scan-status")).to_contain_text(
        "Full port scan finished: all 65,535 TCP ports checked, 2 open.", timeout=15000
    )


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_status_can_be_changed_from_the_device_table(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:08"
    _seed_presence(mac, "Picker laptop")
    page.goto(base_url)
    icon = page.locator(f"button.trust-icon[data-status-mac='{mac}']")
    menu = page.locator("#status-menu")
    icon.click()
    expect(menu).to_be_visible()
    expect(page.locator("#status-menu-title")).to_have_text("Tags for Picker laptop")
    expect(menu.get_by_role("menuitemcheckbox", name="Not set")).to_have_attribute("aria-checked", "true")
    expect(menu.get_by_role("menuitemcheckbox")).to_have_count(60)
    box = menu.bounding_box()
    assert box and box["y"] >= 0 and box["y"] + box["height"] <= page.viewport_size["height"]  # the list scrolls
    page.keyboard.press("End")
    expect(menu.get_by_role("menuitemcheckbox", name="Blocked")).to_be_focused()
    page.keyboard.press("Escape")  # closing leaves the status unchanged
    expect(menu).to_be_hidden()
    expect(icon).to_be_focused()
    icon.click()
    page.locator("h1").first.click()  # clicking elsewhere also closes
    expect(menu).to_be_hidden()
    icon.click()
    menu.locator("#status-menu-close").click()
    expect(menu).to_be_hidden()
    icon.click()
    menu.get_by_role("menuitemcheckbox", name="Cluster 2").click()
    expect(menu).to_be_visible()
    expect(icon).to_have_class(re.compile(r"\btrust-cluster_2\b.*\btrust-tone-group\b"))
    expect(icon).to_have_attribute("aria-label", "Tags: Cluster 2. Edit tags")
    menu.get_by_role("menuitemcheckbox", name="Family", exact=True).click()
    expect(icon).to_have_attribute("data-status", "cluster_2,family")
    page.reload()
    expect(icon).to_have_attribute("data-status", "cluster_2,family")
    page.goto(f"{base_url}/devices/{mac}")
    expect(page.locator("#status-family")).to_be_checked()
    expect(page.locator("#status-cluster_2")).to_be_checked()
    page.locator("label[for='status-family']").click()
    expect(page.locator("#status-message")).to_have_text("Saved: Cluster 2.")
    page.locator("label[for='status-cluster_2']").click()
    expect(page.locator("#status-message")).to_have_text("Saved: Not set.")
    expect(page.locator("#status-not_set")).to_be_checked()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_device_page_shows_when_ports_were_last_scanned(page: Page, base_url: str) -> None:
    from datetime import UTC, datetime, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    mac = "02:E2:E0:00:00:09"
    _seed_presence(mac, "Scanned printer")
    with get_session(_engine) as session:
        device = session.query(Device).filter_by(mac_address=mac).one()
        device.open_ports = "631/ipp"
        device.quick_port_scan_at = datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=2, seconds=5)
    page.goto(f"{base_url}/devices/{mac}")
    times = page.locator(".port-scan-times")
    expect(times.locator(".meta-item").first).to_contain_text(
        re.compile(r"Last quick scan\s*\d{4}-\d{2}-\d{2} \d{2}:\d{2} \(2m\)")
    )
    expect(times.locator(".meta-item").nth(1)).to_have_text(re.compile(r"Last full scan\s*-$"))


_seen_order = iter(range(1, 1000))


def _seen_now(mac: str, name: str) -> None:
    """A device the collector just updated: the default sort (most recently updated first) puts it on top."""
    from datetime import UTC, datetime, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    # Later than anything seeded so far, and later than earlier calls (timestamps have one-second resolution).
    when = datetime.now(UTC).replace(tzinfo=None, microsecond=0) + timedelta(hours=1, seconds=next(_seen_order))
    with get_session(_engine) as session:
        session.add(
            Device(mac_address=mac, device_type="network", device_name=name, ip_address="192.0.2.78", updated_at=when)
        )


def _names(page: Page) -> list[str]:
    return page.locator("#device-table-body td.device-name").all_inner_texts()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_back_from_a_device_page_restores_the_rows_as_left(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:0A"
    _seed_presence(mac, "Back button tablet")
    page.goto(base_url)
    page.mouse.wheel(0, 200)
    before = _names(page)
    row = page.locator("#device-table-body tr").filter(has_text="Back button tablet")
    row.locator(f"td[data-column='mac'] a[href='/devices/{mac}']").click()
    page.wait_for_url(f"**/devices/{mac}")
    page.locator("label[for='status-business']").click()
    expect(page.locator("#status-message")).to_have_text("Saved: Business.")
    _seen_now("02:E2:E0:00:00:0B", "Arrived while away")  # would be first in a fresh table
    page.evaluate("""() => {
        const saved = JSON.parse(sessionStorage.getItem('ns-device-table'));
        if ('html' in saved) throw new Error('Stored dashboard markup');
        saved.html = '<tr id="untrusted"><td>Forged row</td></tr>';
        sessionStorage.setItem('ns-device-table', JSON.stringify(saved));
    }""")
    with page.expect_response(lambda response: "restore=" in response.url):
        page.go_back()
    expect(page.locator("#untrusted")).to_have_count(0)
    expect(page.locator(f"button.trust-icon[data-status-mac='{mac}']")).to_have_attribute("data-status", "business")
    assert _names(page) == before
    assert "Arrived while away" not in _names(page)
    page.get_by_role("button", name="Refresh", exact=True).click()  # an explicit refresh shows the current order
    expect(page.locator("#device-table-body td.device-name").first).to_have_text("Arrived while away")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_automatic_refresh_waits_while_the_table_is_in_use(page: Page, base_url: str) -> None:
    page.clock.install()
    page.goto(base_url)
    first = page.locator("#device-table-body td.device-name").first
    paused = page.locator("#refresh-paused")
    page.locator("#device-table-body tr").first.hover()
    _seen_now("02:E2:E0:00:00:0C", "Held back device")
    page.clock.fast_forward(31_000)
    expect(paused).to_be_visible()
    page.mouse.move(5, 5)  # leaving the table shows the queued update
    expect(first).to_have_text("Held back device")
    expect(paused).to_be_hidden()
    # Pointer resting on the table, but no activity for a minute: refreshes resume.
    page.locator("#device-table-body tr").nth(2).hover()
    _seen_now("02:E2:E0:00:00:0D", "Idle refresh device")
    page.clock.fast_forward(31_000)
    expect(paused).to_be_visible()
    page.clock.fast_forward(35_000)
    expect(first).to_have_text("Idle refresh device")


def _shown_time(page: Page, element_id: str) -> datetime:
    return datetime.fromisoformat(page.locator(f"#{element_id}").get_attribute("datetime"))


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_refresh_times_follow_timer_button_and_failures(page: Page, base_url: str) -> None:
    page.clock.install()
    page.goto(base_url)
    last, next_ = page.locator("#table-refreshed"), page.locator("#table-next-refresh")
    expect(last).to_have_text(re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$"))
    expect(next_).to_have_text(re.compile(r"^~\d\d:\d\d:\d\d \(in \d+ s\)$"))
    loaded, due = _shown_time(page, "table-refreshed"), _shown_time(page, "table-next-refresh")
    assert 28 <= (due - loaded).total_seconds() <= 31

    page.clock.fast_forward(10_000)
    page.get_by_role("button", name="Refresh", exact=True).click()
    expect(last).not_to_have_attribute("datetime", re.compile(re.escape(loaded.isoformat()[:19])))
    clicked = _shown_time(page, "table-refreshed")
    assert (clicked - loaded).total_seconds() >= 9
    assert abs((_shown_time(page, "table-next-refresh") - due).total_seconds()) < 1  # the timer does not restart

    shown = last.inner_text()
    page.route("**/api/v1/devices-table*", lambda route: route.fulfill(status=503, body="down"))
    page.clock.fast_forward(21_000)
    expect(page.locator("#request-error")).to_be_visible()
    expect(last).to_have_text(shown)
    assert _shown_time(page, "table-next-refresh") > due
    page.unroute("**/api/v1/devices-table*")
    page.clock.fast_forward(31_000)
    expect(last).not_to_have_text(shown)


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_next_refresh_estimate_allows_for_table_use(page: Page, base_url: str) -> None:
    _seed_presence("02:E2:E1:00:00:01", "Estimate device")
    page.clock.install()
    page.goto(base_url)
    next_ = page.locator("#table-next-refresh")
    idle_due = _shown_time(page, "table-next-refresh")
    page.locator("#device-table-body tr").first.hover()
    page.clock.run_for(1000)
    held_due = _shown_time(page, "table-next-refresh")
    assert 25 <= (held_due - idle_due).total_seconds() <= 40  # a minute after the activity

    page.locator("button.trust-icon[data-status-mac]").first.click()
    expect(next_).to_have_text("after the menu closes")
    page.keyboard.press("Escape")
    expect(next_).to_contain_text("(in ")
    page.mouse.move(5, 5)  # off the table: back to the timer
    expect(next_).to_have_attribute("datetime", re.compile(r".+"))
    assert abs((_shown_time(page, "table-next-refresh") - idle_due).total_seconds()) < 1


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_back_keeps_the_time_the_rows_were_refreshed(page: Page, base_url: str) -> None:
    mac = "02:E2:E1:00:00:02"
    _seed_presence(mac, "Refresh time device")
    page.goto(base_url)
    shown = page.locator("#table-refreshed").inner_text()
    time.sleep(1.1)  # so a newly taken time would differ
    page.locator(f"#device-table-body td[data-column='mac'] a[href='/devices/{mac}']").click()
    page.wait_for_url(f"**/devices/{mac}")
    page.go_back()
    expect(page.locator("#table-refreshed")).to_have_text(shown)


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.parametrize("width", [320, 390, 900, 1024, 1280, 1440, 1920])
def test_paused_message_does_not_move_the_table(page: Page, base_url: str, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    page.clock.install()
    page.goto(base_url)
    paused = page.locator("#refresh-paused")
    expect(paused).to_be_hidden()
    top = "document.querySelector('.table-scroll').getBoundingClientRect().top + scrollY"
    page.locator("#device-table-body tr").first.hover()
    before = page.evaluate(top)
    page.clock.fast_forward(31_000)
    expect(paused).to_be_visible()
    assert page.evaluate(top) == before
    page.mouse.move(5, 5)
    expect(paused).to_be_hidden()
    assert page.evaluate(top) == before


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_back_ignores_saved_rows_with_other_columns(page: Page, base_url: str) -> None:
    mac = "02:E2:E1:00:00:03"
    _seed_presence(mac, "Column change device")
    page.goto(base_url)
    page.locator(f"#device-table-body td[data-column='mac'] a[href='/devices/{mac}']").click()
    page.wait_for_url(f"**/devices/{mac}")
    page.evaluate(
        """() => {
            const saved = JSON.parse(sessionStorage.getItem('ns-device-table'));
            saved.columns = 13;
            saved.html = '<tr><td>rows from an older version</td></tr>';
            sessionStorage.setItem('ns-device-table', JSON.stringify(saved));
        }"""
    )
    page.go_back()
    expect(page.locator("#device-table-body")).to_contain_text("Column change device")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_nearby_notifications_can_be_set_up_tested_and_switched_off(page: Page, base_url: str) -> None:
    page.goto(f"{base_url}/nearby")
    state = page.locator("#nearby-notify-state")
    expect(state).to_have_text("off")
    page.get_by_role("button", name="Send test notification").click()
    expect(page.locator("#nearby-notify-message")).to_contain_text("pop-up: shown")
    toast = page.locator(".ns-toast.ns-nearby_test")
    expect(toast).to_contain_text("Test notification for nearby devices")
    expect(toast.locator("a")).to_have_attribute("href", "/nearby")
    toast.locator(".ns-close").click()

    page.locator("input[name='ntfy_topic']").fill("example-topic")  # saved only: nothing is sent to it
    expect(page.locator("input[value='ntfy']")).to_be_checked()
    page.locator("input[name='away_minutes']").fill("9")
    page.get_by_role("button", name="Turn on notifications").click()
    expect(state).to_have_text("🔔 on")
    expect(page.locator("input[name='away_minutes']")).to_have_value("9")
    expect(page.locator("input[name='ntfy_topic']")).to_have_value("example-topic")
    page.set_viewport_size({"width": 320, "height": 800})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")

    page.get_by_role("button", name="Turn off").click()
    expect(state).to_have_text("off")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_one_nearby_device_can_have_its_own_settings_or_none(page: Page, base_url: str) -> None:
    from datetime import UTC, datetime

    from src.api import _engine
    from src.database import get_session
    from src.models import NearbyDevice

    identity, now = "f" * 64, datetime.now(UTC)
    with get_session(_engine) as session:
        details = {"source": "Bluetooth", "name": "Own settings speaker", "scan_count": 1}
        session.add(NearbyDevice(identity=identity, first_seen=now, last_seen=now, **details))
    page.goto(f"{base_url}/nearby")
    page.get_by_role("link", name="Own settings speaker").click()
    page.wait_for_url(f"**/nearby/{identity}")
    expect(page.locator("#nearby-own input[name='away_minutes']")).to_be_disabled()
    page.get_by_role("radio", name="Own settings for this device").check()
    expect(page.locator("#nearby-own input[name='away_minutes']")).to_be_enabled()
    page.locator("input[name='away_minutes']").fill("17")
    page.get_by_role("button", name="Send test notification").click()
    expect(page.locator(".ns-toast.ns-nearby_test")).to_contain_text("Own settings speaker")
    page.locator(".ns-toast.ns-nearby_test .ns-close").click()
    with page.expect_navigation():
        page.get_by_role("button", name="Save", exact=True).click()
    expect(page.get_by_role("radio", name="Own settings for this device")).to_be_checked()
    expect(page.locator("input[name='away_minutes']")).to_have_value("17")

    page.get_by_role("radio", name="Never notify about this device").check()
    with page.expect_navigation():
        page.get_by_role("button", name="Save", exact=True).click()
    expect(page.locator("#nearby-own input[name='away_minutes']")).to_be_disabled()
    page.set_viewport_size({"width": 320, "height": 800})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.get_by_role("link", name="Back to nearby devices").click()
    expect(page.locator("tr", has_text="Own settings speaker").locator(".notify-mode")).to_have_text("🔕 Never")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_compact_columns(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    long_ip = "2001:db8:1234:5678:3e22:fbff:fe10:2030"
    with get_session(_engine) as session:
        session.add(Device(mac_address="02:E2:E1:00:00:04", device_type="network", ip_address=long_ip))
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"{base_url}/?sort=last_seen&order=desc")
    heading = "thead th[data-column='{}']"
    expect(page.get_by_role("link", name="Tags")).to_have_text("Tags")
    limits = {"status": 60, "type": 70, "ip": 165, "last_seen": 75, "first_seen": 75, "ping_loss": 80}
    for key, limit in limits.items():
        assert page.locator(heading.format(key)).bounding_box()["width"] <= limit, key
    icon = page.locator("#device-table-body .type-icon").first
    expect(icon).to_have_attribute("title", re.compile(r".+"))
    assert icon.locator("svg").bounding_box()["width"] > 8


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_type_icons_are_centred_like_status_icons(page: Page, base_url: str, scheme: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    mac = "02:E2:E1:00:00:05"
    with get_session(_engine) as session:
        if session.query(Device).filter_by(mac_address=mac).first() is None:
            session.add(Device(mac_address=mac, device_type="network"))
    page.emulate_media(color_scheme=scheme)
    page.goto(base_url)
    measured = page.evaluate(
        """() => {
            const box = e => e.getBoundingClientRect();
            const middle = r => [r.x + r.width / 2, r.y + r.height / 2];
            const status = box(document.querySelector('#device-table-body button.trust-icon'));
            const offsets = [], sizes = [];
            for (const icon of document.querySelectorAll('#device-table-body .type-icon')) {
                const outer = middle(box(icon)), inner = middle(box(icon.querySelector('svg')));
                offsets.push(Math.abs(outer[0] - inner[0]), Math.abs(outer[1] - inner[1]));
                sizes.push(Math.abs(box(icon).width - status.width), Math.abs(box(icon).height - status.height));
            }
            const drawings = [...document.querySelectorAll('symbol[id^="type-"] path')].map(path => {
                const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
                const group = document.createElementNS('http://www.w3.org/2000/svg', 'g');
                group.append(path.cloneNode());
                svg.append(group);
                document.body.append(svg);
                const b = group.getBBox();
                svg.remove();
                return Math.max(Math.abs(b.x + b.width / 2 - 8), Math.abs(b.y + b.height / 2 - 8));
            });
            return {offset: Math.max(...offsets), size: Math.max(...sizes), drawing: Math.max(...drawings)};
        }"""
    )
    assert measured["offset"] <= 0.5 and measured["size"] <= 0.5 and measured["drawing"] <= 0.1, measured


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_networks_are_picked_typed_edited_and_removed(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    _dismiss_notifications()
    first, second, hidden = "02:E2:E2:00:00:01", "02:E2:E2:00:00:02", "02:E2:E2:00:00:03"
    with get_session(_engine) as session:
        for mac, name in ((first, "Picker Home"), (second, "Picker Home"), (hidden, "<Hidden>")):
            if session.query(Device).filter_by(mac_address=mac).first() is None:
                session.add(Device(mac_address=mac, device_type="wifi_ap", ssid=name))
    page.goto(f"{base_url}/alerts")
    card = page.locator("#alert-evil_twin")
    card.locator("summary").click()
    for button in card.get_by_role("button", name="Remove network").all()[::-1]:
        button.click()
    names = card.locator("[data-ssid]")

    group = card.locator(".seen-network", has_text="Picker Home")
    group.locator("input[data-all]").check()
    expect(names).to_have_count(1)
    expect(names.first).to_have_value("Picker Home")
    expect(card.locator("[data-ap]")).to_have_count(2)

    card.locator(f"input[data-mac='{hidden}']").check()
    expect(names).to_have_count(2)
    expect(names.nth(1)).to_be_focused()
    names.nth(1).fill("Picker Secret")

    card.get_by_role("button", name="Type a network (also hidden ones)").click()
    names.nth(2).fill("Picker Typed")
    card.locator("[data-network]").nth(2).get_by_role("button", name="Add MAC address").click()
    card.locator("[data-network]").nth(2).locator("[data-ap]").fill("02-e2-e2-00-00-09")

    card.locator(f"input[data-mac='{second}']").uncheck()
    expect(card.locator("[data-ap]")).to_have_count(3)
    assert group.locator("input[data-all]").evaluate("box => box.indeterminate")

    card.get_by_role("button", name="Save options").click()
    expect(card.locator(".message")).to_contain_text("Saved")
    saved = page.evaluate("fetch('/api/v1/alerts').then(response => response.json())")
    options = next(item["options"] for item in saved["alerts"] if item["key"] == "evil_twin")
    assert options["networks"] == [
        {"ssid": "Picker Home", "aps": [first]},
        {"ssid": "Picker Secret", "aps": [hidden]},
        {"ssid": "Picker Typed", "aps": ["02:E2:E2:00:00:09"]},
    ]
    page.reload()
    card.locator("summary").click()
    expect(card.locator(f"input[data-mac='{hidden}']")).to_be_checked()
    card.locator("[data-network]").nth(2).get_by_role("button", name="Remove network").click()
    expect(names).to_have_count(2)
    card.locator("[data-filter]").fill("no such network")
    expect(group).to_be_hidden()
    page.set_viewport_size({"width": 320, "height": 800})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def _dismiss_notifications() -> None:
    from datetime import UTC, datetime

    from src.api import _engine
    from src.database import get_session
    from src.models import Notification

    with get_session(_engine) as session:
        unread = session.query(Notification).filter(Notification.read_at.is_(None))
        unread.update({Notification.read_at: datetime.now(UTC).replace(tzinfo=None)}, synchronize_session=False)


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_alerts_can_be_switched_configured_and_tested(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import EventSetting

    _dismiss_notifications()
    with get_session(_engine) as session:
        session.query(EventSetting).delete()  # the browser tests share one database
    page.goto(base_url)
    page.get_by_role("link", name="Alerts", exact=True).click()
    page.wait_for_url("**/alerts")
    expect(page.get_by_role("switch")).to_have_count(len(SPECS) + 1)
    expect(page.locator("#alert-router_resources")).to_be_visible()
    card = page.locator("#alert-new_port")
    switch = card.get_by_role("switch")
    switch.click()
    expect(card.locator(".message")).to_have_text("Switched on.")
    card.locator("summary").click()
    card.locator("[data-option='rescan_hours'] input").fill("12")
    card.locator("[data-option='priority'] select").select_option(label="Urgent")
    card.get_by_role("button", name="Save options").click()
    expect(card.locator(".message")).to_have_text("Saved.")
    card.get_by_role("button", name="Send test").click()
    toast = page.locator(".ns-toast.ns-alert_new_port")
    expect(toast).to_contain_text("Test: New open port")
    toast.locator(".ns-close").click()
    page.reload()
    expect(switch).to_be_checked()
    card.locator("summary").click()
    expect(card.locator("[data-option='rescan_hours'] input")).to_have_value("12")

    twin = page.locator("#alert-evil_twin")
    twin.get_by_role("switch").click()  # needs a network name first
    expect(twin.locator(".message")).to_contain_text("at least one network")
    expect(twin.get_by_role("switch")).not_to_be_checked()
    expect(twin.locator("details")).to_have_attribute("open", "")
    twin.get_by_role("button", name="Type a network (also hidden ones)").click()
    twin.locator("[data-ssid]").fill("My Home, upstairs")
    twin.get_by_role("switch").click()
    expect(twin.locator(".message")).to_have_text("Switched on.")

    page.locator("#alerts-enabled").click()
    expect(page.locator("#alerts-active")).to_have_text("Paused")
    page.locator("#alerts-enabled").click()
    expect(page.locator("#alerts-active")).to_have_text(f"2 of {len(SPECS)} switched on")
    page.set_viewport_size({"width": 320, "height": 800})
    for other in page.locator("[data-alert] summary").all():
        if not other.evaluate("e => e.parentElement.open"):
            other.click()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    for changed, box in ((card, switch), (twin, twin.get_by_role("switch"))):
        box.click()
        expect(changed.locator(".message")).to_have_text("Switched off.")


@pytest.mark.e2e
@pytest.mark.timeout(60)
@pytest.mark.parametrize("width", [320, 390, 900, 1280, 1440])
@pytest.mark.parametrize("cause", ["scan", "refresh"])
def test_page_messages_do_not_move_the_table(page: Page, base_url: str, width: int, cause: str) -> None:
    if width < 700:
        _dismiss_notifications()  # on a phone the pop-ups use the whole width; wider screens must cope with them
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(base_url)
    top = "document.querySelector('.table-scroll').getBoundingClientRect().top + scrollY"
    before = page.evaluate(top)
    failed = {"status": 503, "content_type": "application/json", "body": '{"detail": "Try later"}'}
    if cause == "scan":
        page.route("**/api/v1/port-scan?*", lambda route: route.fulfill(**failed))
        page.route(
            "**/api/v1/port-scan",
            lambda route: (
                route.fulfill(**failed)
                if route.request.method == "POST"
                else route.fulfill(content_type="application/json", body='{"state": "idle"}')
            ),
        )
        asks = page.evaluate(
            "(button => { button.click(); return !button.dataset.portScan || button.dataset.known === '1'; })"
            "(document.querySelector('[data-port-scan]'))"
        )
        if asks:  # all devices, or one with ports on record: the scan asks first
            page.get_by_role("dialog").get_by_role("button", name="Replace", exact=True).click()
        message = page.locator("#port-scan-status")
        expect(message).to_contain_text("Try later")
    else:
        page.route("**/api/v1/devices-table*", lambda route: route.fulfill(**failed))
        page.locator("#device-refresh").click()
        message = page.locator("#request-error")
        expect(message).to_be_visible()
    assert page.evaluate(top) == before
    message.locator("xpath=..").get_by_role("button").click()
    if cause == "scan":
        expect(message).to_have_text("")
    else:
        expect(message).to_have_count(0)
    assert page.evaluate(top) == before


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_toasts_keep_their_coloured_edge_in_the_light_theme(page: Page, base_url: str) -> None:
    page.emulate_media(color_scheme="light")
    page.goto(base_url)
    edge = page.evaluate(
        """() => ['ns-left', 'ns-arrived', 'ns-nearby_visible', 'ns-alert', 'ns-alert-high'].map(kind => {
            const toast = document.createElement('div');
            toast.className = 'ns-toast ' + kind;
            document.body.append(toast);
            const colour = getComputedStyle(toast).borderLeftColor;
            toast.remove();
            return colour;
        })"""
    )
    assert len(set(edge)) == 5 and "rgb(221, 221, 221)" not in edge


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_not_set_status_has_no_white_box_in_the_dark_theme(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    with get_session(_engine) as session:
        session.add(Device(mac_address="02:E2:E1:00:00:06", device_type="network"))
    page.emulate_media(color_scheme="dark")
    page.goto(base_url)
    box = page.locator("button.trust-tone-unset").first
    assert box.evaluate("e => getComputedStyle(e).backgroundColor") == "rgba(0, 0, 0, 0)"


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_device_page_shows_identification_sources(page: Page, base_url: str) -> None:
    import json as _json

    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    mac = "02:E2:E0:00:00:0E"
    evidence = {
        "router": {"name": "Kitchen tablet", "detail": "FRITZ!Box: Wi-Fi, online", "seen": "2026-12-01T10:00:00+00:00"},
        "ttl": {
            "os": "Linux/Android/Apple (TTL 64 family)",
            "detail": "ping reply TTL 64",
            "seen": "2026-12-01T10:00:00+00:00",
        },
    }
    with get_session(_engine) as session:
        session.add(
            Device(
                mac_address=mac,
                device_type="network",
                device_name="Kitchen tablet",
                os_guess="Linux/Android/Apple (TTL 64 family)",
                identity=_json.dumps(evidence),
            )
        )
    page.goto(f"{base_url}/devices/{mac}")
    rows = page.locator("#identification tbody tr")
    expect(rows).to_have_count(2)
    expect(rows.first).to_contain_text("Router client list")
    expect(rows.first).to_contain_text("Kitchen tablet")
    expect(rows.nth(1)).to_contain_text("ping reply TTL 64")
    expect(page.get_by_text("Operating system (guess)")).to_be_visible()
    page.goto(base_url)
    row = page.locator("#device-table-body tr").filter(has_text="Kitchen tablet")
    expect(row.locator("td.device-vendor .os-guess")).to_have_text("Linux/Android/Apple (TTL 64 family)")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_back_to_dashboard_button_keeps_the_sort(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:0F"
    _seed_presence(mac, "Sorted back button device")
    page.goto(base_url)
    page.locator("th a.sort-link", has_text="Category").click()
    page.wait_for_url("**/?sort=category&order=asc")
    before = _names(page)
    page.locator("#device-table-body a[href^='/devices/']").first.click()
    page.wait_for_url("**/devices/**")
    back = page.get_by_role("link", name="Back to dashboard")
    expect(back).to_have_attribute("href", "/?sort=category&order=asc")
    back.click()
    page.wait_for_url("**/?sort=category&order=asc")
    assert _names(page) == before
    # Arriving at the device page from elsewhere: the button opens the sorted dashboard (fresh rows).
    page.goto(f"{base_url}/devices/{mac}/timeline")
    page.get_by_role("link", name="Back to device").click()
    page.get_by_role("link", name="Back to dashboard").click()
    page.wait_for_url("**/?sort=category&order=asc")
    expect(page.locator("th[aria-sort='ascending']")).to_contain_text("Category")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_u_goes_up_a_level_but_not_while_typing(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:00:1F"
    _seed_presence(mac, "Up a level device")
    page.goto(f"{base_url}/devices/{mac}/timeline")
    page.keyboard.press("u")
    page.wait_for_url(f"**/devices/{mac}")
    page.keyboard.press("u")
    page.wait_for_url("**/")
    page.goto(f"{base_url}/alerts")
    field = page.locator("input[type=text], input:not([type]), textarea").first
    if field.count():
        field.focus()
        page.keyboard.press("u")
        expect(page).to_have_url(f"{base_url}/alerts")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_the_table_is_used_with_the_arrow_keys_enter_and_s(page: Page, base_url: str) -> None:
    macs = ["02:E2:E0:00:00:2A", "02:E2:E0:00:00:2B", "02:E2:E0:00:00:2C"]
    for index, mac in enumerate(macs):
        _seed_presence(mac, f"Keyboard device {index}")
    page.goto(f"{base_url}/?q=Keyboard+device&sort=name&order=asc")
    selected = page.locator("#device-table-body tr.kbd-selected")
    expect(selected).to_have_count(0)
    page.keyboard.press("ArrowDown")
    expect(selected).to_have_count(1)
    first = selected.inner_text()
    page.keyboard.press("ArrowDown")
    assert selected.inner_text() != first
    page.keyboard.press("ArrowUp")
    assert selected.inner_text() == first
    box = selected.locator("input[data-select]")
    expect(box).not_to_be_checked()
    page.keyboard.press("Space")
    expect(box).to_be_checked()
    page.keyboard.press("Space")
    expect(box).not_to_be_checked()
    page.keyboard.press("s")
    expect(page.locator("#status-menu")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#status-menu")).to_be_hidden()
    page.evaluate("document.activeElement.blur()")  # closing the picker leaves focus on the status button
    page.keyboard.press("Enter")
    page.wait_for_url("**/devices/**")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_x_ticks_escape_clears_slash_searches_and_r_refreshes(page: Page, base_url: str) -> None:
    for index, mac in enumerate(["02:E2:E0:00:00:4A", "02:E2:E0:00:00:4B"]):
        _seed_presence(mac, f"Shortcut device {index}")
    page.goto(f"{base_url}/?q=Shortcut+device")
    page.keyboard.press("ArrowDown")
    box = page.locator("#device-table-body tr.kbd-selected input[data-select]")
    page.keyboard.press("x")
    expect(box).to_be_checked()
    expect(page.locator("#bulk-bar")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#device-table-body tr.kbd-selected")).to_have_count(0)
    expect(page.locator("#device-table-body input[data-select]:checked")).to_have_count(0)
    expect(page.locator("#bulk-bar")).to_be_hidden()
    with page.expect_response("**/api/v1/devices-table*"):
        page.keyboard.press("r")
    page.keyboard.press("/")
    expect(page.locator("input.filter-search")).to_be_focused()
    page.keyboard.type("r")  # typing in the box is not a shortcut; / selected the old text, so it is replaced
    expect(page.locator("input.filter-search")).to_have_value("r")
    page.keyboard.press("Escape")
    expect(page.locator("input.filter-search")).not_to_be_focused()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_g_then_a_letter_opens_a_page(page: Page, base_url: str) -> None:
    page.goto(base_url)
    for letter, path in (("n", "/nearby"), ("i", "/internet"), ("s", "/statistics"), ("a", "/alerts"), ("r", "/radio")):
        page.keyboard.press("g")
        page.keyboard.press(letter)
        page.wait_for_url(f"**{path}")
        page.keyboard.press("g")
        page.keyboard.press("d")
        page.wait_for_url(f"{base_url}/")
    expect(page.locator("a[href='/nearby'] u")).to_have_text("N")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_the_arrow_keys_hold_back_a_refresh_until_the_pointer_moves(page: Page, base_url: str) -> None:
    _seed_presence("02:E2:E0:00:00:3A", "Held back device")
    page.clock.install()
    page.goto(base_url)
    page.mouse.move(2, 2)  # outside the table
    page.keyboard.press("ArrowDown")
    page.clock.fast_forward(35_000)
    expect(page.locator("#refresh-paused")).to_be_visible()
    page.mouse.move(6, 6)  # the pointer takes over, and it is not over the table
    expect(page.locator("#refresh-paused")).to_be_hidden()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_device_page_suggests_the_same_device_under_an_older_mac(page: Page, base_url: str) -> None:
    from datetime import UTC, datetime, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import Device, VisibilityWindow

    now = datetime.now(UTC).replace(tzinfo=None, microsecond=0)
    old, new = "AE:E2:E0:00:00:10", "AE:E2:E0:00:00:11"
    with get_session(_engine) as session:
        for mac, name, start in ((old, "Old private address", -5), (new, "New private address", -2)):
            session.add(
                Device(mac_address=mac, device_type="network", device_name=name, ping_ttl=17, open_ports="49999/x")
            )
            session.add(
                VisibilityWindow(
                    mac_address=mac,
                    first_seen=now + timedelta(hours=start),
                    last_seen=now + timedelta(hours=start + 2),
                )
            )
    page.goto(f"{base_url}/devices/{new}")
    card = page.locator("#similar")
    expect(card).to_contain_text("Possibly the same device")
    expect(card.get_by_role("link", name="Old private address")).to_have_attribute("href", f"/devices/{old}")
    expect(card).to_contain_text("same ping TTL (17)")
    expect(card).to_contain_text("stopped being seen 60 min before")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_saving_the_missing_settings_switches_the_alert_on(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import EventSetting

    def reset() -> None:
        with get_session(_engine) as session:
            session.query(EventSetting).delete()  # the browser tests share one database

    def add_network(name: str) -> None:
        twin.get_by_role("button", name="Type a network (also hidden ones)").click()
        twin.locator("[data-ssid]").last.fill(name)

    reset()
    try:
        page.goto(f"{base_url}/alerts")
        twin = page.locator("#alert-evil_twin")
        toggle = twin.get_by_role("switch")
        message = twin.locator(".message")
        save = twin.get_by_role("button", name="Save options")

        toggle.click()
        expect(message).to_contain_text("at least one network")
        expect(toggle).not_to_be_checked()
        add_network("Auto Home")
        save.click()
        expect(message).to_have_text("Saved and switched on.")
        expect(toggle).to_be_checked()
        expect(page.locator("#alerts-active")).to_have_text(f"1 of {len(SPECS)} switched on")
        page.reload()
        expect(toggle).to_be_checked()

        # Switched off on purpose: saving must not switch it on again, also not after a reload.
        toggle.click()
        expect(message).to_have_text("Switched off.")
        twin.locator("summary").click()
        add_network("Auto Other")
        save.click()
        expect(message).to_have_text("Saved. This alert is switched off.")
        page.reload()
        expect(toggle).not_to_be_checked()

        # Filling in what was missing is enough, without touching the switch first.
        reset()
        page.reload()
        twin.locator("summary").click()
        add_network("Auto First")
        save.click()
        expect(message).to_have_text("Saved and switched on.")
        expect(toggle).to_be_checked()

        # Any alert whose switching-on failed on its options finishes it on Save.
        ports = page.locator("#alert-new_port")
        ports.locator("summary").click()
        hours = ports.locator("[data-option='rescan_hours'] input")
        hours.fill("999999")
        ports.get_by_role("switch").click()
        expect(ports.get_by_role("switch")).not_to_be_checked()
        hours.fill("12")
        ports.get_by_role("button", name="Save options").click()
        expect(ports.locator(".message")).to_have_text("Saved and switched on.")
        expect(ports.get_by_role("switch")).to_be_checked()
    finally:
        reset()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_internet_history_and_prioritization(page: Page, base_url: str) -> None:
    from datetime import UTC, datetime, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import Device, LineSample, PriorityPeriod, TrafficHour, WifiSample

    now = datetime.now(UTC).replace(tzinfo=None, microsecond=0)
    mac, router = "02:E2:E1:00:00:07", "E2E router"
    with get_session(_engine) as session:
        session.add(Device(mac_address=mac, device_type="network", device_name="History <b>device</b>"))
        for minute in range(0, 90, 5):
            at = now - timedelta(minutes=minute)
            session.add(
                LineSample(
                    router=router,
                    at=at,
                    online=minute not in (30, 35),
                    rate_down_kbit=100000,
                    crc_errors=200 - minute,
                    prio_realtime_bps=200000,
                    prio_high_bps=0,
                    prio_default_bps=700000,
                    prio_low_bps=100000,
                )
            )
            session.add(WifiSample(router=router, mac_address=mac, at=at, signal_dbm=-57, speed_down_kbit=866000))
        hour = now.replace(minute=0, second=0)
        session.add(TrafficHour(router=router, subject=mac, hour=hour, down_bytes=5_000_000_000, up_bytes=300_000_000))
        for suffix, down, up in [("08", 100, 200), ("09", 0, 1000), ("10", 500, 0)]:
            session.add(
                TrafficHour(router=router, subject=f"02:E2:E1:00:00:{suffix}", hour=hour, down_bytes=down, up_bytes=up)
            )
        started = now - timedelta(hours=1)
        session.add(PriorityPeriod(router=router, mac_address=mac, kind="active", start=started))
    try:
        errors: list[str] = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(base_url)
        page.get_by_role("link", name="Internet", exact=True).click()
        expect(page.locator("[data-tile=prio_default_bps] b")).to_have_text("70 %")
        for table in ("traffic", "priority"):
            expect(page.locator(f"[data-table={table}]")).to_contain_text("History <b>device</b>")
        traffic = page.locator("[data-table=traffic]")
        ratio = traffic.get_by_role("button", name="Up / down")
        values = traffic.locator("tbody td:nth-child(5)")
        ratio.click()
        expect(values).to_have_text(["200 %", "6 %", "0 %", "–"])
        ratio.click()
        expect(values).to_have_text(["0 %", "6 %", "200 %", "–"])
        traffic.get_by_role("button", name="Download").click()
        expect(values).to_have_text(["6 %", "0 %", "200 %", "–"])
        traffic.get_by_role("button", name="Upload").click()
        expect(values).to_have_text(["6 %", "–", "200 %", "0 %"])
        traffic.get_by_role("button", name="MAC").click()
        expect(values).to_have_text(["6 %", "200 %", "–", "0 %"])
        traffic.get_by_role("button", name="Name").click()
        expect(values).to_have_text(["200 %", "–", "0 %", "6 %"])
        traffic.get_by_role("button", name="Share").click()
        expect(values).to_have_text(["6 %", "–", "0 %", "200 %"])
        ratio.click()
        expect(page.locator("[data-table=events]")).to_contain_text("Outage")
        chart = page.locator("[data-chart=classes]")
        chart.locator("svg").focus()
        expect(chart.locator(".chart-tip")).to_contain_text("Real-time")
        chart.get_by_text("Show as table").click()
        expect(chart.locator("table")).to_contain_text("700 kbit/s")
        page.set_viewport_size({"width": 320, "height": 720})
        page.wait_for_timeout(300)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        with page.expect_response("**/api/v1/history/traffic?hours=168*"):
            page.select_option("[data-range]", "168")
        expect(page.locator("[data-history]")).to_have_attribute("aria-busy", "false")
        expect(values).to_have_text(["200 %", "6 %", "0 %", "–"])
        expect(traffic.locator("tbody a")).to_have_count(4)
        traffic.get_by_role("link", name="02:E2:E1:00:00:08").click()
        expect(page.get_by_role("heading", name="02:E2:E1:00:00:08")).to_be_visible()
        expect(page.locator("[data-range]")).to_have_value("168")
        expect(page.locator("[data-chart=traffic] svg")).to_be_visible()
        page.goto(f"{base_url}/devices/{mac}")
        expect(page.locator("[data-tile=signal] b")).to_have_text("-57 dBm")
        expect(page.locator("[data-chart=traffic] svg")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert errors == []
    finally:
        with get_session(_engine) as session:
            for model in (LineSample, WifiSample, TrafficHour, PriorityPeriod):
                session.query(model).filter_by(router=router).delete()
            session.query(Device).filter_by(mac_address=mac).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_filter_save_and_open_with_default(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device, SavedFilter

    with get_session(_engine) as session:
        for index, status in enumerate(("family", "family", "guest")):
            session.add(
                Device(
                    mac_address=f"02:F1:17:E2:00:{index:02X}",
                    device_type="network",
                    device_name=f"Filter test {index}",
                    trust_status=status,
                )
            )
    try:
        page.goto(base_url + "/?show=all")
        page.get_by_role("searchbox", name="Search").fill("filter test")
        page.keyboard.press("Enter")
        expect(page.locator(".filter-result")).to_contain_text("Showing 3 of")
        page.locator("summary", has_text="Tags").click()
        page.get_by_role("checkbox", name="Family").check()
        page.locator(".filter-result").click()  # closing the list applies it
        expect(page.locator(".filter-result")).to_contain_text("Showing 2 of")
        expect(page.locator("#device-table-body tr")).to_have_count(2)

        page.get_by_text("Save filter…").click()
        page.get_by_role("textbox", name="Name").fill("Family test")
        page.get_by_role("checkbox", name="Open the table with this filter").check()
        page.get_by_role("button", name="Save", exact=True).click()
        expect(page.locator("#saved-filter")).to_contain_text("Family test ★ default")

        page.goto(base_url)
        expect(page).to_have_url(re.compile(r"q=filter\+test&status=family$"))
        page.get_by_role("link", name="Clear filter").click()
        expect(page.locator(".filter-result")).to_contain_text("Showing all")
        page.get_by_role("button", name="Stop opening with this").wait_for(state="hidden")
        page.locator("#saved-filter").select_option(label="Family test ★ default")
        page.get_by_role("button", name="Stop opening with this").click()
        expect(page.locator("#saved-filter")).not_to_contain_text("★ default")
        page.goto(base_url)
        expect(page.locator(".filter-result")).to_contain_text("Showing all")
    finally:
        with get_session(_engine) as session:
            session.query(SavedFilter).delete()
            session.query(Device).filter(Device.mac_address.like("02:F1:17:E2:00:%")).delete(synchronize_session=False)


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_select_hide_show_again_and_delete(page: Page, base_url: str) -> None:
    from datetime import UTC, datetime

    from src.api import _engine
    from src.database import get_session
    from src.models import Device, VisibilityWindow

    now = datetime.now(UTC).replace(tzinfo=None)
    macs = [f"02:B0:1C:00:00:{index:02X}" for index in range(3)]
    with get_session(_engine) as session:
        for index, mac in enumerate(macs):
            session.add(Device(mac_address=mac, device_type="network", device_name=f"Bulk test {index}"))
            session.add(VisibilityWindow(mac_address=mac, first_seen=now, last_seen=now))
    page.on("dialog", lambda dialog: dialog.accept())
    try:
        page.goto(base_url + "/?q=bulk+test")
        expect(page.locator("#bulk-bar")).to_be_hidden()
        boxes = page.locator("input[data-select]")
        boxes.nth(0).click()
        boxes.nth(2).click(modifiers=["Shift"])  # a range
        expect(page.locator("#bulk-count")).to_have_text("3 devices selected")
        boxes.nth(1).click()
        page.get_by_role("button", name="Hide", exact=True).click()
        expect(page.locator("#port-scan-status")).to_contain_text("Hid 2 devices")
        expect(page.locator("#device-table-body tr")).to_have_count(1)
        page.locator(".filter-result a", has_text="2 hidden").click()
        # Ticking and filtering only work once a new page's scripts have run: wait_for_url waits for that.
        page.wait_for_url(re.compile("hidden=include"))
        expect(page.locator(".hidden-badge")).to_have_count(2)

        page.locator("select[name=hidden]").select_option("only")
        page.wait_for_url(re.compile("hidden=only"))
        expect(page.locator("#device-table-body tr")).to_have_count(2)
        page.locator("#select-page").check()
        page.get_by_role("button", name="Show again").click()
        expect(page.locator("#port-scan-status")).to_contain_text("2 devices shown again")

        page.goto(base_url + "/?q=bulk+test")
        page.locator("#select-page").check()
        page.get_by_role("button", name="Delete…").click()
        expect(page.locator("#port-scan-status")).to_contain_text("Deleted 3 devices")
        expect(page.locator("#device-table-body")).to_contain_text("No devices match this filter.")
    finally:
        with get_session(_engine) as session:
            session.query(VisibilityWindow).filter(VisibilityWindow.mac_address.in_(macs)).delete()
            session.query(Device).filter(Device.mac_address.in_(macs)).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_allow_bluetooth_inspection_in_bulk(page: Page, base_url: str) -> None:
    from datetime import UTC, datetime

    from src.api import _engine
    from src.database import get_session
    from src.models import Device, VisibilityWindow

    now = datetime.now(UTC).replace(tzinfo=None)
    macs = [f"02:B0:1D:00:00:{index:02X}" for index in range(2)]
    with get_session(_engine) as session:
        for index, mac in enumerate(macs):
            session.add(
                Device(
                    mac_address=mac, device_type="bluetooth", device_name=f"Inspect test {index}", ble_metadata={"x": 1}
                )
            )
            session.add(VisibilityWindow(mac_address=mac, first_seen=now, last_seen=now))
    page.on("dialog", lambda dialog: dialog.accept())
    try:
        page.goto(base_url + "/?q=inspect+test")
        boxes = page.locator("input[data-select]")
        expect(page.locator("input[data-select][data-allowed]")).to_have_count(0)
        page.locator("#select-page").check()
        page.get_by_role("button", name="Allow inspection").click()
        expect(page.locator("#port-scan-status")).to_contain_text("Bluetooth inspection is allowed for 2 devices")
        expect(page.locator("input[data-select][data-allowed]")).to_have_count(2)

        page.goto(base_url + "/devices/" + macs[0])
        expect(page.locator("#ble-inspection input[type=checkbox]")).to_be_checked()
        with page.expect_response(lambda response: response.url.endswith("/inspection-permission")):
            page.locator("#ble-inspection input[type=checkbox]").uncheck()  # the tick is the saved decision
        page.goto(base_url + "/?q=inspect+test")
        expect(boxes.first).to_be_visible()
        expect(page.locator("input[data-select][data-allowed]")).to_have_count(1)

        page.locator("#select-page").check()
        page.get_by_role("button", name="Ask before inspecting").click()
        expect(page.locator("#port-scan-status")).to_contain_text("2 devices will ask before Bluetooth inspection")
        expect(page.locator("input[data-select][data-allowed]")).to_have_count(0)
    finally:
        with get_session(_engine) as session:
            session.query(VisibilityWindow).filter(VisibilityWindow.mac_address.in_(macs)).delete()
            session.query(Device).filter(Device.mac_address.in_(macs)).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_statistics_page(page: Page, base_url: str) -> None:
    from datetime import UTC, datetime, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.history.pings import record_scan
    from src.models import CollectorRun, Device, VisibilityWindow

    now = datetime.now(UTC).replace(tzinfo=None)
    mac = "02:5A:A7:00:00:01"
    with get_session(_engine) as session:
        # Hours without the collector are left out of the heatmap: let it have run for a day.
        run = CollectorRun(started_at=now - timedelta(days=1), last_heartbeat_at=now, interval_seconds=60)
        session.add(run)
        session.flush()
        run_id = run.id
        session.add(Device(mac_address=mac, device_type="bluetooth", device_name="Statistics buds"))
        session.add(VisibilityWindow(mac_address=mac, first_seen=now - timedelta(hours=3), last_seen=now))
        record_scan(session, datetime.now(UTC) - timedelta(minutes=10), 7.5, {"bluetooth": 1}, {"SSDP": "test failure"})
    errors: list[str] = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(base_url)
        page.get_by_role("link", name="Statistics", exact=True).click()
        expect(page.get_by_role("heading", name="Statistics", exact=True)).to_be_visible()
        expect(page.locator("[data-status]")).to_contain_text("Updated")
        for name in ("seen", "bluetooth", "presence-heat", "duration"):
            expect(page.locator(f'[data-chart="{name}"] svg')).to_have_count(1)
        heat = page.locator('[data-chart="presence-heat"] svg')
        heat.focus()
        page.keyboard.press("ArrowDown")
        expect(page.locator('[data-chart="presence-heat"] .chart-tip')).to_contain_text("Tue 00")
        page.locator("[data-heat-kind]").select_option("bluetooth")
        expect(page.locator('[data-table="failed"]')).to_contain_text("test failure")
        expect(page.locator('[data-tile="scans"] b')).to_have_text("1")
        page.set_viewport_size({"width": 360, "height": 800})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert not errors
    finally:
        from src.models import ScanSample

        with get_session(_engine) as session:
            session.query(VisibilityWindow).filter_by(mac_address=mac).delete()
            session.query(Device).filter_by(mac_address=mac).delete()
            session.query(ScanSample).delete()
            session.query(CollectorRun).filter_by(id=run_id).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_bluetooth_lookalikes_chain_and_merge(page: Page, base_url: str) -> None:
    from datetime import UTC, datetime, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import Device, VisibilityWindow

    now = datetime.now(UTC).replace(tzinfo=None)
    macs = [f"02:B1:E2:00:00:{step:02X}" for step in range(3)]
    advert = {"address_type": "random", "companies": ["Apple, Inc. (0x004C)"]}
    with get_session(_engine) as session:
        for step, mac in enumerate(macs):
            end = now - timedelta(minutes=16 * (2 - step))
            session.add(
                Device(mac_address=mac, device_type="bluetooth", device_name="E2E rotating buds", ble_metadata=advert)
            )
            session.add(
                VisibilityWindow(
                    mac_address=mac, first_seen=end - timedelta(minutes=15), last_seen=end, signal_strength_dbm=-60.0
                )
            )
    page.on("dialog", lambda dialog: dialog.accept())
    try:
        page.goto(f"{base_url}/devices/{macs[-1]}")
        expect(page.get_by_role("heading", name="Open TCP ports")).to_have_count(0)
        expect(page.get_by_role("heading", name="UDP ports")).to_have_count(0)
        expect(page.locator("[data-port-scan]")).to_have_count(0)
        expect(page.locator(".container > .card").last.locator("h2")).to_have_text("Notes & Photo")
        section = page.locator("#lookalikes")
        expect(section.get_by_role("heading", name="Same name and vendor")).to_be_visible()
        expect(section.locator(".chain")).to_have_count(1)
        expect(section.locator(".chain-head")).to_contain_text("3 addresses")
        expect(section.locator(".sighting-table")).to_contain_text("-60 dBm")
        section.get_by_role("button", name="Merge this chain into this device").click()
        expect(page.locator("#merged-records")).to_contain_text(macs[0])
        expect(page.locator("#lookalikes")).to_contain_text("No other records with this name and vendor.")
    finally:
        with get_session(_engine) as session:
            session.query(VisibilityWindow).filter(VisibilityWindow.mac_address.in_(macs)).delete()
            session.query(Device).filter(Device.mac_address.in_(macs)).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_policy_and_preview_do_not_require_live_scanners(page: Page, base_url: str) -> None:
    mac = "02:E2:E0:00:AB:71"
    _seed_presence(mac, "Policy test")
    page.goto(f"{base_url}/devices/{mac}")
    form = page.locator("#policy-settings")
    form.locator("[name=profile]").select_option("phone")
    with page.expect_navigation():
        form.get_by_role("button", name="Save device settings").click()
    expect(form.locator("[name=profile]")).to_have_value("phone")
    page.goto(f"{base_url}/alerts")
    card = page.locator("#alert-scanner_failing")
    card.locator("summary").click()
    card.get_by_role("button", name="Preview frequency").click()
    expect(card.locator(".message")).to_contain_text("Nothing sent or saved.")


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_review_selected_bluetooth_records(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    macs = [f"02:B1:E3:00:00:{step:02X}" for step in range(3)]
    with get_session(_engine) as session:
        for i, mac in enumerate(macs):
            session.add(
                Device(mac_address=mac, device_type="bluetooth", device_name=f"ReviewCase {i}", vendor=f"Company {i}")
            )
    try:
        page.goto(base_url + "/?q=ReviewCase")
        review = page.get_by_role("button", name="Review Bluetooth merge")
        page.locator(f'input[data-select][value="{macs[1]}"]').click()
        expect(review).to_be_hidden()
        page.locator(f'input[data-select][value="{macs[0]}"]').click()
        review.click()
        section = page.locator("#lookalikes")
        expect(section).to_have_attribute("data-mac", macs[1])
        expect(section).not_to_contain_text("ReviewCase 2")
        section.get_by_text("Keep this instead").click()
        expect(section).to_have_attribute("data-mac", macs[0])
        section.locator("[data-merge-pick]").check()
        page.once("dialog", lambda dialog: dialog.dismiss())
        section.locator("[data-merge-selected]").click()
        expect(section.locator("[data-merge-pick]")).to_be_checked()
        page.once("dialog", lambda dialog: dialog.accept())
        section.locator("[data-merge-selected]").click()
        expect(page.locator("#merged-records")).to_contain_text(macs[1])
    finally:
        with get_session(_engine) as session:
            session.query(Device).filter(Device.mac_address.in_(macs)).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_ble_timeline_compares_real_windows_and_changes(page: Page, base_url: str) -> None:
    from datetime import UTC, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import Device, VisibilityWindow

    macs = [f"02:AB:CE:11:00:{step:02X}" for step in range(14)]
    start = datetime(2026, 1, 1, 23, 30, tzinfo=UTC).replace(tzinfo=None)
    with get_session(_engine) as session:
        for i, mac in enumerate(macs):
            first = start + timedelta(minutes=16 * (i % 13))
            metadata = {
                "address_type": "random",
                "companies": ["Example"],
                "services": ["Audio", "Battery"] if i in (0, 5) else ["Audio"],
            }
            session.add(
                Device(mac_address=mac, device_type="bluetooth", device_name="Timeline buds", ble_metadata=metadata)
            )
            session.add(
                VisibilityWindow(
                    mac_address=mac,
                    first_seen=first,
                    last_seen=first + timedelta(minutes=15),
                    signal_strength_dbm=None if i == 3 else -50 - i,
                    scan_count=8,
                )
            )
    try:
        page.goto(f"{base_url}/devices/{macs[0]}#lookalikes")
        timeline = page.locator("#ble-timeline")
        expect(timeline).to_be_visible()
        expect(timeline.locator(".bt-spark button")).to_have_count(14)
        expect(timeline.locator("[data-bars] button")).to_have_count(14)
        expect(timeline.locator("[data-summary]")).to_contain_text("Varies · Services")
        details = timeline.locator("[data-comparison]")
        expect(details).to_contain_text("Likely handover")
        expect(details).to_contain_text("Gap 1m 0s")
        expect(details).to_contain_text("Signal -1 dB")
        expect(details).to_contain_text("Only here · Battery")
        timeline.get_by_text("Matching properties", exact=False).click()
        expect(details).to_contain_text("Timeline buds")
        timeline.locator("[data-difference]").click()
        expect(details).to_contain_text(macs[5])
        timeline.locator("[data-zoom]").click()
        expect(timeline.locator("[data-zoom]")).to_have_attribute("aria-pressed", "true")
        timeline.locator("[data-scope]").select_option("1")
        expect(timeline.locator("[data-bars] button")).to_have_count(13)
        timeline.locator("[data-back]").click()
        timeline.locator("[data-reference]").select_option("1")
        expect(details).to_contain_text("Cannot merge")
        timeline.locator("[data-reference]").select_option("auto")
        timeline.locator("[data-bars] .bt-check").first.click()
        expect(details).to_contain_text("Signal change unknown")
        page.set_viewport_size({"width": 390, "height": 850})
        assert timeline.evaluate("e => e.scrollWidth <= e.clientWidth")
    finally:
        with get_session(_engine) as session:
            session.query(VisibilityWindow).filter(VisibilityWindow.mac_address.in_(macs)).delete()
            session.query(Device).filter(Device.mac_address.in_(macs)).delete()


def _luminance(rgb: str) -> float:
    """Relative luminance of an opaque sRGB computed CSS color."""
    assert rgb.startswith("rgb("), rgb
    channels = [int(value) / 255 for value in re.findall(r"\d+", rgb)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return sum(c * weight for c, weight in zip(linear, (0.2126, 0.7152, 0.0722), strict=True))


@pytest.mark.e2e
@pytest.mark.parametrize("scheme", ["dark", "light"])
@pytest.mark.parametrize("detail_page", [False, True])
def test_port_dialog_contrast(page: Page, base_url: str, scan_target: str, scheme: str, detail_page: bool) -> None:
    page.emulate_media(color_scheme=scheme)
    page.goto(f"{base_url}/devices/{scan_target}" if detail_page else base_url)
    expect(page.locator("html")).to_have_attribute("data-theme", scheme)
    # Open the shared dialog with every message visible, without starting a scan.
    page.evaluate("() => { NetSentryPortMode.ask('test device', {warning: 'Full scan warning'}); }")
    dialog = page.get_by_role("dialog", name="Keep the ports found earlier?")
    expect(dialog).to_be_visible()
    colors = dialog.locator("h2, p, li, button").evaluate_all("""nodes => nodes.map(node => {
        let surface = node;
        while (getComputedStyle(surface).backgroundColor === 'rgba(0, 0, 0, 0)') surface = surface.parentElement;
        return [node.textContent, getComputedStyle(node).color, getComputedStyle(surface).backgroundColor];
    })""")
    assert len(colors) == 8
    for label, foreground, background in colors:
        low, high = sorted((_luminance(foreground), _luminance(background)))
        ratio = (high + 0.05) / (low + 0.05)
        assert ratio >= 4.5, (label, foreground, background, ratio)
    dialog.get_by_role("button", name="Cancel").click()


@pytest.mark.e2e
def test_vendor_then_name_then_newest_sighting(page: Page, base_url: str):
    from datetime import UTC, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import Device, VisibilityWindow

    now = datetime.now(UTC)
    rows = [("Zeta", "Alpha", 0), ("Acme", "Beta", 1), ("Acme", "Alpha", 6), ("Acme", "Alpha", 2)]
    macs = [f"02:E2:AC:00:00:{index:02}" for index in range(len(rows))]
    with get_session(_engine) as session:
        for mac, (vendor, name, age) in zip(macs, rows, strict=True):
            session.add(
                Device(mac_address=mac, device_type="network", vendor="SortingTest " + vendor, device_name=name)
            )
            at = now - timedelta(minutes=age)
            session.add(VisibilityWindow(mac_address=mac, first_seen=at, last_seen=at))
    try:
        page.goto(base_url + "/?q=SortingTest")
        for heading in ("Vendor", "Name", "Last Seen"):
            page.get_by_role("link", name=heading, exact=True).click()
        expect(page).to_have_url(
            base_url + "/?q=SortingTest&sort=vendor&order=asc&sort=name&order=asc&sort=last_seen&order=desc"
        )
        expect(page.locator("#device-table-body code")).to_have_text([macs[3], macs[2], macs[1], macs[0]])
    finally:
        with get_session(_engine) as session:
            session.query(VisibilityWindow).filter(VisibilityWindow.mac_address.in_(macs)).delete()
            session.query(Device).filter(Device.mac_address.in_(macs)).delete()


@pytest.mark.e2e
def test_radio_charts_follow_capture_page(page: Page, base_url: str):
    from datetime import UTC, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.models import RadioCapture
    from src.radio_diagnostics import CaptureDiagnostics

    now = datetime.now(UTC)
    with get_session(_engine) as session:
        for i in range(26):
            sample = CaptureDiagnostics("demo-radio", now - timedelta(minutes=i)).summary
            sample.frames = 100 + i
            sample.data_management_frames = 100
            sample.retry_frames = i
            session.add(sample)
    try:
        page.goto(base_url + "/radio")
        expect(page.locator(".capture tbody tr")).to_have_count(25)
        expect(page.locator("#capture-charts .chart svg")).to_have_count(2)
        expect(page.locator(".capture tbody tr").first).to_contain_text("0/100")
        page.get_by_role("link", name="Older →").first.click()
        expect(page.locator(".capture tbody tr").first).to_contain_text("25/100")
        expect(page.locator("#capture-charts .chart svg")).to_have_count(2)
    finally:
        with get_session(_engine) as session:
            session.query(RadioCapture).filter_by(interface="demo-radio").delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_problem_report_is_shown_and_sent_only_on_request(page: Page, base_url: str) -> None:
    outside: list[str] = []
    page.on("request", lambda request: None if request.url.startswith(base_url) else outside.append(request.url))
    page.goto(base_url + "/?q=no-such-device-anywhere")
    page.evaluate("setTimeout(() => { throw new Error('boom for 192.168.1.20 and AA:BB:CC:DD:EE:FF') }, 0)")
    page.evaluate("window.NetSentryReport.record('failed GET /devices/AA:BB:CC:DD:EE:FF?q=secret')")
    page.get_by_role("button", name="Didn’t find what you were looking for?").click()
    dialog = page.locator("dialog.report-dialog")
    report = dialog.locator("pre")
    expect(report).to_contain_text("Where: Device list: nothing to show")
    expect(report).to_contain_text("boom for [address] and [address]")
    expect(report).to_contain_text("/devices/[id]")
    for private in ("192.168.1.20", "AA:BB:CC", "secret", "no-such-device"):
        expect(report).not_to_contain_text(private)
    dialog.locator("textarea").fill("Find my printer")
    expect(report).to_contain_text("Find my printer")
    issue = dialog.get_by_role("button", name="Open GitHub issue")
    expect(issue).to_be_disabled()
    assert outside == []
    dialog.get_by_role("checkbox").check()
    expect(issue).to_be_enabled()
    dialog.get_by_role("button", name="Close").click()
    expect(dialog).to_have_count(0)
    expect(page.get_by_role("button", name="Report a problem")).to_be_visible()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_columns_can_be_hidden_moved_and_are_remembered(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    mac = "02:C0:1D:00:00:01"
    with get_session(_engine) as session:
        session.add(Device(mac_address=mac, device_type="bluetooth", device_name="Column buds"))
    page.set_viewport_size({"width": 1920, "height": 900})
    page.goto(base_url + "/?q=Column+buds")
    headings = page.locator("thead th[data-column]:visible")
    expect(headings.first).to_have_attribute("data-column", "select")
    page.locator("#column-menu > summary").click()
    page.get_by_role("checkbox", name="MAC Address").uncheck()
    page.get_by_role("button", name="Move Name earlier").click()
    page.get_by_role("button", name="Move Tick boxes later").click()
    page.reload()
    expect(page.locator('thead th[data-column="mac"]')).to_be_hidden()
    order = page.locator("thead th[data-column]").evaluate_all("cells => cells.map(cell => cell.dataset.column)")
    assert order.index("name") + 1 == order.index("category")
    assert order[:2] == ["status", "select"]
    row = page.locator("#device-table-body tr").first
    assert row.locator("td[data-column]").evaluate_all("cells => cells.map(cell => cell.dataset.column)") == order
    expect(row.locator('td[data-column="mac"]')).to_be_hidden()
    with get_session(_engine) as session:
        session.query(Device).filter_by(mac_address=mac).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_header_buttons_collapse_into_a_menu(page: Page, base_url: str) -> None:
    page.goto(base_url)
    menu = page.get_by_role("button", name="Menu", exact=True)
    expect(menu).to_be_hidden()
    page.set_viewport_size({"width": 600, "height": 800})
    expect(menu).to_be_visible()
    expect(page.get_by_role("button", name="Refresh", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Statistics", exact=True)).to_be_hidden()
    menu.click()
    expect(page.get_by_role("link", name="Statistics", exact=True)).to_be_visible()
    assert page.evaluate("document.querySelector('.header').offsetHeight") < 70


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_group_sort_preferences(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    macs = ["02:6B:0B:00:11:01", "02:6B:0B:00:11:02"]
    with get_session(_engine) as session:
        tagged = Device(mac_address=macs[0], device_type="network", device_name="Sort sample Z", vendor="Demo")
        tagged.tags = ["known", "family"]
        session.add_all([tagged, Device(mac_address=macs[1], device_type="network", device_name="Sort sample A")])
    try:
        page.goto(base_url + "/groups")
        form = page.locator('form[data-group=""]')
        if not form.is_visible():
            page.get_by_text("New group").click()
        expect(form.locator("[data-history]")).to_contain_text("7 days")
        form.locator("[data-find]").fill("Sort sample")
        rows = form.locator(".members label:visible")
        expect(rows).to_have_count(2)
        expect(rows.first).to_contain_text("Sort sample Z")
        rows.first.locator("input").check()
        page.get_by_text("Device sorting preferences").click()
        page.get_by_role("button", name="Move Tag count up").click()
        page.locator("#sort-options select").first.select_option("asc")
        page.locator("#sort-period").select_option("1")
        expect(form.locator("[data-history]")).to_contain_text("24 hours")
        expect(rows.first).to_contain_text("Sort sample A")
        expect(rows.last.locator("input")).to_be_checked()
        page.reload()
        expect(page.locator("#sort-period")).to_have_value("1")
        expect(page.locator("#sort-options select").first).to_have_attribute("aria-label", "Tag count")
    finally:
        with get_session(_engine) as session:
            session.query(Device).filter(Device.mac_address.in_(macs)).delete()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_device_group_can_be_added_tested_and_deleted(page: Page, base_url: str) -> None:
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    mac = "02:6B:0B:00:00:01"
    with get_session(_engine) as session:
        session.add(Device(mac_address=mac, device_type="network", device_name="Group phone"))
    try:
        page.goto(base_url + "/groups")
        form = page.locator('form[data-group=""]')
        if not form.is_visible():
            page.get_by_text("New group").click()
        form.get_by_label("Name", exact=True).fill("Nobody home e2e")
        form.get_by_label("True when").select_option("none")
        form.get_by_role("checkbox", name=re.compile("Group phone")).check()
        form.get_by_role("button", name="Add group").click()
        saved = page.locator("details.group", has_text="Nobody home e2e")
        saved.locator("summary").click()
        saved.get_by_role("button", name="Send test notification").click()
        expect(saved.locator("[data-message]")).to_contain_text("Test sent")
        page.once("dialog", lambda dialog: dialog.accept())
        saved.get_by_role("button", name="Delete").click()
        expect(page.locator("details.group", has_text="Nobody home e2e")).to_have_count(0)
    finally:
        with get_session(_engine) as session:
            session.query(Device).filter_by(mac_address=mac).delete()


@pytest.mark.e2e
def test_security_overview(page: Page, base_url: str):
    page.goto(base_url)
    page.get_by_role("link", name="Security", exact=True).click()
    expect(page.locator("#security-overview")).to_be_visible()
    page.locator("summary").filter(has_text="Import security").click()
    page.get_by_label("Log text").fill("2026-03-04 15:10:30,high,10.0.0.4")
    page.get_by_role("button", name="Import history").click()
    expect(page.locator("output")).to_contain_text("new records")
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


@pytest.mark.e2e
def test_shared_navigation_and_live_logs(page: Page, base_url: str):
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(base_url + "/security")
    expect(page.locator("#log-count")).to_contain_text("matching")
    page.get_by_role("button", name="Menu", exact=True).click()
    nav = page.get_by_role("navigation", name="Main navigation")
    destinations = [
        "/",
        "/radio",
        "/nearby",
        "/internet",
        "/statistics",
        "/operations",
        "/alerts",
        "/groups",
        "/security",
        "/network-tools",
        "/android",
    ]
    expect(nav.get_by_role("link")).to_have_count(len(destinations))
    for destination in destinations:
        expect(nav.locator(f'a[href="{destination}"]')).to_be_visible()
    nav.get_by_role("link", name="Network tools").click()
    expect(page.get_by_role("columnheader", name="Source IP")).to_be_visible()
    page.set_viewport_size({"width": 1600, "height": 900})
    nav.get_by_role("link", name="Statistics").click()
    expect(page.get_by_role("heading", name="Statistics", exact=True)).to_be_visible()


@pytest.mark.e2e
def test_network_tools_mobile(page: Page, base_url: str, scan_target: str):
    page.set_viewport_size({"width": 390, "height": 844})
    page.route("**/api/v1/network-tool?*", lambda r: r.abort())
    page.route(
        "**/network-tool?tool=activity",
        lambda r: r.fulfill(
            json={
                "running": True,
                "continuous": True,
                "text": "Watching",
                "rows": [{"name": "Office", "kind": "TCP 443"}, {"name": "Kitchen", "kind": "Ping"}],
            }
        ),
    )
    page.route("**/network-tool?tool=ping&device=*", lambda r: r.fulfill(json={"ms": 4}))
    page.route(
        "**/network-tool?tool=dns&host=invalid.test", lambda r: r.fulfill(status=400, json={"detail": "Lookup failed"})
    )
    page.goto(base_url + "/network-tools")
    host = page.locator("#host")
    expect(page.locator('[data-tool="ping"]')).to_be_disabled()
    page.keyboard.press("/")
    expect(host).to_be_focused()
    host.fill("Scan dialog test · 192.0.2.77")
    expect(page.locator('[data-tool="wake"]')).to_be_enabled()
    host.press("Enter")
    expect(page.locator("#result")).to_contain_text("4 ms")
    page.locator("#stop").click()
    expect(page.locator("#run-state")).to_contain_text("Stopped")
    host.fill("invalid.test")
    expect(page.locator('[data-tool="wake"]')).to_be_disabled()
    page.locator('[data-tool="dns"]').click()
    expect(page.locator("#result")).to_have_text("Lookup failed")
    expect(host).to_have_value("invalid.test")
    page.locator('.sections a[href="#inbound"]').click()
    page.locator("#freeze").click()
    page.locator("#event-filter").fill("443")
    expect(page.locator("#event-count")).to_have_text("Display paused · 1 of 2")
    expect(page.locator("#incoming-rows")).to_contain_text("Office")
    page.locator("#freeze").click()
    expect(page.locator("#event-count")).to_have_text("1 of 2")
    assert page.locator(".events").evaluate("el => el.scrollWidth <= el.clientWidth")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.locator('.sections a[href="#connection"]').click()


@pytest.mark.e2e
def test_network_tools_reviews(page: Page, base_url: str):
    from src.api import _engine
    from src.database import get_session
    from src.models import Device

    addresses = ["02:E2:E0:00:00:5B", "02:E2:E0:00:00:5C"]
    with get_session(_engine) as session:
        for i, mac in enumerate(addresses):
            session.add(
                Device(
                    mac_address=mac,
                    device_type="network",
                    device_name=f"Demo printer {i}",
                    ip_address=f"192.168.123.{30 + i}",
                    open_ports="80/http,443/https",
                )
            )
        session.flush()
        target = session.query(Device).filter_by(mac_address=addresses[0]).one().id
    try:
        page.route("**/api/v1/network-tool?*", lambda r: r.abort())
        page.route(
            f"**/network-tool?tool=*&device={target}&host=*",
            lambda r: r.fulfill(json={"state": "good", "text": "Demo result"}),
        )
        page.route(
            f"**/network-tool?tool=certificate&device={target}&host=443",
            lambda r: r.fulfill(
                json={
                    "state": "good",
                    "text": "TLSv1.3 · trusted",
                    "cipher": "TLS_AES_256_GCM_SHA384",
                    "post_quantum": {
                        "key": {"kind": "classical", "algorithm": "EC"},
                        "signature": {"kind": "pqc", "algorithm": "ML-DSA-65"},
                        "exchange": {"kind": "hybrid", "algorithm": "X25519MLKEM768"},
                    },
                }
            ),
        )
        page.goto(base_url + "/network-tools#device-review")
        query = page.locator("#review-filter")
        query.fill("80")
        expect(page.locator("#all-checks")).to_contain_text("8 matching")
        query.fill("no such device")
        expect(page.locator("#all-checks")).to_be_disabled()
        query.fill("Demo printer 0")
        expect(page.locator("#all-checks")).to_contain_text("4 matching")
        page.locator("#all-checks").click()
        expect(page.locator("#progress")).to_contain_text("Finished · 4/4", timeout=12000)
        expect(page.locator("#reports li")).to_have_count(4)
        expect(page.locator("#reports")).not_to_contain_text("Demo printer 1")
        expect(page.locator("#reports li").last).to_contain_text("Demo result")
        expect(query).to_be_enabled()
        expect(page.locator("#reports .pq-report .tone-info")).to_have_text("Hybrid")
        page.set_viewport_size({"width": 390, "height": 844})
        page.locator("#device-review details[data-identity]:visible summary").click()
        page.locator('#device-review [data-check="certificate"]:visible').click()
        panel = page.locator("article .pq-report:visible")
        expect(panel.locator(".tone-review")).to_have_text("Classical")
        expect(panel.locator(".tone-ok")).to_have_text("Post-quantum")
        expect(panel).to_contain_text("X25519MLKEM768")
        assert panel.evaluate("el => el.scrollWidth <= el.clientWidth")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        panel.scroll_into_view_if_needed()
    finally:
        with get_session(_engine) as session:
            session.query(Device).filter(Device.mac_address.in_(addresses)).delete()


@pytest.mark.e2e
def test_mobile_device_identity_and_tag_search(page: Page, base_url: str, scan_target: str):
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(base_url + "/?q=Scan+dialog+test")
    page.get_by_role("button", name="More filters").click()
    expect(page.locator("select[name='ports']")).to_be_visible()
    page.get_by_role("button", name="Fewer filters").click()
    expect(page.locator("select[name='ports']")).to_be_hidden()
    headings = page.locator("th[data-column]")
    expect(headings.nth(2)).to_have_attribute("data-column", "name")
    expect(headings.nth(3)).to_have_attribute("data-column", "signal")
    page.set_viewport_size({"width": 1280, "height": 800})
    expect(headings.nth(2)).to_have_attribute("data-column", "mac")
    page.set_viewport_size({"width": 390, "height": 844})
    page.get_by_role("link", name="Scan dialog test", exact=True).click()
    expect(page.locator("h1")).to_have_text("Scan dialog test")
    expect(page.locator(".identity-line")).to_contain_text(scan_target)
    search = page.get_by_role("searchbox", name="Find a tag")
    search.fill("zzz")
    expect(page.locator("#no-tags")).to_be_visible()
    search.fill("family")
    page.locator('label[for="status-family"]').click()
    expect(page.locator("#active-tags")).to_contain_text("Family")
    search.fill("")
    page.locator("#show-tags").click()
    expect(page.locator("#show-tags")).to_have_attribute("aria-expanded", "true")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


@pytest.mark.e2e
def test_quick_filters(page: Page, base_url: str):
    page.set_viewport_size({"width": 390, "height": 844})
    url = base_url + "/?q=desk&sort=name&order=asc"
    page.goto(url)
    tags = page.locator("[data-filter-pick]").first
    tags.locator("summary").click()
    tags.locator('input[value="not_set"]').check()
    tags.get_by_role("button", name="Apply").click()
    quick = page.locator('[data-quick="status"]')
    expect(quick).to_have_attribute("aria-pressed", "true")
    filtered = page.url
    page.goto(url)
    quick.click()
    expect(quick).to_have_attribute("aria-pressed", "true")
    assert page.url == filtered
    quick.click()
    expect(quick).to_have_attribute("aria-pressed", "false")
    for value in ("15m", "open", "unscanned"):
        button = page.locator(f'button[data-quick][value="{value}"]')
        button.click()
        expect(button).to_have_attribute("aria-pressed", "true")
    expect(page.locator(".filter-search")).to_have_value("desk")
    expect(page.locator('select[name="seen"]')).to_have_value("15m")
    expect(page.locator('select[name="ports"]')).to_have_value("unscanned")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


@pytest.mark.e2e
def test_block_rankings(page: Page, base_url: str):
    data = [
        {
            "sender": "ASUS",
            "kind": "Firewall block",
            "source": f"192.0.2.1:{i}",
            "destination": f"192.0.2.2:{i}",
            "protocol": "TCP",
        }
        for i in [443, 443, *range(1, 13)]
    ]
    data += [
        {**data[0], "source": "[2001:db8::1]:80", "protocol": "UDP", "destination": "[2001:db8::2]:443"},
        {**data[0], "source": "0.0.0.0:68", "destination": "255.255.255.255:67", "protocol": "UDP"},
        {**data[0], "kind": "Other"},
        {**data[0], "sender": "Synology", "source": "", "destination": "2001:db8::1"},
    ]
    page.route("**/api/v1/security/syslog", lambda route: route.fulfill(json=data))
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(base_url + "/security")
    expect(page.locator("#block-summary")).to_contain_text("17 blocked messages · 2 distinct IPs")
    page.locator("#hide-dhcp").check()
    expect(page.locator("#block-summary")).to_contain_text(
        "16 blocked messages · 2 distinct IPs · 1 seen more than once"
    )
    expect(page.locator("#block-summary")).not_to_contain_text("undefined")
    expect(page.locator("#blocked-ports tr")).to_have_count(10)
    expect(page.locator("#blocked-ports tr").first.locator("td")).to_have_text(["443 / TCP", "", "2"])
    expect(page.locator("#blocked-sources tr").first.locator("td")).to_have_text(["192.0.2.1", "", "14"])
    expect(page.locator("#blocked-sources")).to_contain_text("2001:db8::1")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    port = page.get_by_role("button", name="View blocks for 443 / TCP")
    port.click()
    expect(page.locator("#pause")).to_be_checked()
    expect(page.locator("#log-rows tr")).to_have_count(2)
    page.locator("#return-ranking").click()
    expect(port).to_be_focused()
    expect(page.locator("#pause")).not_to_be_checked()
    page.get_by_role("button", name="View blocks for 192.0.2.1").press("Enter")
    expect(page.locator("#log-rows tr")).to_have_count(14)
    page.locator("#clear-logs-filter").click()
    expect(page.locator("#log-rows tr")).to_have_count(18)
    page.locator("#log-search").fill("2001:db8")
    expect(page.locator("#blocked-ports")).to_contain_text("443 / UDP")
    expect(page.locator("#blocked-ports")).not_to_contain_text("443 / TCP")
    page.locator("#log-search").fill("")
    page.locator("#sender").select_option("Synology")
    expect(page.locator("#blocked-ports")).to_have_text("No matching data")
    expect(page.locator("#blocked-sources")).to_have_text("No matching data")


@pytest.mark.e2e
def test_retry_estimates(page: Page, base_url: str):
    base = {
        "sender": "ASUS",
        "kind": "Firewall block",
        "protocol": "TCP",
        "source": "192.0.2.1:51279",
        "destination": "192.0.2.2:44340",
        "candidate": "yes",
    }
    rows = [{**base, "at": "2026-01-01 10:" + t} for t in ("01:01", "00:39", "00:22", "00:00")]
    rows.insert(1, {**rows[1], "source": "192.0.2.1:51280"})
    rows.extend([{**rows[-1], "kind": "Other"}] * 100)
    page.route("**/api/v1/security/syslog", lambda r: r.fulfill(json=rows, headers={"X-Syslog-Capacity": "20000"}))
    page.goto(base_url + "/security")
    expect(page.locator("#block-summary")).to_contain_text("2 possible retries · 3 estimated attempts")
    expect(page.locator("#blocked-ports td").last).to_have_text("5")
    page.locator("#group-retries").check()
    expect(page.locator("#blocked-ports td").last).to_have_text("3")
    expect(page.locator("#log-rows tr")).to_have_count(100)
    page.locator("#older").click()
    expect(page.locator("#pause")).to_be_checked()
    expect(page.locator("#log-rows tr")).to_have_count(5)
    expect(page.locator("#capacity")).to_have_text("20000")


@pytest.mark.e2e
def test_operations_refresh_and_recovery(page: Page, base_url: str):
    page.goto(base_url)
    page.get_by_role("link", name="Operations", exact=True).click()
    expect(page.get_by_role("heading", name="Collector health")).to_be_visible()
    page.get_by_label("Auto-refresh every 15s").uncheck()
    page.set_viewport_size({"width": 360, "height": 780})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    refresh = page.get_by_role("button", name="Refresh", exact=True)
    pattern = "**/operations?partial=1"
    page.route(pattern, lambda route: route.fulfill(status=503))
    refresh.click()
    expect(page.locator("#ops-error")).to_contain_text("503")
    expect(page.get_by_text("Device sightings", exact=True)).to_be_visible()
    page.unroute(pattern)
    refresh.click()
    expect(page.locator("#ops-error")).to_be_hidden()
    expect(page.get_by_label("Auto-refresh every 15s")).not_to_be_checked()


@pytest.mark.e2e
def test_long_absence_alert_settings(page: Page, base_url: str):
    page.goto(base_url + "/alerts#alert-long_return")
    card = page.locator("#alert-long_return")
    days = card.locator('[data-option="follow_days"] input')
    expect(card.locator('[data-option="away_days"] input')).to_have_value("14")
    expect(days).to_be_hidden()
    card.locator('[data-option="follow"] input').check()
    expect(days).to_be_visible()
    expect(days).to_have_value("30")
    days.fill("9")
    card.get_by_role("switch").click()
    expect(card.locator(".message")).to_have_text("Switched on.")
    page.reload()
    expect(days).to_have_value("9")
    expect(card.get_by_role("switch")).to_be_checked()
    card.get_by_role("switch").click()
    expect(card.locator(".message")).to_have_text("Switched off.")


@pytest.mark.e2e
def test_arp_ownership_history(page: Page, base_url: str):
    import json

    from src.api import _engine
    from src.database import get_session
    from src.events.arp import HISTORY
    from src.events.catalogue import ARP_SPOOFING
    from src.models import EventState

    row = {
        "at": "2026-01-02T03:04:05",
        "scope": "eth0@192.0.2.1",
        "reason": "Gateway change",
        "gateway": True,
        "evidence": "02:00:00:00:00:01 (ARP reply)",
        "previous": None,
        "context": "AiMesh Kitchen",
        "level": "Critical",
    }
    with get_session(_engine) as session:
        session.merge(
            EventState(
                key=ARP_SPOOFING,
                subject=HISTORY,
                updated_at=datetime.now(),
                data=json.dumps({"sample": "Sampled eth0", "rows": [row]}),
            )
        )
    try:
        page.goto(base_url + "/alerts")
        page.get_by_role("link", name="View ARP ownership history and network identifiers").click()
        table = page.get_by_role("table", name="ARP ownership history")
        expect(table).to_contain_text("AiMesh Kitchen")
        expect(table).to_contain_text("Critical")
        page.set_viewport_size({"width": 390, "height": 840})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    finally:
        with get_session(_engine) as session:
            session.query(EventState).filter_by(key=ARP_SPOOFING, subject=HISTORY).delete()


@pytest.mark.e2e
def test_internet_quality_workflow(page: Page, base_url: str):
    from datetime import UTC, datetime, timedelta

    from src.api import _engine
    from src.database import get_session
    from src.link_quality import save_quality
    from src.models import LinkQuality

    now = datetime.now(UTC).replace(tzinfo=None)
    with get_session(_engine) as session:
        for i, value in enumerate((5, 7, None, 9)):
            save_quality(
                session,
                now - timedelta(seconds=50 - i * 10),
                {"Router": 2, "Google": 10},
                {"Router": 1, "Google": value},
            )
    try:
        page.goto(base_url + "/internet#link-quality")
        expect(page.locator("#quality-summary")).to_contain_text("25 %", timeout=20000)
        page.locator("#quality-range").select_option("1")
        expect(page.locator("#quality-resolution")).to_contain_text("1 min.")
        page.locator("#quality-target").select_option("Google")
        expect(page.locator("#quality-latency svg").first).to_be_visible()
        page.locator("#quality-range").select_option("custom")
        page.locator("#quality-filter button").click()
        expect(page.locator("#quality-filter button")).to_be_enabled()
        page.set_viewport_size({"width": 390, "height": 840})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    finally:
        with get_session(_engine) as session:
            session.query(LinkQuality).delete()
