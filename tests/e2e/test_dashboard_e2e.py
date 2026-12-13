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

import socket
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Generator

    from uvicorn import Server

# Skip entire module when playwright is not installed
pytest.importorskip("playwright", reason="playwright is not installed — skipping E2E tests")

from playwright.sync_api import Page, expect, sync_playwright  # noqa: E402  # type: ignore[import]


@pytest.mark.e2e
def test_nearby_discovery_page(page: Page, base_url: str):
    page.goto(base_url)
    page.get_by_role("link", name="Nearby devices", exact=True).click()
    expect(page.get_by_role("heading", name="Nearby devices", exact=True)).to_be_visible()
    expect(page.locator("#nearby-status")).to_contain_text("No Windows nearby scan has completed")
    expect(page.get_by_role("columnheader", name="Reported address")).to_be_visible()
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.get_by_role("link", name="Refresh", exact=True).click()
    expect(page.locator("#nearby-status")).to_be_visible()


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
        table = page.locator("table")
        expect(table).to_be_visible()

    def test_table_has_expected_columns(self, page: Page, base_url: str) -> None:
        """The table header should contain the required column names."""
        page.goto(base_url)
        header_row = page.locator("thead tr")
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
@pytest.mark.parametrize("deferred", [0, 1])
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

    page.route("**/api/v1/port-scan", handle)
    page.goto(base_url)
    expect(page.get_by_role("columnheader", name="Open TCP ports")).to_be_visible()
    button = page.get_by_role("button", name="Scan ports on all devices", exact=True)
    button.click()
    expect(button).to_be_disabled()
    expect(page.locator("#port-scan-status")).to_contain_text("Scanning TCP ports")
    expect(page.locator("#port-scan-status")).to_contain_text("Scan attempt finished: 2/2", timeout=10000)
    expect(page.locator("#port-scan-status")).to_contain_text(f"{deferred} waiting for device")
    expect(button).to_be_enabled()


@pytest.mark.e2e
@pytest.mark.timeout(60)
def test_manual_scan_error_visible(page: Page, base_url: str) -> None:
    """A refused scan leaves the control available and explains the error."""

    def handle(route):
        if route.request.method == "POST":
            route.fulfill(status=422, json={"detail": "No devices with a usable IP address to scan"})
        else:
            route.fulfill(json={"state": "idle", "total": 0, "completed": 0, "failed": 0})

    page.route("**/api/v1/port-scan", handle)
    page.goto(base_url)
    button = page.get_by_role("button", name="Scan ports on all devices", exact=True)
    button.click()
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
        initial = "desc" if key in ("last_seen", "first_seen", "ping_loss") else "asc"
        for direction in (initial, "asc" if initial == "desc" else "desc"):
            link = page.locator(f'thead a[href^="/?sort={key}&"]')
            link.click()
            page.wait_for_load_state("domcontentloaded")
            assert parse_qs(urlparse(page.url).query) == {"sort": [key], "order": [direction]}
            sorted_heading = page.locator(f'th[aria-sort="{"ascending" if direction == "asc" else "descending"}"]')
            expect(sorted_heading).to_have_count(1)  # waits for the new page instead of racing it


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
    "operation,button,status,method,path",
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
