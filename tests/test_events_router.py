"""Internet, router and the other later alerts, against a fake FRITZ!Box built from AVM's TR-064 documents."""

from __future__ import annotations

import json
import re
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest

from src import host_dns, main
from src.config import AppConfig, RouterConfig
from src.database import get_session
from src.dhcp_listener import DhcpListener
from src.events import catalogue
from src.events.engine import evaluate_events, wanted_router_parts
from src.events.facts import CycleFacts
from src.events.store import save_event, save_general
from src.models import Device, Notification, VisibilityWindow
from src.network_discovery import NetworkDevice
from src.notification_channels import DIGESTED, HELD_FOR_DIGEST, deliver_pending
from src.routers import status
from src.routers.status import GuestClient, MeshNode, PortMapping, RouterPoller, RouterState, fetch_state, mesh_slaves

if TYPE_CHECKING:
    from collections.abc import Generator

T0 = datetime(2026, 12, 16, 8, tzinfo=UTC)
A, B = "3C:22:FB:10:20:30", "3C:22:FB:10:20:31"
BOX = "FRITZ!Box"
ALL_PARTS = {status.INTERNET, status.DSL, status.EXPOSURE, status.DNS, status.DEVICE, status.MESH, status.GUESTS}


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


@pytest.fixture(autouse=True)
def _offline() -> Generator[None]:
    with (
        patch("src.network_discovery.lookup_vendor", return_value=None),
        patch("src.main.lookup_vendor", return_value=None),
    ):
        yield


class World:
    def __init__(self, engine) -> None:
        self.engine = engine
        self.config = AppConfig()

    def on(self, key: str, **options: Any) -> None:
        with get_session(self.engine) as session:
            save_event(session, key, True, options, None, "Europe/Berlin")

    def cycle(self, minute: float, *routers: RouterState, **facts: Any) -> None:
        gateways = facts.pop("gateways", [])
        dns = facts.pop("dns", None)
        dhcp = facts.pop("dhcp", None)
        made = CycleFacts(started=at(minute), finished=at(minute), config=self.config, routers=list(routers), **facts)
        made.gateways, made.dns_servers, made.dhcp_servers = gateways, dns, dhcp
        evaluate_events(self.engine, made)

    def titles(self) -> list[str]:
        with get_session(self.engine) as session:
            return [item.title for item in session.query(Notification).order_by(Notification.id)]

    def last(self) -> Notification:
        with get_session(self.engine) as session:
            return session.query(Notification).order_by(Notification.id.desc()).first()


@pytest.fixture
def world(in_memory_engine) -> World:
    return World(in_memory_engine)


def box(**fields: Any) -> RouterState:
    return RouterState(router=BOX, **fields)


def online(uptime: int = 5000) -> RouterState:
    return box(connection="Connected", connection_uptime=uptime)


def down() -> RouterState:
    return box(connection="Disconnected", connection_error="ERROR_ISP_DISCONNECT")


# -- A internet down and back ----------------------------------------------------------------------------------
def test_internet_down_and_back_with_duration(world) -> None:
    world.on(catalogue.INTERNET_DOWN)
    world.cycle(0, online())
    world.cycle(1, down())
    world.cycle(2, down())
    assert world.titles() == []
    world.cycle(3, down())
    assert world.titles() == ["Internet is down"]
    assert "ERROR_ISP_DISCONNECT" in world.last().message
    world.cycle(10, down())
    world.cycle(31, online(5))
    assert world.titles() == ["Internet is down", "Internet is back after 30m"]


def test_silent_router_counts_if_wanted(world) -> None:
    world.on(catalogue.INTERNET_DOWN, down_minutes=1)
    for minute in range(3):
        world.cycle(minute, box(reachable=False, error="cannot reach"))
    assert world.titles() == [f"{BOX} does not answer"]


@pytest.mark.parametrize(
    "state",
    [box(error="login failed"), box(connection=None), box(reachable=False, error="cannot reach")],
)
def test_unknown_is_not_down(world, state) -> None:
    world.on(catalogue.INTERNET_DOWN, down_minutes=1, router_silent=False)
    for minute in range(5):
        world.cycle(minute, state)
    assert world.titles() == []


@pytest.mark.parametrize(("wanted", "count"), [(False, 0), (True, 1)])
def test_short_reconnect(world, wanted, count) -> None:
    world.on(catalogue.INTERNET_DOWN, short_drops=wanted)
    world.cycle(0, online(86000))
    world.cycle(1, online(12))
    assert len(world.titles()) == count


# -- B DSL sync ------------------------------------------------------------------------------------------------
def line(rate: int = 292032, retrains: int | None = 1, up: bool = True, **fields: Any) -> RouterState:
    state = "Up" if up else "Initializing"
    return box(dsl_status=state, rate_down_kbit=rate, rate_up_kbit=46719, retrains=retrains, **fields)


def test_resync(world) -> None:
    world.on(catalogue.DSL_SYNC)
    world.cycle(0, line())
    world.cycle(1, line())
    assert world.titles() == []
    world.cycle(2, line(retrains=2))
    assert world.titles() == ["DSL line resynchronised"]
    assert "292 Mbit/s" in world.last().message


def test_resync_without_a_counter(world) -> None:
    world.on(catalogue.DSL_SYNC)
    world.cycle(0, line(retrains=None, up=False))
    world.cycle(1, line(retrains=None))
    assert world.titles() == ["DSL line resynchronised"]


def test_lower_rate_is_reported_once(world) -> None:
    world.on(catalogue.DSL_SYNC, resync=False)
    for minute in range(5):
        world.cycle(minute, line(292000))
    world.cycle(5, line(280000))
    assert world.titles() == []
    for minute in range(6, 12):
        world.cycle(minute, line(200000))
    assert world.titles() == ["Downstream DSL rate dropped"]


def test_fibre_has_no_dsl_alerts(world) -> None:
    world.on(catalogue.DSL_SYNC)
    world.on(catalogue.DSL_QUALITY)
    world.cycle(0, box())
    world.cycle(1, box())
    assert world.titles() == []


# -- C DSL quality ---------------------------------------------------------------------------------------------
def quality(crc: int = 0, margin: float = 8.0) -> RouterState:
    return line(crc_errors=crc, margin_down_db=margin, margin_up_db=9.0)


def test_crc_errors_rise(world) -> None:
    world.on(catalogue.DSL_QUALITY)
    for minute, crc in enumerate((1000, 1010, 1020, 1090)):
        world.cycle(minute, quality(crc))
    assert world.titles() == []
    world.cycle(4, quality(1150))
    assert world.titles() == ["DSL line quality got worse"]
    assert "150 CRC errors" in world.last().message


def test_slow_crc_errors_and_counter_restart_are_fine(world) -> None:
    world.on(catalogue.DSL_QUALITY)
    for minute in range(0, 300, 10):
        world.cycle(minute, quality(50000 + minute))
    world.cycle(301, quality(3))
    world.cycle(302, quality(9))
    assert world.titles() == []


def test_errors_right_after_a_counter_restart_still_count(world) -> None:
    world.on(catalogue.DSL_QUALITY)
    world.cycle(0, quality(50000))
    world.cycle(1, quality(0))
    world.cycle(2, quality(250))
    assert world.titles() == ["DSL line quality got worse"]


def test_low_margin_and_recovery(world) -> None:
    world.on(catalogue.DSL_QUALITY, cooldown_minutes=0)
    world.cycle(0, quality(margin=2.5))
    world.cycle(1, quality(margin=2.4))
    world.cycle(2, quality(margin=8))
    assert world.titles() == ["DSL line quality got worse", "DSL line quality is back to normal"]


def test_falling_margin(world) -> None:
    world.on(catalogue.DSL_QUALITY)
    for minute in range(6):
        world.cycle(minute, quality(margin=10))
    world.cycle(6, quality(margin=8))
    assert world.titles() == []
    world.cycle(7, quality(margin=6.5))
    assert world.titles() == ["DSL line quality got worse"]


# -- D openings ------------------------------------------------------------------------------------------------
WEB = PortMapping("TCP", 443, "192.168.178.20", 443)
VPN = PortMapping("UDP", 51820, "192.168.178.30", 51820, description="WireGuard")


def test_new_forwarding(world) -> None:
    world.on(catalogue.PORT_OPENING)
    world.cycle(0, box(mappings=[WEB]))
    world.cycle(1, box(mappings=[WEB]))
    assert world.titles() == []
    owner = NetworkDevice(ip_address="192.168.178.30", mac_address=B)
    world.cycle(2, box(mappings=[WEB, VPN]), arp=[owner])
    assert world.titles() == ["1 more port is open to the internet"]
    assert "UDP 51820" in world.last().message and B in world.last().message


def test_removed_or_unreadable_forwardings_are_fine(world) -> None:
    world.on(catalogue.PORT_OPENING)
    world.cycle(0, box(mappings=[WEB, VPN]))
    world.cycle(1, box(mappings=None))
    world.cycle(2, box(mappings=[WEB, VPN]))
    world.cycle(3, box(mappings=[WEB]))
    assert world.titles() == []


def test_remote_access_switched_on(world) -> None:
    world.on(catalogue.PORT_OPENING)
    world.cycle(0, box(remote_access=False))
    world.cycle(1, box(remote_access=True))
    assert world.titles() == ["Router remote access was switched on"]


# -- E DNS -----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["wan_dns", "lan_dns"])
def test_router_dns_change(world, field) -> None:
    world.on(catalogue.DNS_CHANGED)
    world.cycle(0, box(**{field: ["192.0.2.53"]}))
    world.cycle(1, box(**{field: None}))
    assert world.titles() == []
    world.cycle(2, box(**{field: ["203.0.113.66"]}))
    assert world.titles() == ["DNS servers changed"]
    assert "203.0.113.66" in world.last().message


def test_host_dns_change_without_a_router(world) -> None:
    world.on(catalogue.DNS_CHANGED)
    world.cycle(0, dns=["192.168.178.1"])
    world.cycle(1, dns=["203.0.113.66"])
    assert world.titles() == ["DNS servers changed"]


def test_expected_dns_and_order_are_fine(world) -> None:
    world.on(catalogue.DNS_CHANGED, expected=["9.9.9.9"])
    world.cycle(0, dns=["1.1.1.1", "8.8.8.8"])
    world.cycle(1, dns=["8.8.8.8", "1.1.1.1"])
    world.cycle(2, dns=["9.9.9.9"])
    assert world.titles() == []


def test_resolv_conf(tmp_path) -> None:
    text = "# comment\nnameserver 192.168.178.1\nnameserver fd00::1%eth0\nsearch fritz.box\nnameserver junk\n"
    assert host_dns.parse_resolv_conf(text) == ["192.168.178.1", "fd00::1"]
    path = tmp_path / "resolv.conf"
    path.write_text(text)
    with (
        patch("src.host_dns.platform.system", return_value="Linux"),
        patch("src.host_dns.RESOLVER_FILES", (tmp_path / "missing", path)),
    ):
        assert host_dns.host_dns_servers() == ["192.168.178.1", "fd00::1"]


@pytest.mark.parametrize(("code", "expected"), [(0, ["192.168.178.1"]), (1, None)])
def test_windows_dns(code, expected) -> None:
    result = MagicMock(returncode=code, stdout="192.168.178.1\nfec0:0:0:ffff::1\n")
    with (
        patch("src.host_dns.platform.system", return_value="Windows"),
        patch("src.host_dns.subprocess.run", return_value=result),
    ):
        assert host_dns.host_dns_servers() == expected


# -- F second DHCP server --------------------------------------------------------------------------------------
def dhcp_request(server: str, message_type: int = 3, mac: bytes = b"\x3c\x22\xfb\x10\x20\x30") -> bytes:
    packet = bytearray(236)
    packet[0:3] = bytes((1, 1, 6))
    packet[28:34] = mac
    options = bytes((53, 1, message_type, 54, 4, *(int(part) for part in server.split(".")), 255))
    return bytes(packet) + b"\x63\x82\x53\x63" + options


def test_listener_notes_the_chosen_server() -> None:
    listener = DhcpListener(clock=lambda: T0)
    listener.feed(dhcp_request("192.168.178.1"))
    listener.feed(dhcp_request("192.168.178.66", message_type=1))  # not a choice
    assert listener.servers() == {"192.168.178.1": T0}


def test_listener_bounds_forged_servers() -> None:
    listener = DhcpListener(clock=lambda: T0)
    for number in range(1, 120):
        listener.feed(dhcp_request(f"10.0.0.{number}"))
    assert len(listener.servers()) == 64


def test_second_dhcp_server(world) -> None:
    world.on(catalogue.SECOND_DHCP)
    good, rogue = "192.168.178.1", "192.168.178.66"
    world.cycle(0, dhcp={good: at(0)}, gateways=[good])
    assert world.titles() == []
    world.cycle(1, dhcp={good: at(0), rogue: at(1)}, gateways=[good])
    world.cycle(100, dhcp={good: at(0), rogue: at(1)}, gateways=[good])  # the same packet
    assert world.titles() == [f"Second DHCP server: {rogue}"]


def test_both_servers_at_first_sight(world) -> None:
    world.on(catalogue.SECOND_DHCP)
    good, rogue = "192.168.178.1", "192.168.178.66"
    world.cycle(0, dhcp={rogue: at(0), good: at(0)}, gateways=[good])
    assert world.titles() == [f"Second DHCP server: {rogue}"]


def test_expected_dhcp_server(world) -> None:
    world.on(catalogue.SECOND_DHCP, expected=["192.168.178.2", "192.168.178.1"])
    world.cycle(0, dhcp={"192.168.178.2": at(0), "192.168.178.1": at(0)})
    assert world.titles() == []


# -- G public IP, H router -------------------------------------------------------------------------------------
@pytest.mark.parametrize("show", [False, True])
def test_public_ip_change(world, show) -> None:
    world.on(catalogue.PUBLIC_IP, show_address=show)
    world.cycle(0, box(external_ip="203.0.113.5"))
    world.cycle(1, box(external_ip=None))
    assert world.titles() == []
    world.cycle(2, box(external_ip="203.0.113.9"))
    assert world.titles() == ["Public IP address changed"]
    assert ("203.0.113.9" in world.last().message) is show


def test_reboot_and_update(world) -> None:
    world.on(catalogue.ROUTER_CHANGED)
    world.cycle(0, box(uptime=90000, firmware="268.08.20"))
    world.cycle(1, box(uptime=90060, firmware="268.08.20"))
    world.cycle(2, box(uptime=None, firmware=None))
    assert world.titles() == []
    world.cycle(3, box(uptime=50, firmware="268.08.20"))
    world.cycle(4, box(uptime=110, firmware="268.08.25"))
    assert world.titles() == [f"{BOX} restarted"]
    world.cycle(5, box(uptime=170, firmware="268.08.25"))
    assert world.titles() == [f"{BOX} restarted", f"{BOX} firmware changed"]


def test_firmware_detail_and_interrupted_confirmation(world) -> None:
    world.on(catalogue.ROUTER_CHANGED)
    for minute, value in enumerate(["1.2", "1.2.3", "1.2", "1.2.3", "1.2.30", None, "1.2.30"]):
        world.cycle(minute, box(firmware=value))
    assert world.titles() == []
    world.cycle(7, box(firmware="1.2.30"))
    world.cycle(8, box(firmware="1.2.30"))
    assert world.titles() == [f"{BOX} firmware changed"]


# -- I mesh ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("gone", [[MeshNode(A, "Repeater attic", False)], []])
def test_repeater_offline_and_back(world, gone) -> None:
    world.on(catalogue.MESH_OFFLINE, cooldown_minutes=0)
    world.cycle(0, box(mesh=[MeshNode(A, "Repeater attic", True)]))
    for minute in range(1, 6):
        world.cycle(minute, box(mesh=gone))
    assert world.titles() == []
    world.cycle(6, box(mesh=gone))
    assert world.titles() == ["Repeater Repeater attic is offline"]
    world.cycle(9, box(mesh=[MeshNode(A, "Repeater attic", True)]))
    assert world.titles()[-1] == "Repeater Repeater attic is back"


def test_unreadable_mesh_or_never_connected_node_is_fine(world) -> None:
    world.on(catalogue.MESH_OFFLINE)
    world.cycle(0, box(mesh=[MeshNode(A, "Old", False), MeshNode(B, "Hall", True)]))
    for minute in range(1, 20):
        world.cycle(minute, box(mesh=None))
    assert world.titles() == []


# -- J guests --------------------------------------------------------------------------------------------------
def test_guest_joins(world) -> None:
    world.on(catalogue.GUEST_JOINS)
    first, second = GuestClient(A, "Visitor phone", "192.168.179.20"), GuestClient(B, "Laptop", None)
    world.cycle(0, box(guests=[first]))
    world.cycle(1, box(guests=[first, second]))
    assert world.titles() == ["Laptop joined the guest network"]
    world.cycle(2, box(guests=[first]))
    world.cycle(3, box(guests=[first, second]))
    assert len(world.titles()) == 1
    world.cycle(90, box(guests=[second]))
    assert len(world.titles()) == 2


def test_guest_with_ignored_status(world) -> None:
    with get_session(world.engine) as session:
        session.add(Device(mac_address=A, device_type="network", trust_status="family"))
    world.on(catalogue.GUEST_JOINS, ignore_statuses=["family"])
    world.cycle(0, box(guests=[]))
    world.cycle(1, box(guests=[GuestClient(A, "Phone", None)]))
    assert world.titles() == []


# -- K important device offline --------------------------------------------------------------------------------
def important(world, **fields: Any) -> None:
    with get_session(world.engine) as session:
        session.add(Device(mac_address=A, device_type="network", device_name="Storage", **fields))


def seen(world, minute: float) -> None:
    with get_session(world.engine) as session:
        when = at(minute).replace(tzinfo=None)
        session.add(VisibilityWindow(mac_address=A, first_seen=when, last_seen=when, scan_count=1))


@pytest.mark.parametrize("fields", [{"trust_status": "server"}, {"category": "nas"}, {"category": "printer"}])
def test_important_device_offline_and_back(world, fields) -> None:
    important(world, **fields)
    world.on(catalogue.IMPORTANT_OFFLINE)
    seen(world, 0)
    for minute in range(15):
        world.cycle(minute)
    assert world.titles() == []
    world.cycle(15)
    assert world.titles() == ["Storage is offline"]
    seen(world, 20)
    world.cycle(20)
    assert world.titles()[-1] == "Storage is online again"


@pytest.mark.parametrize("case", ["ordinary", "retired", "never seen", "failed scans", "collector stopped"])
def test_not_offline(world, case) -> None:
    if case == "ordinary":
        important(world, category="computer")
    elif case == "retired":
        important(world, category="nas", trust_status="retired")
    else:
        important(world, category="nas")
    world.on(catalogue.IMPORTANT_OFFLINE)
    if case != "never seen":
        seen(world, 0)
    world.cycle(0)
    if case == "collector stopped":
        world.cycle(600)
    else:
        failures = {"ARP": "broken"} if case == "failed scans" else {}
        for minute in range(1, 40):
            world.cycle(minute, scanner_failures=failures)
    assert world.titles() == []


# -- O digest --------------------------------------------------------------------------------------------------
def test_low_priority_waits_for_the_digest(world) -> None:
    with get_session(world.engine) as session:
        save_general(session, True, "toast,ntfy:test-only", None)
    world.on(catalogue.DAILY_DIGEST, hour=8)
    world.on(catalogue.PUBLIC_IP, priority=2)
    world.on(catalogue.ROUTER_CHANGED, priority=4)
    world.cycle(0, box(external_ip="203.0.113.1", uptime=9000))  # 09:00 in Berlin
    world.cycle(60, box(external_ip="203.0.113.2", uptime=12600))
    held = world.last()
    assert (held.delivery, held.channels) == (HELD_FOR_DIGEST, "toast")
    with patch("src.notification_channels._post_json", return_value=200) as post:
        assert deliver_pending(world.engine, world.config, at(61)) == 0
        post.assert_not_called()
    world.cycle(120, box(external_ip="203.0.113.2", uptime=10))
    urgent = world.last()
    assert urgent.delivery is None and "ntfy:test-only" in urgent.channels

    world.cycle(22 * 60 + 30)  # 07:30 the next morning
    assert len(world.titles()) == 2
    world.cycle(23 * 60 + 1)  # 08:01
    digest = world.last()
    assert digest.title == "Daily digest: 1 alert" and "Public IP address changed" in digest.message
    assert digest.delivery is None and "ntfy:test-only" in digest.channels
    with get_session(world.engine) as session:
        assert session.query(Notification).order_by(Notification.id).first().delivery == DIGESTED
    world.cycle(23 * 60 + 5)
    assert len(world.titles()) == 3


def test_digest_without_popups_or_content(world) -> None:
    world.on(catalogue.DAILY_DIGEST, popups=False)
    world.cycle(0)
    world.cycle(24 * 60)
    assert world.titles() == []
    world.on(catalogue.PUBLIC_IP, priority=1)
    world.cycle(24 * 60 + 1, box(external_ip="203.0.113.1"))
    world.cycle(24 * 60 + 2, box(external_ip="203.0.113.2"))
    assert world.last().read_at is not None  # in the history, not shown as a pop-up


# -- delivery retry --------------------------------------------------------------------------------------------
def test_failed_alert_push_is_retried_until_it_works(world) -> None:
    with get_session(world.engine) as session:
        save_general(session, True, "ntfy:test-only", None)
    world.on(catalogue.INTERNET_DOWN, down_minutes=0)
    world.cycle(0, down())
    with patch("src.notification_channels._post_json", side_effect=OSError("no route")) as post:
        deliver_pending(world.engine, world.config, at(1))
        deliver_pending(world.engine, world.config, at(2))
        assert post.call_count == 2 and world.last().delivery.startswith("retrying; ")
    with patch("src.notification_channels._post_json", return_value=200) as post:
        deliver_pending(world.engine, world.config, at(3))
        deliver_pending(world.engine, world.config, at(4))
        assert post.call_count == 1 and "sent (HTTP 200)" in world.last().delivery


def test_retry_ends_after_ten_minutes(world) -> None:
    with get_session(world.engine) as session:
        save_general(session, True, "ntfy:test-only", None)
    world.on(catalogue.INTERNET_DOWN, down_minutes=0)
    world.cycle(0, down())
    with patch("src.notification_channels._post_json", side_effect=OSError("no route")) as post:
        deliver_pending(world.engine, world.config, at(1))
        deliver_pending(world.engine, world.config, at(30))
    assert post.call_count == 1 and world.last().delivery.startswith("ntfy:test-only: failed")


# -- the fake box ----------------------------------------------------------------------------------------------
class FakeBox:
    """A 7690 as far as the documents describe it."""

    def __init__(self) -> None:
        self.connection, self.external_ip, self.uptime, self.firmware = "Connected", "203.0.113.5", 90000, "268.08.20"
        self.dns, self.crc, self.retrains, self.margin = "192.0.2.53, 192.0.2.54", 10, 1, 80
        self.mappings = [("TCP", 443, "192.168.178.20", "1"), ("TCP", 8080, "192.168.178.21", "0")]
        self.repeater_connected, self.guest_active, self.remote = True, False, "0"
        self.login_ok = True
        self.actions: list[str] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.reply(*fake.get(self.path.partition("?")[0]))

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                self.reply(*fake.post(self.headers["SOAPAction"].strip('"'), body))

            def reply(self, code: int, body: str) -> None:
                self.send_response(code)
                self.send_header("Content-Length", str(len(body.encode())))
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args: object) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.router = RouterConfig(type="fritzbox", url=f"http://127.0.0.1:{self.server.server_port}", username="u")

    def get(self, path: str) -> tuple[int, str]:
        if path == "/tr64desc.xml":
            names = (
                "DeviceInfo:1",
                "Layer3Forwarding:1",
                "WANPPPConnection:1",
                "WANIPConnection:1",
                "WANDSLInterfaceConfig:1",
                "LANHostConfigManagement:1",
                "Hosts:1",
                "X_AVM-DE_RemoteAccess:1",
            )
            services = "".join(
                f"<service><serviceType>urn:dslforum-org:service:{name}</serviceType>"
                f"<controlURL>/c/{index}</controlURL></service>"
                for index, name in enumerate(names)
            )
            return 200, f"<root><serviceList>{services}</serviceList></root>"
        if path == "/mesh.json":
            link = {"state": "CONNECTED" if self.repeater_connected else "DISCONNECTED"}
            repeater = {
                "is_meshed": True,
                "mesh_role": "slave",
                "device_name": "fritz-repeater",
                "device_friendly_name": None,
                "device_mac_address": A,
                "node_interfaces": [{"node_links": [link]}],
            }
            master = {"is_meshed": True, "mesh_role": "master", "device_name": "box", "device_mac_address": B}
            return 200, json.dumps({"nodes": [master, repeater]})
        if path == "/hosts.lua":
            active = "1" if self.guest_active else "0"
            return 200, (
                f"<List><Item><MACAddress>{B}</MACAddress><HostName>visitor</HostName><Active>{active}</Active>"
                "<IPAddress>192.168.179.20</IPAddress><X_AVM-DE_Guest>1</X_AVM-DE_Guest></Item></List>"
            )
        return 404, ""

    def post(self, soap_action: str, body: str) -> tuple[int, str]:
        service, action = soap_action.removeprefix("urn:dslforum-org:service:").split("#")
        self.actions.append(action)
        if not self.login_ok:
            return 401, ""
        values = self.answer(service.partition(":")[0], action, body)
        if values is None:
            return 500, (
                "<e><UPnPError><errorCode>713</errorCode>"
                "<errorDescription>SpecifiedArrayIndexInvalid</errorDescription></UPnPError></e>"
            )
        inner = "".join(f"<{key}>{value}</{key}>" for key, value in values.items())
        return 200, f'<e><u:{action}Response xmlns:u="x">{inner}</u:{action}Response></e>'

    def answer(self, service: str, action: str, body: str) -> dict[str, Any] | None:
        if action == "GetGenericPortMappingEntry":
            index = int(re.search(r"<NewPortMappingIndex>(\d+)<", body)[1])
            if index >= len(self.mappings):
                return None
            protocol, port, client, enabled = self.mappings[index]
            entry = {"NewRemoteHost": "0.0.0.0", "NewExternalPort": port, "NewProtocol": protocol}
            entry |= {"NewInternalPort": port, "NewInternalClient": client, "NewEnabled": enabled}
            return entry
        dsl = {
            "NewEnable": "1",
            "NewStatus": "Up",
            "NewUpstreamCurrRate": "46719",
            "NewDownstreamCurrRate": "292032",
            "NewUpstreamNoiseMargin": "90",
            "NewDownstreamNoiseMargin": self.margin,
        }
        answers: dict[tuple[str, str], dict[str, Any]] = {
            ("DeviceInfo", "GetInfo"): {"NewUpTime": self.uptime, "NewSoftwareVersion": self.firmware},
            ("Layer3Forwarding", "GetDefaultConnectionService"): {
                "NewDefaultConnectionService": "1.1.WANPPPConnection.1"
            },
            ("WANPPPConnection", "GetStatusInfo"): {
                "NewConnectionStatus": self.connection,
                "NewLastConnectionError": "ERROR_NONE",
                "NewUptime": "5000",
            },
            ("WANPPPConnection", "GetExternalIPAddress"): {"NewExternalIPAddress": self.external_ip},
            ("WANPPPConnection", "X_GetDNSServers"): {"NewDNSServers": self.dns},
            ("WANPPPConnection", "GetPortMappingNumberOfEntries"): {
                "NewPortMappingNumberOfEntries": len(self.mappings)
            },
            ("LANHostConfigManagement", "GetInfo"): {"NewDNSServers": "192.168.178.1"},
            ("X_AVM-DE_RemoteAccess", "GetInfo"): {"NewEnabled": self.remote},
            ("WANDSLInterfaceConfig", "GetInfo"): dsl,
            ("WANDSLInterfaceConfig", "GetStatisticsTotal"): {
                "NewCRCErrors": self.crc,
                "NewLinkRetrain": self.retrains,
                "NewErroredSecs": "1",
                "NewSeverelyErroredSecs": "2",
                "NewFECErrors": "233754",
                "NewATUCFECErrors": "162311",
            },
            ("Hosts", "X_AVM-DE_GetMeshListPath"): {"NewX_AVM-DE_MeshListPath": "/mesh.json"},
            ("Hosts", "X_AVM-DE_GetHostListPath"): {"NewX_AVM-DE_HostListPath": "/hosts.lua?sid=1"},
        }
        return answers.get((service, action))


@pytest.fixture
def fake_box() -> Generator[FakeBox]:
    fake = FakeBox()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


def test_reads_everything_the_documents_describe(fake_box) -> None:
    state = fetch_state(fake_box.router, BOX, ALL_PARTS)
    assert (state.uptime, state.firmware, state.connection) == (90000, "268.08.20", "Connected")
    assert (state.external_ip, state.wan_dns) == ("203.0.113.5", ["192.0.2.53", "192.0.2.54"])
    assert state.lan_dns == ["192.168.178.1"]
    assert (state.dsl_status, state.rate_down_kbit, state.margin_down_db) == ("Up", 292032, 8.0)
    assert (state.crc_errors, state.retrains, state.remote_access) == (10, 1, False)
    assert (state.errored_seconds, state.severe_seconds) == (1, 2)
    assert (state.fec_errors, state.fec_exchange) == (233754, 162311)
    assert state.mappings == [PortMapping("TCP", 443, "192.168.178.20", 443)]  # the disabled one is no opening
    assert state.mesh == [MeshNode(A, "fritz-repeater", True)]
    assert state.guests == []
    fake_box.guest_active = True
    assert fetch_state(fake_box.router, BOX, {status.GUESTS}).guests == [GuestClient(B, "visitor", "192.168.179.20")]


def test_only_reads_and_only_what_is_needed(fake_box) -> None:
    fetch_state(fake_box.router, BOX, {status.DEVICE})
    assert fake_box.actions == ["GetInfo"]
    fetch_state(fake_box.router, BOX, ALL_PARTS)
    assert all(re.fullmatch(r"(?:X_(?:AVM-DE_)?)?Get\w+", action) for action in fake_box.actions)


def test_refused_login_is_not_repeated_every_cycle(fake_box) -> None:
    fake_box.login_ok = False
    now = [0.0]
    poller = RouterPoller(clock=lambda: now[0])
    [state] = poller.poll([fake_box.router], {status.DEVICE})
    assert state.error and state.reachable
    for minute in range(1, 30):
        now[0] = minute * 60
        assert poller.poll([fake_box.router], {status.DEVICE}) == []
    assert len(fake_box.actions) == 1
    now[0] = 31 * 60
    poller.poll([fake_box.router], {status.DEVICE})
    assert len(fake_box.actions) == 2
    fake_box.login_ok = True
    fake_box.router.password = "corrected"
    assert poller.poll([fake_box.router], {status.DEVICE})[0].error is None


def test_rarely_changing_parts_are_read_every_five_minutes(fake_box) -> None:
    now = [0.0]
    poller = RouterPoller(clock=lambda: now[0])
    readable = []
    for minute in range(11):
        now[0] = minute * 60
        state = poller.poll([fake_box.router], ALL_PARTS)[0]
        assert state.connection == "Connected" and state.dsl_status == "Up" and state.uptime
        if state.mesh is not None and state.mappings is not None and state.wan_dns and state.guests is not None:
            readable.append(minute)
    assert readable == [0, 5, 10]


def test_unreachable_box() -> None:
    router = RouterConfig(type="fritzbox", url="http://127.0.0.1:1", timeout_seconds=1)
    state = RouterPoller().poll([router], {status.DEVICE})[0]
    assert state.error and not state.reachable


def test_mesh_master_clients_and_junk_are_left_out() -> None:
    nodes = [
        {"is_meshed": True, "mesh_role": "master", "device_mac_address": A},
        {"is_meshed": False, "mesh_role": "unknown", "device_mac_address": B},
        {"is_meshed": True, "mesh_role": "slave", "device_mac_address": ""},
    ]
    assert mesh_slaves({"nodes": nodes}) == []
    assert mesh_slaves({}) is None


def test_nothing_is_asked_while_router_alerts_are_off(world) -> None:
    assert wanted_router_parts(world.engine) == set()
    world.on(catalogue.IMPORTANT_OFFLINE)
    assert wanted_router_parts(world.engine) == set()
    world.on(catalogue.DSL_QUALITY)
    assert wanted_router_parts(world.engine) == {status.DSL}


def test_asus_resource_alert_waits_for_a_sustained_reading(world) -> None:
    world.on(catalogue.ROUTER_RESOURCES, minutes=10)
    assert wanted_router_parts(world.engine) == {status.RESOURCES}
    router = RouterState("Test ASUS", cpu_percent=94, memory_percent=30)
    world.cycle(0, router)
    world.cycle(5, router)
    assert not world.titles()
    world.cycle(10, router)
    world.cycle(15, router)
    assert world.titles() == ["Test ASUS CPU usage is high"]
    world.cycle(20, RouterState("Test ASUS", cpu_percent=30))
    world.cycle(25, router)
    assert len(world.titles()) == 1


def test_all_twelve_through_the_real_cycle(world, fake_box) -> None:
    config = AppConfig()
    config.metrics.enabled = False
    config.routers = [fake_box.router]
    options: dict[str, dict[str, Any]] = {
        catalogue.INTERNET_DOWN: {"down_minutes": 1},
        catalogue.MESH_OFFLINE: {"offline_minutes": 1},
        catalogue.IMPORTANT_OFFLINE: {"offline_minutes": 1},
        catalogue.PUBLIC_IP: {"priority": 1},  # for the digest
    }
    keys = {
        catalogue.INTERNET_DOWN,
        catalogue.DSL_SYNC,
        catalogue.DSL_QUALITY,
        catalogue.PORT_OPENING,
        catalogue.DNS_CHANGED,
        catalogue.PUBLIC_IP,
        catalogue.ROUTER_CHANGED,
        catalogue.MESH_OFFLINE,
        catalogue.GUEST_JOINS,
        catalogue.SECOND_DHCP,
        catalogue.IMPORTANT_OFFLINE,
        catalogue.DAILY_DIGEST,
    }
    for key in keys:
        world.on(key, **options.get(key, {}))
    important(world, category="nas")
    start = datetime.now(UTC)
    with get_session(world.engine) as session:
        when = start.replace(tzinfo=None) + timedelta(seconds=30)
        session.add(VisibilityWindow(mac_address=A, first_seen=when, last_seen=when, scan_count=1))

    real_facts = main._cycle_facts
    dns, dhcp = ["192.168.178.1"], {"192.168.178.1": start}

    def run(step: float) -> None:
        def facts(cfg, data, started):
            made = real_facts(cfg, data, started)
            made.finished = start + timedelta(minutes=step)
            if step:
                made.started = made.finished  # so the NAS seen at the start is then missing
            made.gateways, made.dns_servers, made.dhcp_servers = ["192.168.178.1"], dns, dict(dhcp)
            return made

        with (
            patch("src.main._execute_all_scanners", return_value=main._ScanData()),
            patch("src.main._cycle_facts", side_effect=facts),
            patch("src.main.poller", RouterPoller()),
            patch("src.main._display_results"),
            patch("src.main.web_port_scan.retry_pending"),
        ):
            whitelist = MagicMock()
            whitelist.is_known.return_value = False
            whitelist.get_entry.return_value = None
            main._run_single_scan(world.engine, config, whitelist, MagicMock(), MagicMock(), None)

    run(0)
    fake_box.retrains, fake_box.crc, fake_box.uptime = 2, 900, 20
    fake_box.external_ip, fake_box.dns, fake_box.remote = "203.0.113.9", "203.0.113.66", "1"
    fake_box.connection, fake_box.repeater_connected, fake_box.guest_active = "Disconnected", False, True
    fake_box.mappings.append(("UDP", 51820, "192.168.178.30", "1"))
    dhcp["192.168.178.66"] = start + timedelta(minutes=1)
    for step in range(1, 5):
        run(step)
    run(25 * 60)  # past the digest hour of the next day
    with get_session(world.engine) as session:
        kinds = {item.kind for item in session.query(Notification).filter(Notification.kind.startswith("alert_"))}
    assert kinds == {catalogue.BY_KEY[key].kind for key in keys}


def test_configuration_baseline_and_recovery(world):
    world.on(catalogue.SECURITY)
    assert wanted_router_parts(world.engine) == {status.AUDIT}
    values = {
        "WAN administration": "Off",
        "Firewall": "On",
        "Wi-Fi 1": "WPA3",
        "WPS": "Off",
        "Forwarding rules": "1 · a",
        "Router accounts": "1 · x",
    }
    world.cycle(0, box(audit=values))
    world.cycle(5, box(audit={"WAN administration": "", "Firewall": ""}))
    assert not world.titles()
    changed = {
        "WAN administration": "On",
        "Firewall": "Off",
        "Wi-Fi 1": "WPA2",
        "WPS": "On",
        "Forwarding rules": "1 · b",
        "Router accounts": "2 · y",
    }
    world.cycle(10, box(audit=changed))
    world.cycle(15, box(audit=changed))
    world.cycle(20, box(audit={"Wi-Fi 1": "WPA3"}))
    assert len(world.titles()) == 6
    assert "Wi-Fi 1 encryption weakened" in world.titles()
    assert "Router account count increased" in world.titles()


def test_asus_security_audit():
    from src.routers import audit
    from src.security_feed import classify

    data = {
        "misc_http_x": "1",
        "wan0_upnp_enable": "0",
        "fw_enable_x": "1",
        "wl1_auth_mode_x": "sae",
        "wgs1_c1_enable": "1",
        "dmz_ip": "192.0.2.3",
        "vts_rulelist": "<example>80>192.0.2.3>80>TCP",
    }

    def read(hook):
        assert "password" not in hook and "clientlist" not in hook
        return {key: value for key, value in data.items() if f"nvram_get({key})" in hook}

    result = audit.asus(read)
    assert result["WAN administration"] == "On" and result["UPnP"] == "Off"
    assert result["Wi-Fi radio 1"] == "WPA3" and result["WireGuard peer slot 1"] == "On"
    assert result["DMZ host"] == "192.0.2.3" and result["WPS"] == ""
    assert "example" not in str(result)
    data["vts_rulelist"] = "<example>80>192.0.2.4>80>TCP"
    assert audit.asus(read)["Forwarding rules"] != result["Forwarding rules"]
    assert classify("VPN account created") and not classify("VPN account created failed")
    assert not classify("VPN connected")


def test_fritz_security_audit(fake_box):
    from types import SimpleNamespace

    from src.routers import audit

    state = fetch_state(fake_box.router, BOX, {status.AUDIT})
    assert state.audit["WAN administration"] in ("On", "Off")
    replies = {
        "X_AVM-DE_GetWPSInfo": {"NewX_AVM-DE_WPSStatus": "off"},
        "GetInfo": {"NewBeaconType": "11iandWPA3", "NewEnable": "1"},
        "X_AVM-DE_GetUserList": {"NewX_AVM-DE_UserList": "<List><Username>someone</Username></List>"},
    }
    client = SimpleNamespace(
        controls={"WLANConfiguration:1"}, router=fake_box.router, ask=lambda service, action: replies[action]
    )
    result = audit.fritz(client, state)
    assert result["Wi-Fi 1"] == "WPA2/WPA3" and result["WPS 1"] == "Off"
    assert result["Router accounts"].startswith("1 ") and "someone" not in str(result)
    assert result["UPnP"] == "On" and result["Firewall"] == ""
