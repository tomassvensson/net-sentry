"""Verify ASUS hook parsing and history without using real credentials."""

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from src.config import RouterConfig
from src.history.queries import line_history
from src.history.record import store_state
from src.models import Device
from src.routers import asus_links, asus_status, status


def test_asus_wan_counters_and_cpu_are_sampled_in_one_session(monkeypatch, db_session):
    router = RouterConfig(type="asuswrt", url="https://router.example", password="fixture")
    now = [0]
    calls = []

    def request(_router, url, **_kwargs):
        if urlsplit(url).path == "/get_port_status.cgi":
            assert parse_qs(urlsplit(url).query) == {"node_mac": ["02:00:00:00:00:01"]}
            calls.append("online node")
            return SimpleNamespace(body=b"{}")
        hook = parse_qs(urlsplit(url).query)["hook"][0]
        calls.append(hook)
        if hook == "wanlink()":
            body = """function wanlink_status() { return 1;}
function wanlink_type() { return 'dhcp';}
function wanlink_ipaddr() { return '192.0.2.2';}"""
        elif hook == "uptime()":
            body = '{"uptime": Mon, 01 Jan 2001 00:01:00 (60 secs since boot)}'
        else:
            data = {
                "nvram_get(firmver)": {"firmver": "1.2"},
                "nvram_get(buildno)": {"buildno": "3"},
                "netdev(appobj)": {"netdev": {"INTERNET_rx": hex(100 * now[0]), "INTERNET_tx": "0x0"}},
                "memory_usage(appobj)": {"memory_usage": {"mem_total": "200", "mem_used": "50"}},
                "cpu_usage(appobj)": {"cpu_usage": {"cpu1_total": str(1 + now[0]), "cpu1_usage": str(now[0] // 2)}},
                "get_cfg_clientlist()": {
                    "get_cfg_clientlist": [
                        {"mac": "02:00:00:00:00:01", "level": "0", "online": "1"},
                        {"mac": "02:00:00:00:00:02", "level": "0", "online": "0"},
                    ],
                },
            }
            body = json.dumps(data.get(hook, {}))
        return SimpleNamespace(body=body.encode())

    monkeypatch.setattr(asus_status, "http_request", request)
    monkeypatch.setattr(asus_status.asuswrt, "_login", lambda *_args: "test-token")
    monkeypatch.setattr(asus_status.asuswrt, "_logout", lambda *_args: calls.append("logout"))
    poller = status.RouterPoller(clock=lambda: now[0])
    [first] = poller.poll([router], {status.LINE})
    assert first.connection == "Connected"
    assert first.uptime == 60 and first.firmware == "1.2.3" and first.wan_type == "dhcp"
    assert first.external_ip == "192.0.2.2"
    assert first.cpu_percent is None and first.memory_percent == 25
    assert not poller.poll([router], {status.LINE})
    now[0] = 300
    [second] = poller.poll([router], {status.LINE})
    assert calls.count("logout") == 2
    assert calls.count("online node") == 2
    assert second.cpu_percent == 50 and second.used_down_bps == 800
    sample_time = datetime(2030, 1, 1, tzinfo=UTC)
    store_state(db_session, second, sample_time)
    db_session.flush()
    current = line_history(db_session, second.router, 6, sample_time)["current"]
    assert current["cpu_percent"] == 50
    assert current["memory_percent"] == 25
    assert (current["mesh_online"], current["mesh_total"]) == (1, 2)
    assert current["online"]


def test_captcha_counts_only_actual_attempts_then_recovers(monkeypatch):
    router = RouterConfig(type="asuswrt", url="https://router.example", password="fixture")
    now = [0]
    attempts = []

    def fetch(_router, label, _parts):
        attempts.append(now[0])
        if len(attempts) <= 2:
            raise status.RouterError("login failed (CAPTCHA)")
        return status.RouterState(router=label)

    monkeypatch.setattr(asus_status, "fetch_asus_state", fetch)
    poller = status.RouterPoller(clock=lambda: now[0])
    for minute in range(61):
        now[0] = minute * 60
        states = poller.poll([router], {status.LINE})
        if minute in (0, 30):
            assert len(states) == 1 and states[0].error == "login failed (CAPTCHA)"
        elif minute == 60:
            assert len(states) == 1 and states[0].error is None
        else:
            assert states == []
    assert attempts == [0, 1800, 3600]


def test_missing_asus_password_never_attempts_login(monkeypatch):
    def unexpected_login(*_args):
        raise AssertionError("Login should be skipped.")

    monkeypatch.setattr(asus_status.asuswrt, "_login", unexpected_login)
    router = RouterConfig(type="asuswrt", url="https://router.example")
    [state] = status.RouterPoller().poll([router], {status.LINE})
    assert state.reachable and "password is missing" in state.error


def test_ethernet_reports_changes_without_treating_missing_readings_as_down(db_session):
    start = datetime(2030, 1, 1, tzinfo=UTC)
    for minutes, codes in enumerate([{"LAN 1": "G", "WAN 0": "X"}, {}, {"LAN 1": "M", "WAN 0": "G"}]):
        ports = asus_links.ethernet_ports({"portSpeed": codes})
        state = status.RouterState("Test ASUS", connection="Connected", ethernet_ports=ports)
        store_state(db_session, state, start + timedelta(minutes=minutes))
    db_session.flush()
    result = line_history(db_session, "Test ASUS", 6, start + timedelta(minutes=2))["ethernet"]
    assert [(p["port"], p["speed_mbps"]) for p in result["ports"]] == [("LAN 1", 100), ("WAN 0", 1000)]
    assert len(result["changes"]) == 2
    change = next(c for c in result["changes"] if c["port"] == "LAN 1")
    assert change["before"]["speed_mbps"] == 1000
    assert change["after"]["speed_mbps"] == 100
    assert change["at"] == (start + timedelta(minutes=2)).isoformat()


def test_wifi_uses_serving_mesh_radio_and_ignores_offline_clients(db_session):
    station_mac = "02:00:00:00:00:01"
    radio_mac = "02:00:00:00:00:02"
    client = {
        "isOnline": "1",
        "isWL": "3",
        "rssi": "-54",
        "curTx": "866.7",
        "curRx": "432 Mbps",
        "wlConnectTime": "02:15:00",
        "ssid": "Test Network",
        "amesh_papMac": radio_mac,
    }
    clients = {station_mac: client, "02:00:00:00:00:03": {**client, "isOnline": "0"}}
    mesh = [{"ap5g1": radio_mac, "alias": "Test mesh node"}]
    stations = asus_links.wifi_stations(clients, mesh)
    start = datetime(2030, 1, 1, tzinfo=UTC)
    db_session.add(
        Device(
            mac_address=station_mac,
            device_type="network",
            probe_signal_dbm=-72,
            probe_signal_at=start.replace(tzinfo=None),
        )
    )
    state = status.RouterState("Test ASUS", connection="Connected", stations=stations)
    store_state(db_session, state, start)
    db_session.flush()
    [reading] = line_history(db_session, "Test ASUS", 6, start)["wifi_clients"]
    assert reading["via"] == "Test mesh node"
    assert reading["signal_dbm"] == -54
    assert reading["probe"]["signal_dbm"] == -72
    assert reading["speed_down_kbit"] == 866700 and reading["speed_up_kbit"] == 432000
    assert reading["band"] == "5 GHz (second band)"
    assert reading["ssid"] == "Test Network" and reading["connected_seconds"] == 8100
    end = start + timedelta(minutes=5)
    store_state(db_session, status.RouterState("Test ASUS", connection="Connected", stations=[]), end)
    db_session.flush()
    assert not line_history(db_session, "Test ASUS", 6, end)["wifi_clients"]


def test_mesh_ethernet_keeps_port_ids_and_never_guesses_client(db_session):
    router_mac, node_mac, client_mac = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
    mesh = [{"mac": router_mac, "ip": "192.0.2.1"}, {"mac": node_mac, "alias": "Test node"}]
    clients = {client_mac: {"isOnline": "1", "isWL": "0", "amesh_papMac": node_mac}}
    assert asus_links.primary_mac("https://192.0.2.1", mesh, clients) == router_mac
    response = {
        "port_info": {
            router_mac: {"L2": {"is_on": "1", "link_rate": "100", "max_rate": "1000"}},
            node_mac: {"L2": {"is_on": "1", "link_rate": "1000", "client_mac": client_mac}},
        }
    }
    main_ports = asus_links.node_ethernet_ports(response, router_mac, "Main router", primary=True)
    node_ports = asus_links.node_ethernet_ports(response, node_mac, "Test node", primary=False)
    state = status.RouterState(
        "Test ASUS",
        ethernet_ports=main_ports | node_ports,
        wired_clients=asus_links.wired_clients(clients, mesh, None, router_mac),
    )
    at = datetime(2030, 1, 1, tzinfo=UTC)
    store_state(db_session, state, at)
    db_session.flush()
    result = line_history(db_session, state.router, 6, at)["ethernet"]
    ports = {row["node"]: row for row in result["ports"]}
    assert ports["Main router"]["clients"] is None
    assert ports["Main router"]["max_mbps"] == 1000
    assert ports["Test node"]["clients"][0]["mac_address"] == client_mac
    assert result["wired_clients"][0]["node"] == "Test node"
