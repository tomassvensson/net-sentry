"""What is read from a FRITZ!Box for the history. All values are invented."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock

import pytest

from src.routers import status
from src.routers.stations import (
    Station,
    Usage,
    WifiTraits,
    add_wifi_list,
    frequency_band,
    stations_from_mesh,
    usage_from_mesh,
    wifi_generation,
)
from src.routers.status import RouterPoller, fetch_state
from tests.test_events_router import BOX, FakeBox

if TYPE_CHECKING:
    from collections.abc import Generator

NOW = datetime(2030, 3, 4, 12, 0)
MASTER, CLIENT, LINK_MAC, REPEATER = "02:00:5E:00:00:10", "02:00:5E:00:00:11", "02:00:5E:00:00:12", "02:00:5E:00:00:13"


def wlan(uid: str, first: str, second: str, **fields: Any) -> dict[str, Any]:
    link = {
        "uid": uid,
        "type": "WLAN",
        "state": "CONNECTED",
        "node_1_uid": first,
        "node_2_uid": second,
        "node_interface_1_uid": f"{first}-{uid}",
        "cur_data_rate_rx": 120000,
        "cur_data_rate_tx": 480000,
        "rx_rcpi": -61,
        "tx_rcpi": 255,
    }
    return link | fields


def mesh(*links: dict[str, Any], repeater: bool = False) -> dict[str, Any]:
    band = {"current_channel_info": {"primary_freq": 5180000}}
    ports = [{"uid": link["node_interface_1_uid"], "node_links": [link], **band} for link in links]
    nodes = [
        {"uid": "m", "mesh_role": "master", "is_meshed": True, "device_mac_address": MASTER, "node_interfaces": ports},
        {
            "uid": "c",
            "mesh_role": "unknown",
            "is_meshed": False,
            "device_name": "invented-laptop",
            "device_mac_address": CLIENT,
            "node_interfaces": [{"uid": "c-1", "mac_address": LINK_MAC}],
            "metrics": {"wan_counters": {"bytes": {"rx": 7_000_000_000, "tx": 900_000_000}}},
        },
    ]
    if repeater:
        extra = {"uid": "r", "mesh_role": "slave", "is_meshed": True, "device_name": "invented-repeater"}
        nodes.append(extra | {"device_mac_address": REPEATER})
    return {"nodes": nodes}


# -- reading -----------------------------------------------------------------------------------------------------
def client_port(uid: str, **fields: Any) -> dict[str, Any]:
    """The client's own end of a link, as the box reports it (all values invented)."""
    return {
        "uid": uid,
        "node_uid": "c",
        "type": "WLAN",
        "security": "WPA3PSK",
        "phymodes": ["a", "n", "ac", "ax", "be"],
        "supported_streams_tx": [["x", 2], ["y", 0]],
        "supported_streams_rx": [["x", 2], ["y", 0]],
        "current_channel_info": {"channel_width": "160 MHz", "primary_freq": 5500000},
        "mlo_modes": ["STR"],
        "11k_friendly": True,
        "11v_friendly": False,
    } | fields


def test_the_clients_wifi_standards_security_and_features_are_read() -> None:
    topology = mesh(wlan("1", "m", "c", node_interface_2_uid="c-p"))
    topology["nodes"][1]["node_interfaces"].append(client_port("c-p"))
    [found] = stations_from_mesh(topology)
    assert found.traits == WifiTraits("a/n/ac/ax/be", "WPA3", 160, 2, "MLO,11k")
    assert wifi_generation(found.traits.standards if found.traits else None) == 7


def test_the_traits_of_several_links_are_merged() -> None:
    topology = mesh(wlan("1", "m", "c", node_interface_2_uid="c-p"), wlan("2", "m", "c", node_interface_2_uid="c-q"))
    narrow = client_port("c-q", phymodes=["b", "g", "n", "ax"], security="WPA2PSK", mlo_modes=[])
    narrow["current_channel_info"] = {"channel_width": "40 MHz", "primary_freq": 2412000}
    topology["nodes"][1]["node_interfaces"] += [client_port("c-p"), narrow]
    [found] = stations_from_mesh(topology)
    assert found.traits == WifiTraits("a/b/g/n/ac/ax/be", "WPA3", 160, 2, "MLO,11k")


def test_a_client_that_reports_nothing_has_no_traits() -> None:
    [found] = stations_from_mesh(mesh(wlan("1", "m", "c")))
    assert found.traits is None
    assert wifi_generation(None) is None
    assert wifi_generation("g/n") == 4


def test_rx_is_the_upload_of_the_client() -> None:
    [found] = stations_from_mesh(mesh(wlan("1", "m", "c")))
    assert (found.signal_dbm, found.speed_down_kbit, found.speed_up_kbit, found.via) == (-61, 480000, 120000, None)
    assert found.band == "5 GHz"
    assert found.macs == (CLIENT, LINK_MAC)


def test_client_first_turns_the_direction_around() -> None:
    [found] = stations_from_mesh(mesh(wlan("1", "c", "m", tx_rcpi=-70)))
    assert (found.signal_dbm, found.speed_down_kbit, found.speed_up_kbit) == (-70, 120000, 480000)


def test_behind_a_repeater() -> None:
    [found] = stations_from_mesh(mesh(wlan("1", "r", "c"), repeater=True))
    assert (found.macs[0], found.via, found.speed_down_kbit) == (CLIENT, "invented-repeater", 480000)


def test_several_links_are_one_station_at_the_fastest_rate() -> None:
    fast = wlan("2", "m", "c", cur_data_rate_tx=900000, rx_rcpi=-52)
    [found] = stations_from_mesh(mesh(wlan("1", "m", "c"), fast))
    assert (found.signal_dbm, found.speed_down_kbit) == (-52, 900000)


@pytest.mark.parametrize("change", [{"state": "DISCONNECTED"}, {"type": "LAN"}, {"node_2_uid": "gone"}])
def test_only_connected_wifi_links_count(change) -> None:
    assert stations_from_mesh(mesh(wlan("1", "m", "c", **change))) == []


@pytest.mark.parametrize("value", [255, None, 0, "x", -200])
def test_unknown_signal_is_none(value) -> None:
    assert stations_from_mesh(mesh(wlan("1", "m", "c", rx_rcpi=value)))[0].signal_dbm is None


@pytest.mark.parametrize(
    ("frequency", "channel", "band"),
    [(2444000, None, "2.4 GHz"), (5955, None, "6 GHz"), (None, 36, "5 GHz"), (None, 6, "2.4 GHz"), (None, 200, None)],
)
def test_band(frequency, channel, band) -> None:
    assert frequency_band(frequency, channel) == band


def test_wifi_list_adds_percent_and_missing_clients() -> None:
    entries = [
        {"AssociatedDeviceMACAddress": LINK_MAC, "X_AVM-DE_SignalStrength": "70", "AssociatedDeviceChannel": "36"},
        {"AssociatedDeviceMACAddress": REPEATER, "X_AVM-DE_Speed": "145", "AssociatedDeviceChannel": "6"},
        {"AssociatedDeviceMACAddress": MASTER, "AssociatedDeviceChannel": "0"},
        {"AssociatedDeviceMACAddress": MASTER, "AssociatedDeviceChannel": "6", "AssociatedDeviceAuthState": "0"},
        {"AssociatedDeviceMACAddress": MASTER},
        {"AssociatedDeviceMACAddress": "junk"},
    ]
    known, added = add_wifi_list([Station((CLIENT, LINK_MAC), -61)], entries)
    assert (known.signal_dbm, known.strength_percent, known.band) == (-61, 70, "5 GHz")
    assert (added.macs, added.speed_down_kbit, added.band) == ((REPEATER,), 145000, "2.4 GHz")


def test_device_counters() -> None:
    assert usage_from_mesh(mesh()) == [Usage((CLIENT, LINK_MAC), 7_000_000_000, 900_000_000, "invented-laptop")]


# -- against a fake box ------------------------------------------------------------------------------------------
class HistoryBox(FakeBox):
    def get(self, path: str) -> tuple[int, str]:
        self.actions.append(f"GET {path}")
        if path == "/tr64desc.xml":
            code, body = super().get(path)
            more = "".join(
                f"<service><serviceType>urn:dslforum-org:service:{name}</serviceType>"
                f"<controlURL>/c/{name}</controlURL></service>"
                for name in ("WANCommonInterfaceConfig:1", "WLANConfiguration:1")
            )
            return code, body.replace("</serviceList>", more + "</serviceList>")
        if path == "/mesh.json":
            return 200, json.dumps(mesh(wlan("1", "m", "c")))
        if path == "/hosts.lua":
            return 200, (
                f"<List><Item><MACAddress>{CLIENT}</MACAddress><Active>1</Active><X_AVM-DE_Guest>0</X_AVM-DE_Guest>"
                "<X_AVM-DE_Priority>1</X_AVM-DE_Priority></Item></List>"
            )
        if path == "/wlan.lua":
            return 200, (
                f"<List><Item><AssociatedDeviceMACAddress>{LINK_MAC}</AssociatedDeviceMACAddress>"
                "<AssociatedDeviceChannel>36</AssociatedDeviceChannel>"
                "<X_AVM-DE_SignalStrength>70</X_AVM-DE_SignalStrength></Item></List>"
            )
        return super().get(path)

    def answer(self, service: str, action: str, body: str) -> dict[str, Any] | None:
        if action == "X_AVM-DE_GetOnlineMonitor":
            assert "<NewSyncGroupIndex>0</NewSyncGroupIndex>" in body
            return {
                "Newprio_realtime_bps": "100,300",
                "Newprio_high_bps": "0,0",
                "Newprio_default_bps": "1000,1000",
                "Newprio_low_bps": "50,50",
            }
        extra: dict[tuple[str, str], dict[str, Any]] = {
            ("WANCommonInterfaceConfig", "GetCommonLinkProperties"): {
                "NewX_AVM-DE_DownstreamCurrentUtilization": "1000,3000",
                "NewX_AVM-DE_UpstreamCurrentUtilization": "1150,1350",
            },
            ("WANCommonInterfaceConfig", "GetTotalBytesReceived"): {"NewTotalBytesReceived": "8000000000"},
            ("WANCommonInterfaceConfig", "GetTotalBytesSent"): {"NewTotalBytesSent": "1000000000"},
            ("WLANConfiguration", "X_AVM-DE_GetWLANDeviceListPath"): {"NewX_AVM-DE_WLANDeviceListPath": "/wlan.lua"},
        }
        found = extra.get((service, action)) or super().answer(service, action, body)
        if found and (service, action) == ("WANDSLInterfaceConfig", "GetInfo"):
            found |= {"NewDownstreamAttenuation": "65000", "NewUpstreamAttenuation": "110"}
        return found


@pytest.fixture
def box() -> Generator[HistoryBox]:
    fake = HistoryBox()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


def test_reads_everything(box) -> None:
    state = fetch_state(box.router, BOX, {status.LINE, status.STATIONS})
    assert (state.connection, state.rate_down_kbit) == ("Connected", 292032)
    assert (state.used_down_bps, state.used_up_bps) == (16000, 10000)
    classes = (state.prio_realtime_bps, state.prio_high_bps, state.prio_default_bps, state.prio_low_bps)
    assert classes == (1600, 0, 8000, 400)
    assert sum(classes) == state.used_up_bps
    assert (state.bytes_received, state.bytes_sent) == (8_000_000_000, 1_000_000_000)
    assert (state.attenuation_down_db, state.attenuation_up_db) == (None, 11.0)
    [station] = state.stations
    assert (station.signal_dbm, station.strength_percent) == (-61, 70)
    assert [priority.rule for priority in state.priorities] == [True]


def test_only_reads_and_each_file_once(box) -> None:
    fetch_state(box.router, BOX, {status.LINE, status.STATIONS, status.MESH, status.GUESTS})
    assert box.actions.count("GET /mesh.json") == 1
    assert box.actions.count("GET /hosts.lua") == 1
    actions = [action for action in box.actions if not action.startswith("GET ")]
    assert all(re.fullmatch(r"(?:X_(?:AVM-DE_)?)?Get\w+", action) for action in actions)


def test_stations_every_five_minutes_and_the_line_every_scan(box) -> None:
    clock = MagicMock(return_value=0.0)
    poller = RouterPoller(clock)
    assert poller.poll([box.router], {status.LINE, status.STATIONS})[0].stations is not None
    clock.return_value = 60.0
    second = poller.poll([box.router], {status.LINE, status.STATIONS})[0]
    assert (second.stations, second.priorities, second.connection) == (None, None, "Connected")
    clock.return_value = 300.0
    assert poller.poll([box.router], {status.LINE, status.STATIONS})[0].stations is not None
