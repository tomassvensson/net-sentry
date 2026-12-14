"""Raw router dumps: only allow-listed read-only queries, personal data masked. No real network."""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlparse

import pytest

from src.routers import RouterError
from src.routers import __main__ as cli
from src.routers import base as routers_base
from src.routers.dump import ASUS_HOOKS, FRITZBOX_QUERIES, Masker, dump_router
from tests.test_routers import ASUS, FRITZ, Call, FakeNet, _soap_fault


@pytest.fixture
def net(monkeypatch):
    def install(responder):
        fake = FakeNet(responder)
        monkeypatch.setattr(routers_base, "build_opener", fake.build_opener)
        return fake

    return install


TR64DESC = b"""<?xml version="1.0"?><root xmlns="urn:dslforum-org:device-1-0"><device><serviceList>
<service><serviceType>urn:dslforum-org:service:DeviceInfo:1</serviceType><controlURL>/upnp/control/deviceinfo</controlURL></service>
<service><serviceType>urn:dslforum-org:service:Hosts:1</serviceType><controlURL>/upnp/control/hosts</controlURL></service>
</serviceList><deviceList><device><serviceList>
<service><serviceType>urn:dslforum-org:service:WANDSLInterfaceConfig:1</serviceType><controlURL>/upnp/control/wandslifconfig1</controlURL></service>
</serviceList></device></deviceList></device></root>"""


def _soap(service: str, action: str, values: dict[str, str]) -> bytes:
    args = "".join(f"<{k}>{v}</{k}>" for k, v in values.items())
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
        f'<u:{action}Response xmlns:u="urn:dslforum-org:service:{service}">{args}</u:{action}Response>'
        "</s:Body></s:Envelope>"
    ).encode()


def _fritz(call: Call) -> tuple[int, bytes]:
    path = urlparse(call.url).path
    action = call.headers.get("soapaction", "").strip('"').rsplit("#", 1)[-1]
    if path == "/tr64desc.xml":
        return 200, TR64DESC
    if path == "/upnp/control/deviceinfo" and action == "GetInfo":
        return 200, _soap(
            "DeviceInfo:1",
            "GetInfo",
            {
                "NewModelName": "FRITZ!Box 7690",
                "NewSerialNumber": "989BCB123456",
                "NewUpTime": "86400",
                "NewDeviceLog": "line one\nline two",
            },
        )
    if path == "/upnp/control/wandslifconfig1" and action == "GetInfo":
        return 200, _soap(
            "WANDSLInterfaceConfig:1",
            "GetInfo",
            {
                "NewUpstreamCurrRate": "40000",
                "NewDownstreamCurrRate": "250000",
                "NewDownstreamNoiseMargin": "70",
            },
        )
    if path == "/upnp/control/hosts" and action == "X_AVM-DE_GetMeshListPath":
        return 200, _soap("Hosts:1", action, {"NewX_AVM-DE_MeshListPath": "/meshlist.lua?sid=abc"})
    if path == "/meshlist.lua":
        mesh = {
            "nodes": [
                {
                    "device_name": "Anna's iPhone",
                    "device_mac_address": "6E:24:3B:0F:89:71",
                    "node_interfaces": [{"name": "AP:5G:0", "cur_data_rate_rx": 866000}],
                }
            ]
        }
        return 200, json.dumps(mesh).encode()
    if path == "/upnp/control/hosts" and action == "GetHostNumberOfEntries":
        return 200, _soap("Hosts:1", action, {"NewHostNumberOfEntries": "7"})
    return 500, _soap_fault("401", "Invalid Action")


def test_fritzbox_dump_follows_paths_masks_and_records_unsupported_calls(net):
    sent_net = net(_fritz)
    dump = dump_router(FRITZ)
    calls = {call["call"]: call for call in dump["calls"]}
    info = calls["DeviceInfo:1#GetInfo"]["data"]
    assert info["NewModelName"] == "FRITZ!Box 7690"  # product details kept
    assert info["NewSerialNumber"] == "name-01"
    assert info["NewDeviceLog"] == "<2 log lines left out; use --include-log>"
    assert calls["WANDSLInterfaceConfig:1#GetInfo"]["data"]["NewDownstreamNoiseMargin"] == "70"
    mesh = calls["Hosts:1#X_AVM-DE_GetMeshListPath -> file"]["data"]["nodes"][0]
    assert mesh["device_name"] == "name-02"
    assert mesh["device_mac_address"] == "6E:24:3B:00:00:01"
    assert mesh["node_interfaces"][0]["name"] == "AP:5G:0"  # interface labels are not personal
    assert calls["WLANConfiguration:1#GetInfo"] == {
        "call": "WLANConfiguration:1#GetInfo",
        "ok": False,
        "error": "service not offered by this box",
    }
    assert "Invalid Action" in calls["Hosts:1#GetGenericHostEntry(NewIndex=0)"]["error"]
    assert dump["summary"]["masked_macs"] == 1
    sent = {c.headers.get("soapaction", "").strip('"').rsplit("#", 1)[-1] for c in sent_net.calls}
    assert sent <= {action for _, action, _ in FRITZBOX_QUERIES} | {""}
    assert not any(re.search(r"Security|Key|Password|Phonebook|Call|Persistent", a) for a in sent)


def test_fritzbox_log_only_on_request(net):
    net(_fritz)
    dump = dump_router(FRITZ, include_log=True, mask=False)
    info = next(c for c in dump["calls"] if c["call"] == "DeviceInfo:1#GetInfo")["data"]
    assert info["NewDeviceLog"] == "line one\nline two"
    assert info["NewSerialNumber"] == "989BCB123456"
    assert dump["masked"] is False


def _asus(call: Call) -> tuple[int, bytes]:
    path = urlparse(call.url).path
    if path == "/login.cgi":
        return 200, b'{"asus_token": "tok"}'
    if path == "/Logout.asp":
        return 200, b""
    hook = parse_qs(urlparse(call.url).query)["hook"][0]
    if hook == "get_clientlist()":
        clients = {
            "DC:E5:5B:45:86:54": {
                "name": "Living room TV",
                "nickName": "",
                "ip": "192.168.50.151",
                "rssi": "-61",
                "curTx": "866",
                "isWL": "2",
            },
            "maclist": ["DC:E5:5B:45:86:54"],
        }
        return 200, json.dumps({"get_clientlist": clients}).encode()
    if hook == "wanlink()":
        return 200, b"function wanlink_status() { return 1;}\nfunction wanlink_ipaddr() { return '84.12.34.56';}"
    if hook == "nvram_get(productid)":
        return 200, b'{"productid":"XT8"}'
    return 404, b""


def test_asus_dump_logs_in_once_masks_and_logs_out(net):
    sent_net = net(_asus)
    dump = dump_router(ASUS)
    calls = {call["call"]: call for call in dump["calls"]}
    clients = calls["get_clientlist()"]["data"]["get_clientlist"]
    assert list(clients) == ["DC:E5:5B:00:00:01", "maclist"]
    client = clients["DC:E5:5B:00:00:01"]
    assert (client["name"], client["nickName"], client["rssi"], client["ip"]) == (
        "name-01",
        "",
        "-61",
        "192.168.50.151",
    )
    assert clients["maclist"] == ["DC:E5:5B:00:00:01"]
    assert "public-ip-1" in calls["wanlink()"]["data"] and "84.12.34.56" not in calls["wanlink()"]["data"]
    assert calls["nvram_get(productid)"]["data"] == {"productid": "XT8"}
    assert calls["uptime()"]["ok"] is False
    paths = [urlparse(c.url).path for c in sent_net.calls]
    assert paths.count("/login.cgi") == 1 and paths[-1] == "/Logout.asp"
    hooks = [
        parse_qs(urlparse(c.url).query)["hook"][0] for c in sent_net.calls if urlparse(c.url).path == "/appGet.cgi"
    ]
    assert hooks == list(ASUS_HOOKS)
    assert not any("passwd" in hook or "psk" in hook or "key" in hook for hook in hooks)


def test_unreachable_router_raises(net):
    net(lambda call: (401, b""))
    with pytest.raises(RouterError, match="login failed"):
        dump_router(FRITZ)


def test_masker_keeps_private_addresses_and_product_names():
    masker = Masker()
    data = masker.data(
        {
            "NewModelName": "FRITZ!Box 7690",
            "HostName": "Annas-iPhone",
            "IPAddress": "192.168.178.20",
            "NewExternalIPv6Address": "2a02:8070:1234::1",
            "link": "fe80::1",
            "time": "12:24:44",
            "macs": ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "11:22:33:44:55:66"],
            "NewUserName": "user@isp",
        }
    )
    assert data["NewModelName"] == "FRITZ!Box 7690"
    assert data["HostName"] == "name-01" and data["NewUserName"] == "name-02"
    assert data["IPAddress"] == "192.168.178.20" and data["link"] == "fe80::1" and data["time"] == "12:24:44"
    assert data["NewExternalIPv6Address"] == "public-ip-1"
    assert data["macs"] == ["AA:BB:CC:00:00:01", "AA:BB:CC:00:00:01", "11:22:33:00:00:02"]


def test_cli_writes_a_dump_file(net, tmp_path, monkeypatch, capsys):
    net(_asus)
    from src.config import AppConfig

    config = AppConfig()
    config.routers = [ASUS]
    monkeypatch.setattr(cli, "load_config", lambda path=None: config)
    assert cli.main(["--dump", "--out", str(tmp_path)]) == 0
    (path,) = tmp_path.glob("router-dump-asus-router-*.json")
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["router"] == {"type": "asuswrt", "label": "ASUS router"} and saved["masked"] is True
    assert "Please look through the file before sharing it." in capsys.readouterr().out
