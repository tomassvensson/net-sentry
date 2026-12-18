"""Tests for src/routers (FRITZ!Box TR-064 and ASUS client lists). No real network access."""

from __future__ import annotations

import base64
import io
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

import pytest

from src.config import AppConfig, RouterConfig
from src.routers import (
    RouterClient,
    RouterError,
    fetch_router_clients,
    is_placeholder_name,
    router_evidence,
)
from src.routers import __main__ as cli
from src.routers import base as routers_base

# ---------------------------------------------------------------------------
# Fake HTTP layer
# ---------------------------------------------------------------------------


@dataclass
class Call:
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None
    handlers: tuple


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = io.BytesIO(body)
        self.headers: dict[str, str] = {}

    def read(self, n: int = -1) -> bytes:
        return self._body.read(n)

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


Responder = Callable[[Call], tuple[int, bytes]]


@dataclass
class FakeNet:
    """Routes requests to ``responder(call) -> (status, body)``; status >= 400 raises HTTPError like urllib."""

    responder: Responder
    calls: list[Call] = field(default_factory=list)

    def build_opener(self, *handlers: urllib.request.BaseHandler) -> FakeNet._Opener:
        return FakeNet._Opener(self, handlers)

    class _Opener:
        def __init__(self, net: FakeNet, handlers: tuple) -> None:
            self.net = net
            self.handlers = handlers

        def open(self, request: urllib.request.Request, timeout: float | None = None) -> _Response:
            headers = {k.lower(): v for k, v in request.header_items()}
            call = Call(request.get_method(), request.full_url, headers, request.data, self.handlers)  # type: ignore[arg-type]
            self.net.calls.append(call)
            status, body = self.net.responder(call)
            if status >= 400:
                raise urllib.error.HTTPError(request.full_url, status, "error", {}, io.BytesIO(body))  # type: ignore[arg-type]
            return _Response(status, body)


@pytest.fixture
def fake_net(monkeypatch: pytest.MonkeyPatch) -> Callable[[Responder], FakeNet]:
    def install(responder: Responder) -> FakeNet:
        net = FakeNet(responder)
        monkeypatch.setattr(routers_base, "build_opener", net.build_opener)
        return net

    return install


def _path(call: Call) -> str:
    return urlparse(call.url).path


# ---------------------------------------------------------------------------
# Sample responses
# ---------------------------------------------------------------------------

FRITZ = RouterConfig(type="fritzbox", url="http://fritz.box:49000/", username="sentry", password="pw")
ASUS = RouterConfig(type="asuswrt", url="https://192.168.50.1:8443", username="admin", password="secret")


def _soap_response(action: str, values: dict[str, str]) -> bytes:
    args = "".join(f"<{k}>{v}</{k}>" for k, v in values.items())
    return (
        '<?xml version="1.0"?>\n<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
        f'<u:{action}Response xmlns:u="urn:dslforum-org:service:Hosts:1">{args}</u:{action}Response>'
        "</s:Body></s:Envelope>"
    ).encode()


def _soap_fault(code: str, description: str) -> bytes:
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>'
        "<faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>"
        '<UPnPError xmlns="urn:dslforum-org:control-1-0">'
        f"<errorCode>{code}</errorCode><errorDescription>{description}</errorDescription>"
        "</UPnPError></detail></s:Fault></s:Body></s:Envelope>"
    ).encode()


FRITZ_HOSTLIST = b"""<?xml version="1.0" encoding="utf-8"?>
<List>
<Item><Index>1</Index><IPAddress>192.168.178.20</IPAddress><MACAddress>DA:A1:19:00:11:22</MACAddress>
<Active>1</Active><HostName>Pixel-8</HostName><InterfaceType>802.11</InterfaceType><X_AVM-DE_Port>0</X_AVM-DE_Port>
<X_AVM-DE_Speed>866</X_AVM-DE_Speed><X_AVM-DE_Guest>0</X_AVM-DE_Guest></Item>
<Item><Index>2</Index><IPAddress>192.168.178.21</IPAddress><MACAddress>00:11:32:AA:BB:CC</MACAddress>
<Active>0</Active><HostName>DS920</HostName><InterfaceType>Ethernet</InterfaceType>
<X_AVM-DE_Speed>1000</X_AVM-DE_Speed><X_AVM-DE_Guest>0</X_AVM-DE_Guest></Item>
<Item><Index>3</Index><IPAddress>192.168.179.5</IPAddress><MACAddress>7E:00:00:00:00:01</MACAddress>
<Active>1</Active><HostName>PC-192-168-179-5</HostName><InterfaceType>802.11</InterfaceType>
<X_AVM-DE_Guest>1</X_AVM-DE_Guest></Item>
<Item><Index>4</Index><IPAddress></IPAddress><MACAddress></MACAddress><Active>0</Active>
<HostName>vpn-user</HostName><InterfaceType></InterfaceType></Item>
</List>"""


def _fritz_responder(*, hostlist_action: bool = True) -> Responder:
    def respond(call: Call) -> tuple[int, bytes]:
        if _path(call) == "/upnp/control/hosts":
            action = call.headers["soapaction"].strip('"').split("#")[1]
            if action == "X_AVM-DE_GetHostListPath":
                if not hostlist_action:
                    return 500, _soap_fault("401", "Invalid Action")
                return 200, _soap_response(action, {"NewX_AVM-DE_HostListPath": "/devicehostlist.lua?sid=abc123"})
            if action == "GetHostNumberOfEntries":
                return 200, _soap_response(action, {"NewHostNumberOfEntries": "2"})
            if action == "GetGenericHostEntry":
                assert call.body is not None
                index = call.body.decode().split("<NewIndex>")[1].split("<")[0]
                entries = [
                    ("192.168.178.30", "aa:bb:cc:00:00:01", "1", "laptop", "Ethernet"),
                    ("192.168.178.31", "AA:BB:CC:00:00:02", "0", "PC-192-168-178-31", "802.11"),
                ]
                ip, mac, active, host, iface = entries[int(index)]
                return 200, _soap_response(
                    action,
                    {
                        "NewIPAddress": ip,
                        "NewAddressSource": "DHCP",
                        "NewLeaseTimeRemaining": "0",
                        "NewMACAddress": mac,
                        "NewInterfaceType": iface,
                        "NewActive": active,
                        "NewHostName": host,
                    },
                )
        if _path(call) == "/devicehostlist.lua":
            return 200, FRITZ_HOSTLIST
        return 404, b""

    return respond


ASUS_CLIENTLIST = {
    "get_clientlist": {
        "maclist": ["F2:1A:00:00:00:01", "04:D9:F5:00:00:02", "3A:00:00:00:00:03", "AC:00:00:00:00:04"],
        "ClientAPILevel": "2",
        "F2:1A:00:00:00:01": {
            "type": "0",
            "name": "Galaxy-S23",
            "nickName": "Anna's phone",
            "ip": "192.168.50.23",
            "mac": "F2:1A:00:00:00:01",
            "vendor": "Samsung",
            "isWL": "2",
            "isGN": "",
            "isOnline": "1",
            "rssi": "-55",
            "amesh_isReClient": "1",
        },
        "04:D9:F5:00:00:02": {
            "name": "desktop-pc",
            "nickName": "",
            "ip": "192.168.50.10",
            "mac": "04:D9:F5:00:00:02",
            "vendor": "ASUSTek",
            "isWL": "0",
            "isOnline": "1",
        },
        "3A:00:00:00:00:03": {
            "name": "3A:00:00:00:00:03",
            "nickName": "",
            "ip": "192.168.101.5",
            "mac": "3A:00:00:00:00:03",
            "vendor": "",
            "isWL": "1",
            "isGN": "1",
            "isOnline": "1",
        },
        "AC:00:00:00:00:04": {"name": "tablet", "mac": "ac-00-00-00-00-04", "isWL": "3", "isOnline": "0"},
        "garbage": "not a client",
    }
}


def _asus_responder(login: dict | None = None, clientlist: object = ASUS_CLIENTLIST) -> Responder:
    def respond(call: Call) -> tuple[int, bytes]:
        path = _path(call)
        if path == "/login.cgi":
            return 200, json.dumps(login if login is not None else {"asus_token": "tok123"}).encode()
        if path == "/appGet.cgi":
            body = clientlist if isinstance(clientlist, bytes) else json.dumps(clientlist).encode()
            return 200, body
        if path == "/Logout.asp":
            return 200, b"<html></html>"
        return 404, b""

    return respond


# ---------------------------------------------------------------------------
# FRITZ!Box
# ---------------------------------------------------------------------------


class TestFritzBox:
    def test_host_list_file(self, fake_net):
        net = fake_net(_fritz_responder())
        clients = {c.mac: c for c in fetch_router_clients(FRITZ)}
        assert set(clients) == {"DA:A1:19:00:11:22", "00:11:32:AA:BB:CC", "7E:00:00:00:00:01"}
        pixel = clients["DA:A1:19:00:11:22"]
        assert pixel == RouterClient(
            mac="DA:A1:19:00:11:22",
            ip="192.168.178.20",
            name="Pixel-8",
            online=True,
            connection="Wi-Fi",
            vendor=None,
            router="FRITZ!Box",
        )
        assert clients["00:11:32:AA:BB:CC"].connection == "LAN"
        assert clients["00:11:32:AA:BB:CC"].online is False
        assert clients["7E:00:00:00:00:01"].connection == "Guest Wi-Fi"
        # SOAP call then the host list file on the same base URL
        assert [_path(c) for c in net.calls] == ["/upnp/control/hosts", "/devicehostlist.lua"]
        assert net.calls[1].url == "http://fritz.box:49000/devicehostlist.lua?sid=abc123"
        soap = net.calls[0]
        assert soap.method == "POST"
        assert soap.headers["soapaction"] == '"urn:dslforum-org:service:Hosts:1#X_AVM-DE_GetHostListPath"'
        assert any(isinstance(h, urllib.request.HTTPDigestAuthHandler) for h in soap.handlers)

    def test_fallback_to_generic_host_entry(self, fake_net):
        net = fake_net(_fritz_responder(hostlist_action=False))
        clients = fetch_router_clients(FRITZ)
        assert [(c.mac, c.name, c.online, c.connection) for c in clients] == [
            ("AA:BB:CC:00:00:01", "laptop", True, "LAN"),
            ("AA:BB:CC:00:00:02", "PC-192-168-178-31", False, "Wi-Fi"),
        ]
        actions = [c.headers.get("soapaction", "").split("#")[-1].strip('"') for c in net.calls]
        assert actions == [
            "X_AVM-DE_GetHostListPath",
            "GetHostNumberOfEntries",
            "GetGenericHostEntry",
            "GetGenericHostEntry",
        ]

    def test_http_401_explains_app_access(self, fake_net):
        fake_net(lambda call: (401, b""))
        with pytest.raises(RouterError) as excinfo:
            fetch_router_clients(FRITZ)
        message = str(excinfo.value)
        assert "login failed" in message
        assert "Allow access for applications" in message
        assert "FRITZ!Box settings" in message
        assert "pw" not in message.replace("permission", "")

    def test_action_not_authorized(self, fake_net):
        fake_net(lambda call: (500, _soap_fault("606", "Action not authorized")))
        with pytest.raises(RouterError, match=r"606.*Allow access for applications"):
            fetch_router_clients(FRITZ)

    def test_unreachable(self, fake_net):
        def refuse(call: Call) -> tuple[int, bytes]:
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

        fake_net(refuse)
        with pytest.raises(RouterError, match=r"cannot reach http://fritz.box:49000"):
            fetch_router_clients(FRITZ)

    def test_timeout(self, fake_net):
        def slow(call: Call) -> tuple[int, bytes]:
            raise TimeoutError

        fake_net(slow)
        with pytest.raises(RouterError, match="no answer"):
            fetch_router_clients(FRITZ)

    def test_non_xml_response(self, fake_net):
        fake_net(lambda call: (200, b"<html><body>FRITZ!Box login"))
        with pytest.raises(RouterError, match="non-XML"):
            fetch_router_clients(FRITZ)

    def test_oversized_response(self, fake_net, monkeypatch):
        monkeypatch.setattr(routers_base, "MAX_RESPONSE_BYTES", 100)
        fake_net(lambda call: (200, b"<x>" + b"a" * 200 + b"</x>"))
        with pytest.raises(RouterError, match="larger than"):
            fetch_router_clients(FRITZ)


# ---------------------------------------------------------------------------
# ASUS
# ---------------------------------------------------------------------------


class TestAsuswrt:
    def test_client_list(self, fake_net):
        fake_net(_asus_responder())
        clients = {c.mac: c for c in fetch_router_clients(ASUS)}
        assert clients["F2:1A:00:00:00:01"] == RouterClient(
            mac="F2:1A:00:00:00:01",
            ip="192.168.50.23",
            name="Anna's phone",  # nickname beats the reported hostname
            online=True,
            connection="Wi-Fi 5 GHz",
            vendor="Samsung",
            router="ASUS router",
        )
        assert clients["04:D9:F5:00:00:02"].name == "desktop-pc"
        assert clients["04:D9:F5:00:00:02"].connection == "LAN"
        assert clients["3A:00:00:00:00:03"].connection == "Guest Wi-Fi"
        assert clients["3A:00:00:00:00:03"].vendor is None
        tablet = clients["AC:00:00:00:00:04"]
        assert (tablet.online, tablet.connection, tablet.ip) == (False, "Wi-Fi 5 GHz-2/6 GHz", None)
        assert len(clients) == 4

    def test_login_request_and_session_cookie(self, fake_net):
        net = fake_net(_asus_responder())
        fetch_router_clients(ASUS)
        assert [_path(c) for c in net.calls] == ["/login.cgi", "/appGet.cgi", "/Logout.asp"]
        login, clientlist, logout = net.calls
        assert login.method == "POST"
        form = parse_qs((login.body or b"").decode())
        assert base64.b64decode(form["login_authorization"][0]) == b"admin:secret"
        assert login.headers["user-agent"] == "asusrouter-Android-DUTUtil-1.0.0.245"
        assert "cookie" not in login.headers
        assert parse_qs(urlparse(clientlist.url).query)["hook"] == ["get_clientlist()"]
        for call in (clientlist, logout):
            assert call.headers["cookie"] == "asus_token=tok123"
            assert call.headers["user-agent"] == "asusrouter-Android-DUTUtil-1.0.0.245"
            assert call.headers["referer"] == "https://192.168.50.1:8443/"

    def test_password_from_env(self, fake_net, monkeypatch):
        monkeypatch.setenv("ASUS_PW", "from-env")
        net = fake_net(_asus_responder())
        router = RouterConfig(type="asuswrt", url="http://router.asus.com", username="admin", password_env="ASUS_PW")
        fetch_router_clients(router)
        form = parse_qs((net.calls[0].body or b"").decode())
        assert base64.b64decode(form["login_authorization"][0]) == b"admin:from-env"

    def test_wrong_password(self, fake_net):
        net = fake_net(_asus_responder(login={"error_status": "3"}))
        with pytest.raises(RouterError, match=r"login failed.*wrong username or password") as excinfo:
            fetch_router_clients(ASUS)
        assert "secret" not in str(excinfo.value)
        assert [_path(c) for c in net.calls] == ["/login.cgi"]

    def test_locked_out(self, fake_net):
        fake_net(_asus_responder(login={"error_status": "7", "remaining_lock_time": "60"}))
        with pytest.raises(RouterError, match="too many failed logins"):
            fetch_router_clients(ASUS)

    def test_logout_even_when_client_list_is_bad(self, fake_net):
        net = fake_net(_asus_responder(clientlist=b"<html>session expired</html>"))
        with pytest.raises(RouterError, match="not JSON"):
            fetch_router_clients(ASUS)
        assert _path(net.calls[-1]) == "/Logout.asp"

    def test_missing_clientlist_key(self, fake_net):
        net = fake_net(_asus_responder(clientlist={"other": {}}))
        with pytest.raises(RouterError, match="get_clientlist"):
            fetch_router_clients(ASUS)
        assert _path(net.calls[-1]) == "/Logout.asp"

    def test_logout_failure_is_ignored(self, fake_net):
        responder = _asus_responder()

        def respond(call: Call) -> tuple[int, bytes]:
            if _path(call) == "/Logout.asp":
                return 500, b""
            return responder(call)

        fake_net(respond)
        assert len(fetch_router_clients(ASUS)) == 4

    def test_tls_error_hint(self, fake_net):
        import ssl

        def bad_tls(call: Call) -> tuple[int, bytes]:
            raise urllib.error.URLError(ssl.SSLCertVerificationError("self-signed certificate"))

        fake_net(bad_tls)
        with pytest.raises(RouterError, match="verify_tls"):
            fetch_router_clients(ASUS)


# ---------------------------------------------------------------------------
# Shared behaviour
# ---------------------------------------------------------------------------


class TestShared:
    def test_unsupported_type(self):
        with pytest.raises(RouterError, match="unsupported router type"):
            fetch_router_clients(RouterConfig(type="openwrt", url="http://192.168.1.1"))

    def test_rejects_non_http_url(self, fake_net):
        net = fake_net(_asus_responder())
        with pytest.raises(RouterError, match="http"):
            fetch_router_clients(RouterConfig(type="asuswrt", url="file:///etc/passwd"))
        assert net.calls == []

    def test_ssl_context_follows_verify_tls(self, monkeypatch):
        seen: list = []

        def capture(*handlers):
            seen.extend(handlers)
            raise RuntimeError("stop")

        monkeypatch.setattr(routers_base, "build_opener", capture)
        for verify in (False, True):
            seen.clear()
            router = RouterConfig(type="asuswrt", url="https://r", verify_tls=verify)
            with pytest.raises(RuntimeError):
                routers_base.http_request(router, "https://r/x")
            https = next(h for h in seen if isinstance(h, urllib.request.HTTPSHandler))
            assert https._context.check_hostname is verify  # type: ignore[attr-defined]

    def test_custom_label(self):
        assert RouterConfig(type="fritzbox", url="http://x", name="Office box").label == "Office box"

    @pytest.mark.parametrize(
        "name",
        [
            None,
            "",
            "  ",
            "*",
            "unknown",
            "PC-192-168-178-20",
            "pc-10-0-0-1",
            "PC-fd00-0-0-0-1c2b-3d4e-5f60-7a8b",
            "192.168.178.20",
            "fe80::1",
            "DA:A1:19:00:11:22",
            "da-a1-19-00-11-22",
        ],
    )
    def test_placeholder_names(self, name):
        assert is_placeholder_name(name)

    @pytest.mark.parametrize("name", ["Pixel-8", "Anna's phone", "PC-Office", "desktop-pc", "iPhone", "DS920"])
    def test_real_names(self, name):
        assert not is_placeholder_name(name)

    def test_evidence(self):
        client = RouterClient(
            "DA:A1:19:00:11:22", "192.168.178.20", "Pixel-8", True, "Wi-Fi 5 GHz", "Google", "FRITZ!Box"
        )
        evidence = router_evidence(client)
        assert evidence.source == "router"
        assert evidence.name == "Pixel-8"
        assert evidence.vendor == "Google"
        assert evidence.detail == "FRITZ!Box: Wi-Fi 5 GHz, online"
        assert evidence.os is None and evidence.category is None

    def test_evidence_skips_placeholder_name(self):
        client = RouterClient("7E:00:00:00:00:01", "192.168.178.5", "PC-192-168-178-5", False, None, None, "Box")
        evidence = router_evidence(client)
        assert evidence.name is None
        assert evidence.detail == "Box: offline"

    def test_evidence_skips_ip_dashed_name(self):
        client = RouterClient("7E:00:00:00:00:01", "10.1.2.3", "10-1-2-3", True, "LAN", None, "Box")
        assert router_evidence(client).name is None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class TestCli:
    def _config(self, monkeypatch, routers):
        config = AppConfig()
        config.routers = routers
        monkeypatch.setattr(cli, "load_config", lambda path: config)

    def test_prints_clients(self, fake_net, monkeypatch, capsys):
        self._config(monkeypatch, [ASUS])
        fake_net(_asus_responder())
        assert cli.main(["--config", "x.yaml"]) == 0
        out = capsys.readouterr().out
        assert "== ASUS router (asuswrt)" in out
        assert ASUS.url not in out
        assert "4 clients, 3 online" in out
        assert "Anna's phone" in out
        assert "3A:00:00:00:00:03 (ignored)" in out
        assert out.index("Anna's phone") < out.index("tablet")  # online first

    def test_failure_exit_code(self, fake_net, monkeypatch, capsys):
        self._config(monkeypatch, [FRITZ, ASUS])
        responders = {"fritz.box:49000": lambda call: (401, b""), "192.168.50.1:8443": _asus_responder()}
        fake_net(lambda call: responders[urlparse(call.url).netloc](call))
        assert cli.main([]) == 1
        captured = capsys.readouterr()
        assert "ERROR: FRITZ!Box: login failed" in captured.err
        assert "4 clients" in captured.out  # the other router is still shown

    def test_no_routers(self, monkeypatch, capsys):
        self._config(monkeypatch, [])
        assert cli.main([]) == 1
        assert "No routers configured" in capsys.readouterr().err

    def test_missing_env_password_warns(self, fake_net, monkeypatch, capsys):
        monkeypatch.delenv("NO_SUCH_PW", raising=False)
        router = RouterConfig(type="asuswrt", url="http://r", username="admin", password_env="NO_SUCH_PW")
        self._config(monkeypatch, [router])
        fake_net(_asus_responder(login={"error_status": "3"}))
        assert cli.main([]) == 1
        err = capsys.readouterr().err
        assert "credential is missing" in err
        assert "NO_SUCH_PW" not in err
