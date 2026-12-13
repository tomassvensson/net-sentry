"""Tests for behaviour that differs on Windows and on machines with several network adapters."""

import ast
import pathlib
import socket
from unittest.mock import MagicMock, patch

import pytest

from src.ipv6_scanner import _parse_windows_output
from src.mdns_scanner import _query_service_type
from src.network_discovery import _parse_arp_output, _process_windows_route_line
from src.platform_utils import configure_output_streams, multicast_interface_addresses
from src.ssdp_scanner import scan_ssdp_devices
from src.wifi_scanner import _parse_netsh_output

GERMAN_NETSH = """
Schnittstellenname : WLAN
Es sind 1 Netzwerke sichtbar.

SSID 1 : M\u00fcller WLAN
    Netzwerktyp             : Infrastruktur
    Authentifizierung       : WPA2-Personal
    Verschl\u00fcsselung        : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 80%
         Funktyp            : 802.11ac
         Kanal              : 36
"""


def test_all_text_subprocess_calls_tolerate_undecodable_bytes() -> None:
    """Windows tools write in the console code page; strict decoding would abort the scanner."""
    for path in pathlib.Path("src").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and any(
                keyword.arg == "text" and getattr(keyword.value, "value", None) is True for keyword in node.keywords
            ):
                names = {keyword.arg for keyword in node.keywords}
                assert {"encoding", "errors"} <= names, f"{path}:{node.lineno}"


class TestGermanWindows:
    def test_netsh_wifi(self) -> None:
        network = _parse_netsh_output(GERMAN_NETSH)[0]
        assert (network.ssid, network.authentication, network.encryption) == (
            "M\u00fcller WLAN",
            "WPA2-Personal",
            "CCMP",
        )
        assert (network.signal_percent, network.radio_type, network.channel) == (80, "802.11ac", 36)

    def test_arp_table(self) -> None:
        output = """
Schnittstelle: 192.168.0.23 --- 0xb
  Internetadresse       Physische Adresse     Typ
  192.168.0.49          ec-be-5f-fc-db-75     dynamisch
"""
        device = _parse_arp_output(output)[0]
        assert (device.ip_address, device.interface) == ("192.168.0.49", "192.168.0.23")

    def test_ipv6_neighbours(self) -> None:
        output = """
Schnittstelle 11: WLAN

Internetadresse       Physische Adresse     Typ
--------------------  --------------------  -----------
fe80::1               aa-bb-cc-dd-ee-ff     Erreichbar
"""
        neighbor = _parse_windows_output(output)[0]
        assert neighbor.interface == "WLAN"

    def test_route_table(self) -> None:
        subnets: set[str] = set()
        in_section = _process_windows_route_line("IPv4-Routentabelle", False, subnets)
        _process_windows_route_line(
            "192.168.0.0    255.255.255.0   Auf Verbindung  192.168.0.23  291", in_section, subnets
        )
        assert subnets == {"192.168.0.0/24"}


def test_output_errors_do_not_raise() -> None:
    stream = MagicMock()
    with patch("sys.stdout", stream), patch("sys.stderr", stream):
        configure_output_streams()
    stream.reconfigure.assert_called_with(errors="replace")


class TestMulticastInterfaces:
    def test_excludes_loopback_and_link_local_and_duplicates(self) -> None:
        results = [
            (None, None, None, None, (address, 0)) for address in ("127.0.0.1", "169.254.1.1", "10.0.0.5", "10.0.0.5")
        ]
        with patch("src.platform_utils.socket.getaddrinfo", return_value=results):
            assert multicast_interface_addresses() == ["10.0.0.5"]

    def test_lookup_failure_means_no_known_interfaces(self) -> None:
        with patch("src.platform_utils.socket.getaddrinfo", side_effect=socket.gaierror):
            assert multicast_interface_addresses() == []

    def test_ssdp_finds_a_device_that_only_answers_on_the_second_interface(self) -> None:
        """Replicates a VPN taking the default multicast route: the LAN adapter gets the replies."""
        vpn, lan = MagicMock(), MagicMock()
        vpn.recvfrom.side_effect = TimeoutError
        reply = b"HTTP/1.1 200 OK\r\nSERVER: TV\r\nST: upnp:rootdevice\r\nUSN: uuid:1\r\n\r\n"
        lan.recvfrom.side_effect = [(reply, ("192.168.0.49", 1900)), TimeoutError]
        with (
            patch("src.ssdp_scanner.multicast_interface_addresses", return_value=["10.8.0.6", "192.168.0.23"]),
            patch("src.ssdp_scanner.open_multicast_socket", side_effect=[vpn, lan]),
            patch("src.ssdp_scanner._arp_lookup_mac", return_value=""),
        ):
            devices = scan_ssdp_devices(timeout=0.01)
        assert [device.ip_address for device in devices] == ["192.168.0.49"]
        vpn.sendto.assert_called_once()
        lan.sendto.assert_called_once()
        vpn.close.assert_called_once()
        lan.close.assert_called_once()

    def test_mdns_one_failed_interface_does_not_stop_the_others(self) -> None:
        broken, working = MagicMock(), MagicMock()
        broken.sendto.side_effect = OSError
        working.recvfrom.return_value = (b"reply", ("192.168.0.5", 5353))
        with patch("select.select", side_effect=[([working], [], []), ([], [], [])]) as select_call:
            responses = _query_service_type([broken, working], "_http._tcp.local.", 0.01)
        assert responses == [b"reply"]
        assert select_call.call_args_list[0].args[0] == [working]


@pytest.mark.skipif(not hasattr(socket, "IP_MULTICAST_IF"), reason="needs IP_MULTICAST_IF")
def test_real_multicast_socket_can_send_through_loopback() -> None:
    from src.platform_utils import open_multicast_socket

    sock = open_multicast_socket("127.0.0.1", ttl=1)
    assert sock is not None
    sock.close()
