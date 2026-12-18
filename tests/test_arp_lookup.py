"""Tests for the shared ARP / neighbour-cache MAC lookup."""

from unittest.mock import MagicMock, patch

import pytest

from src.arp_lookup import arp_lookup_mac, find_mac, run_neighbour_command
from src.snmp_scanner import _resolve_mac_from_ip


class TestFindMac:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("  192.168.1.10  aa-bb-cc-dd-ee-ff  dynamic", "aa-bb-cc-dd-ee-ff"),
            ("192.168.1.10 dev eth0 lladdr AA:BB:CC:DD:EE:FF REACHABLE", "AA:BB:CC:DD:EE:FF"),
            ("first 11:22:33:44:55:66 then aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"),
            ("no address here", None),
            ("aa:bb:cc:dd:ee", None),
            ("", None),
        ],
    )
    def test_finds_first_mac_as_written(self, text: str, expected: str | None) -> None:
        assert find_mac(text) == expected


class TestRunNeighbourCommand:
    @patch("subprocess.run")
    def test_captures_text_and_does_not_raise_on_exit_code(self, mock_run: MagicMock) -> None:
        run_neighbour_command(["arp", "-a"], timeout=7)
        _, kwargs = mock_run.call_args
        assert mock_run.call_args.args[0] == ["arp", "-a"]
        assert kwargs["capture_output"] is True
        assert kwargs["text"] is True
        assert kwargs["errors"] == "replace"
        assert kwargs["check"] is False
        assert kwargs["timeout"] == 7


class TestArpLookupMac:
    @patch("subprocess.run")
    def test_found_mac_is_normalized(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout="  192.168.1.10  aa-bb-cc-dd-ee-ff  dynamic")
        assert arp_lookup_mac("192.168.1.10") == "AA:BB:CC:DD:EE:FF"
        assert mock_run.call_args.args[0] == ["arp", "-a", "192.168.1.10"]
        assert mock_run.call_args.kwargs["timeout"] == 5

    @patch("subprocess.run")
    def test_nonzero_exit_gives_empty_string(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=1, stdout="aa-bb-cc-dd-ee-ff")
        assert arp_lookup_mac("192.168.1.10") == ""

    @patch("subprocess.run")
    def test_no_mac_in_output_gives_empty_string(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout="No ARP Entries Found.")
        assert arp_lookup_mac("192.168.1.10") == ""

    @pytest.mark.parametrize("error", [OSError("command not found"), Exception("fail")])
    def test_command_failure_gives_empty_string(self, error: Exception) -> None:
        with patch("subprocess.run", side_effect=error):
            assert arp_lookup_mac("192.168.1.10") == ""


class TestSnmpResolveMac:
    """SNMP keeps its own command and its lower-case output, but shares the parsing."""

    @patch("src.snmp_scanner.platform.system", return_value="Linux")
    @patch("subprocess.run")
    def test_linux_uses_ip_neigh_and_lower_cases(self, mock_run: MagicMock, _system: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=1, stdout="10.0.0.5 dev eth0 lladdr AA:BB:CC:DD:EE:FF STALE")
        assert _resolve_mac_from_ip("10.0.0.5") == "aa:bb:cc:dd:ee:ff"
        assert mock_run.call_args.args[0] == ["ip", "neigh", "show", "10.0.0.5"]
        assert mock_run.call_args.kwargs["timeout"] == 3

    @patch("src.snmp_scanner.platform.system", return_value="Windows")
    @patch("subprocess.run")
    def test_windows_uses_arp_and_converts_hyphens(self, mock_run: MagicMock, _system: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout="  10.0.0.5  AA-BB-CC-DD-EE-FF  dynamic")
        assert _resolve_mac_from_ip("10.0.0.5") == "aa:bb:cc:dd:ee:ff"
        assert mock_run.call_args.args[0] == ["arp", "-a", "10.0.0.5"]

    @patch("subprocess.run")
    def test_nothing_found_or_failure_gives_none(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout="")
        assert _resolve_mac_from_ip("10.0.0.5") is None
        mock_run.side_effect = OSError("no such command")
        assert _resolve_mac_from_ip("10.0.0.5") is None
