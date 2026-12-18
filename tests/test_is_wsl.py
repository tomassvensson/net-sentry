"""Tests for the WSL check shared by the Wi-Fi and Bluetooth scanners."""

from unittest.mock import mock_open, patch

import pytest

from src.platform_utils import is_wsl


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    monkeypatch.delenv("WSL_INTEROP", raising=False)


def test_not_wsl_on_other_systems() -> None:
    with patch("platform.system", return_value="Windows"):
        assert is_wsl() is False


@pytest.mark.parametrize("variable", ["WSL_DISTRO_NAME", "WSL_INTEROP"])
def test_environment_variable_means_wsl(monkeypatch: pytest.MonkeyPatch, variable: str) -> None:
    monkeypatch.setenv(variable, "Ubuntu")
    with patch("platform.system", return_value="Linux"):
        assert is_wsl() is True


def test_kernel_release_mentioning_microsoft_means_wsl() -> None:
    with (
        patch("platform.system", return_value="Linux"),
        patch("builtins.open", mock_open(read_data="5.15.90.1-microsoft-standard-WSL2")),
    ):
        assert is_wsl() is True


def test_plain_linux_is_not_wsl() -> None:
    with patch("platform.system", return_value="Linux"), patch("builtins.open", mock_open(read_data="6.8.0-generic")):
        assert is_wsl() is False


def test_unreadable_version_files_mean_not_wsl() -> None:
    with patch("platform.system", return_value="Linux"), patch("builtins.open", side_effect=OSError):
        assert is_wsl() is False
