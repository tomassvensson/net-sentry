"""Tests for the shared JSON POST helper."""

import json
import urllib.error
from unittest.mock import MagicMock, patch

import pytest

from src.http_json import is_http_url, post_json, url_scheme


def _response(status: int = 200) -> MagicMock:
    response = MagicMock()
    response.status = status
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("http://example.com/hook", True),
        ("HTTPS://example.com/hook", True),
        ("file:///etc/passwd", False),
        ("ftp://example.com/x", False),
        ("example.com/hook", False),
        ("", False),
    ],
)
def test_is_http_url(url: str, allowed: bool) -> None:
    assert is_http_url(url) is allowed


def test_url_scheme_is_lower_case() -> None:
    assert url_scheme("HTTPS://example.com") == "https"
    assert url_scheme("no-scheme") == ""


def test_rejects_other_schemes_without_a_request() -> None:
    with patch("urllib.request.urlopen") as urlopen, pytest.raises(ValueError, match="only http and https"):
        post_json("file:///etc/passwd", {"a": 1})
    urlopen.assert_not_called()


def test_posts_json_and_returns_the_status() -> None:
    with patch("urllib.request.urlopen", return_value=_response(204)) as urlopen:
        status = post_json("https://hooks.example.com/x", {"text": "héllo", "n": 1})
    assert status == 204
    request = urlopen.call_args.args[0]
    assert request.full_url == "https://hooks.example.com/x"
    assert request.get_method() == "POST"
    assert json.loads(request.data.decode("utf-8")) == {"text": "héllo", "n": 1}
    assert request.get_header("Content-type") == "application/json"


def test_merges_headers_and_lets_them_override_the_content_type() -> None:
    with patch("urllib.request.urlopen", return_value=_response()) as urlopen:
        post_json("http://example.com", {}, {"Title": "Hi", "Content-Type": "text/plain"})
    request = urlopen.call_args.args[0]
    assert request.get_header("Title") == "Hi"
    assert request.get_header("Content-type") == "text/plain"


def test_default_timeout_is_ten_seconds_and_can_be_changed() -> None:
    with patch("urllib.request.urlopen", return_value=_response()) as urlopen:
        post_json("http://example.com", {})
        post_json("http://example.com", {}, timeout=3)
    assert urlopen.call_args_list[0].kwargs["timeout"] == 10
    assert urlopen.call_args_list[1].kwargs["timeout"] == 3


def test_network_errors_propagate() -> None:
    with (
        patch("urllib.request.urlopen", side_effect=urllib.error.URLError("refused")),
        pytest.raises(urllib.error.URLError, match="refused"),
    ):
        post_json("http://example.com", {})
