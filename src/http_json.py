"""POST a JSON document to an http(s) URL; shared by the webhook alert and the notification channels."""

import json
import urllib.request
from typing import Any
from urllib.parse import urlparse

_ALLOWED_SCHEMES = ("http", "https")


def url_scheme(url: str) -> str:
    """The lower-case scheme of *url* (empty when it has none)."""
    return urlparse(url).scheme.lower()


def is_http_url(url: str) -> bool:
    """True when *url* uses http or https, the only schemes that may be posted to (no file:, ftp: ...)."""
    return url_scheme(url) in _ALLOWED_SCHEMES


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None, timeout: float = 10) -> int:
    """POST *payload* as JSON and return the HTTP status code.

    Raises:
        ValueError: *url* is not http or https.
        OSError: the request failed (urllib.error.URLError and HTTPError are OSError subclasses).
    """
    if not is_http_url(url):
        raise ValueError("only http and https URLs are allowed")
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 - scheme checked above
        return int(response.status)
