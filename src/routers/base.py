"""Shared types and HTTP plumbing for router client-list integrations.

Each supported router type has a module (``fritzbox``, ``asuswrt``) with a
``fetch_clients(router) -> list[RouterClient]`` function built on :func:`http_request`.
Only the standard library is used.
"""

from __future__ import annotations

import logging
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlparse

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from src.config import RouterConfig

logger = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # A client list is a few hundred kB at most.


@dataclass(frozen=True)
class RouterClient:
    """One entry of a router's client list."""

    mac: str  # normalized, "AA:BB:CC:DD:EE:FF"
    ip: str | None
    name: str | None  # user-assigned nickname if set, else the hostname the router reports
    online: bool
    connection: str | None  # e.g. "LAN", "Wi-Fi 5 GHz", "Guest Wi-Fi"
    vendor: str | None
    router: str  # RouterConfig.label


class RouterError(Exception):
    """A router could not be queried; the message tells the user what to fix."""


@dataclass(frozen=True)
class HttpResponse:
    """Status, body and headers of a completed request."""

    status: int
    body: bytes
    headers: Mapping[str, str]

    def text(self) -> str:
        """The body decoded as UTF-8 (invalid bytes replaced)."""
        return self.body.decode("utf-8", errors="replace")


def base_url(router: RouterConfig) -> str:
    """The configured URL without a trailing slash, after checking it is http(s) with a host."""
    url = router.url.strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise RouterError(f"{router.label}: url must be an http:// or https:// URL with a host name, got {url!r}")
    return url


def build_opener(*handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
    """Indirection so tests can replace the network layer."""
    return urllib.request.build_opener(*handlers)


def _ssl_context(router: RouterConfig) -> ssl.SSLContext:
    if router.verify_tls:
        return ssl.create_default_context()
    # Home routers serve self-signed certificates; the user opted out of verification for this router only.
    context = ssl._create_unverified_context()  # nosec B323 - verify_tls: false is an explicit per-router setting
    return context


def http_request(
    router: RouterConfig,
    url: str,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    handlers: Iterable[urllib.request.BaseHandler] = (),
    auth_hint: str = "",
    allow_error_status: Iterable[int] = (),
) -> HttpResponse:
    """Send one request to the router and return the response.

    Args:
        router: The router's settings (timeout, TLS verification, label for messages).
        url: Absolute http(s) URL.
        data: Request body; makes the request a POST.
        headers: Extra request headers.
        handlers: Extra urllib handlers, e.g. digest authentication.
        auth_hint: Appended to the error message on HTTP 401/403.
        allow_error_status: HTTP error codes returned as a response instead of raising (e.g. 500 for SOAP faults).

    Raises:
        RouterError: Unreachable, timed out, TLS failure, HTTP error or an oversized response.
    """
    if urlparse(url).scheme.lower() not in ("http", "https"):
        raise RouterError(f"{router.label}: refusing non-http(s) URL")
    request = urllib.request.Request(url, data=data, headers=dict(headers or {}))
    opener = build_opener(urllib.request.HTTPSHandler(context=_ssl_context(router)), *handlers)
    allowed = set(allow_error_status)
    try:
        # Scheme checked above; the host comes from the user's own config.
        with opener.open(request, timeout=router.timeout_seconds) as resp:  # nosec B310
            body = resp.read(MAX_RESPONSE_BYTES + 1)
            status = getattr(resp, "status", 200) or 200
            resp_headers = dict(resp.headers.items()) if getattr(resp, "headers", None) is not None else {}
    except urllib.error.HTTPError as exc:
        if exc.code in allowed:
            body = exc.read(MAX_RESPONSE_BYTES + 1) if exc.fp is not None else b""
            return HttpResponse(exc.code, body, dict(exc.headers.items()) if exc.headers else {})
        if exc.code in (401, 403):
            message = f"{router.label}: login failed (HTTP {exc.code})."
            raise RouterError(f"{message} {auth_hint}".strip()) from None
        raise RouterError(f"{router.label}: unexpected HTTP {exc.code} from {_path(url)}") from None
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLError):
            raise RouterError(
                f"{router.label}: TLS error ({reason}). Use the router's http:// URL, or set verify_tls: false "
                "for a self-signed certificate."
            ) from None
        raise RouterError(f"{router.label}: cannot reach {_origin(url)} ({reason}). Check the url setting.") from None
    except TimeoutError:
        raise RouterError(
            f"{router.label}: no answer from {_origin(url)} within {router.timeout_seconds:g} s"
        ) from None
    except OSError as exc:
        raise RouterError(f"{router.label}: connection to {_origin(url)} failed ({exc})") from None
    if len(body) > MAX_RESPONSE_BYTES:
        raise RouterError(f"{router.label}: response from {_path(url)} is larger than {MAX_RESPONSE_BYTES} bytes")
    return HttpResponse(status, body, resp_headers)


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _path(url: str) -> str:
    """The URL path without the query string, which may hold a session id."""
    return urlparse(url).path or "/"
