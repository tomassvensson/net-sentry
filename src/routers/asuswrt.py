"""ASUS routers (Asuswrt, Asuswrt-Merlin, ZenWiFi / AiMesh) client list via the web API.

Logs in with ``/login.cgi`` (token in the ``asus_token`` cookie), reads ``appGet.cgi?hook=get_clientlist()``
and logs out again. ASUS firmware allows one administrator session at a time, so each query can end a web UI
session that is open in a browser; see docs/routers.md.
"""

from __future__ import annotations

import base64
import json
import logging
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from src.oui_lookup import normalize_mac
from src.routers.base import RouterClient, RouterError, base_url, http_request

if TYPE_CHECKING:
    from src.config import RouterConfig

logger = logging.getLogger(__name__)

# The firmware only answers API requests (JSON login) from its own apps' user agent.
USER_AGENT = "asusrouter-Android-DUTUtil-1.0.0.245"
CLIENTLIST_HOOK = "get_clientlist()"

AUTH_HINT = "Check username and password (the router's administrator login, as used for its web interface)."

# isWL: which radio a client is connected to. "3" is the second 5 GHz radio on tri-band models
# (ZenWiFi AX/XT8) and 6 GHz on Wi-Fi 6E/7 models; the API does not say which.
_RADIOS = {"0": "LAN", "1": "Wi-Fi 2.4 GHz", "2": "Wi-Fi 5 GHz", "3": "Wi-Fi 5 GHz-2/6 GHz", "4": "Wi-Fi 6 GHz"}
_LOGIN_ERRORS = {
    "3": "wrong username or password",
    "7": "too many failed logins; the router blocks logins for a few minutes",
    "8": "too many failed logins; the router blocks logins for a few minutes",
    "10": "the router asks for a CAPTCHA; log in once in the web interface, then try again",
}


def fetch_clients(router: RouterConfig) -> list[RouterClient]:
    """The router's client list (all AiMesh nodes included).

    Raises:
        RouterError: Unreachable, login refused, or an unexpected response.
    """
    base = base_url(router)
    token = _login(router, base)
    try:
        response = http_request(
            router,
            f"{base}/appGet.cgi?{urlencode({'hook': CLIENTLIST_HOOK})}",
            headers=_headers(base, token),
            auth_hint=AUTH_HINT,
        )
        data = _json(router, response.body, "client list")
    finally:
        _logout(router, base, token)
    clientlist = data.get("get_clientlist") if isinstance(data, dict) else None
    if not isinstance(clientlist, dict):
        raise RouterError(f"{router.label}: unexpected client list response (no get_clientlist)")
    return _parse_clientlist(router, clientlist)


def _headers(base: str, token: str | None = None) -> dict[str, str]:
    headers = {"User-Agent": USER_AGENT, "Referer": base + "/"}
    if token:
        headers["Cookie"] = f"asus_token={token}"
    return headers


def _login(router: RouterConfig, base: str) -> str:
    credentials = f"{router.username}:{router.resolved_password()}".encode()
    body = urlencode({"login_authorization": base64.b64encode(credentials).decode("ascii")}).encode()
    response = http_request(
        router,
        base + "/login.cgi",
        data=body,
        headers={**_headers(base), "Content-Type": "application/x-www-form-urlencoded"},
        auth_hint=AUTH_HINT,
    )
    data = _json(router, response.body, "login")
    token = data.get("asus_token") if isinstance(data, dict) else None
    if isinstance(token, str) and token:
        return token
    status = str(data.get("error_status", "")) if isinstance(data, dict) else ""
    reason = _LOGIN_ERRORS.get(status, f"error_status {status}" if status else "no token in the response")
    hint = f" {AUTH_HINT}" if status in ("", "3") else ""
    raise RouterError(f"{router.label}: login failed ({reason}).{hint}")


def _logout(router: RouterConfig, base: str, token: str) -> None:
    """End the session so the administrator can log in from a browser again; failures are only logged."""
    try:
        http_request(router, base + "/Logout.asp", headers=_headers(base, token))
    except RouterError as exc:
        logger.debug("%s: logout failed: %s", router.label, exc)


def _json(router: RouterConfig, body: bytes, what: str) -> Any:
    try:
        return json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        raise RouterError(
            f"{router.label}: unexpected {what} response (not JSON); is this an ASUS router running Asuswrt?"
        ) from None


def _str(value: object) -> str:
    return value.strip() if isinstance(value, str) else "" if value is None else str(value).strip()


def _parse_clientlist(router: RouterConfig, clientlist: dict[str, Any]) -> list[RouterClient]:
    clients: dict[str, RouterClient] = {}
    for key, entry in clientlist.items():
        if not isinstance(entry, dict):
            continue  # "maclist", "ClientAPILevel", ...
        try:
            mac = normalize_mac(_str(entry.get("mac")) or key)
        except ValueError:
            continue
        guest = _str(entry.get("isGN")) not in ("", "0") or _str(entry.get("isGuest")) not in ("", "0")
        radio = _str(entry.get("isWL"))
        connection = _RADIOS.get(radio)
        if guest:
            connection = "Guest LAN" if radio == "0" else "Guest Wi-Fi"
        online = _str(entry.get("isOnline")) == "1" if "isOnline" in entry else True
        clients[mac] = RouterClient(
            mac=mac,
            ip=_str(entry.get("ip")) or None,
            name=_str(entry.get("nickName")) or _str(entry.get("name")) or None,
            online=online,
            connection=connection,
            vendor=_str(entry.get("vendor")) or None,
            router=router.label,
        )
    return list(clients.values())
