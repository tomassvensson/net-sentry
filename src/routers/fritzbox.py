"""AVM FRITZ!Box client list via TR-064 (SOAP over HTTP with digest authentication).

Uses the ``Hosts:1`` service: ``X_AVM-DE_GetHostListPath`` returns the path of an XML file with all hosts
(one request for the whole list); older firmware falls back to ``GetGenericHostEntry`` per index.

TR-064 must be enabled on the box: Home Network > Network > Network Settings >
"Allow access for applications". Typical URLs: ``http://fritz.box:49000`` or ``https://fritz.box:49443``.
"""

from __future__ import annotations

import logging
import re
import urllib.request
import xml.etree.ElementTree as ET  # nosec B405 - see _parse_xml
from html import escape
from typing import TYPE_CHECKING

from src.oui_lookup import normalize_mac
from src.routers.base import RouterClient, RouterError, base_url, http_request

if TYPE_CHECKING:
    from collections.abc import Iterable

    from src.config import RouterConfig

logger = logging.getLogger(__name__)

SERVICE = "urn:dslforum-org:service:Hosts:1"
CONTROL_URL = "/upnp/control/hosts"
MAX_HOSTS = 2000

AUTH_HINT = (
    'On the FRITZ!Box enable "Allow access for applications" (Home Network > Network > Network Settings), '
    'and use a FRITZ!Box user (System > FRITZ!Box Users) with the "FRITZ!Box settings" permission; '
    "check username and password."
)

_INTERFACES = {"ethernet": "LAN", "802.11": "Wi-Fi", "homeplug": "Powerline"}


class _SoapFaultError(Exception):
    def __init__(self, code: str, description: str) -> None:
        super().__init__(f"UPnP error {code}: {description}")
        self.code = code
        self.description = description


def fetch_clients(router: RouterConfig) -> list[RouterClient]:
    """All hosts the FRITZ!Box knows (online and recently seen).

    Raises:
        RouterError: Unreachable, login refused, or an unexpected response.
    """
    base = base_url(router)
    try:
        path = _soap(router, base, "X_AVM-DE_GetHostListPath").get("NewX_AVM-DE_HostListPath", "")
        if not path.startswith("/") or path.startswith("//"):
            raise _SoapFaultError("-", "no host list path in response")
    except _SoapFaultError as exc:
        if exc.code == "606":  # action not authorized
            raise RouterError(f"{router.label}: {exc}. {AUTH_HINT}") from None
        logger.info("%s: host list file unavailable (%s); reading hosts one by one", router.label, exc)
        return _fetch_one_by_one(router, base)
    try:
        # The path carries a session id, so no authentication is needed for this request.
        items = _parse_xml(router, http_request(router, base + path).body)
    except RouterError as exc:
        logger.info("%s: host list file unreadable (%s); reading hosts one by one", router.label, exc)
        return _fetch_one_by_one(router, base)
    return _clients_from_items(router, items.iter("Item"))


def _fetch_one_by_one(router: RouterConfig, base: str) -> list[RouterClient]:
    try:
        count_text = _soap(router, base, "GetHostNumberOfEntries").get("NewHostNumberOfEntries", "")
        count = min(int(count_text), MAX_HOSTS)
    except _SoapFaultError as exc:
        raise RouterError(f"{router.label}: {exc}. {AUTH_HINT}") from None
    except ValueError:
        raise RouterError(f"{router.label}: unexpected response to GetHostNumberOfEntries") from None
    entries = []
    for index in range(count):
        try:
            values = _soap(router, base, "GetGenericHostEntry", {"NewIndex": str(index)})
        except _SoapFaultError as exc:
            logger.debug("%s: host %d skipped (%s)", router.label, index, exc)
            continue
        entries.append({key.removeprefix("New"): value for key, value in values.items()})
    return _clients_from_dicts(router, entries)


class _SingleTryDigestAuth(urllib.request.HTTPDigestAuthHandler):
    """urllib sends a rejected password six times; the box counts each as a failed login and blocks the user."""

    def retry_http_digest_auth(self, req, auth):  # type: ignore[no-untyped-def]
        """Answer the challenge once, and again only if just the nonce was out of date."""
        if req.has_header(self.auth_header) and not re.search(r'stale="?true', auth, re.IGNORECASE):
            return None
        return super().retry_http_digest_auth(req, auth)


def _auth_handlers(router: RouterConfig, base: str) -> list[urllib.request.BaseHandler]:
    manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
    manager.add_password(None, base, router.username, router.resolved_password())
    return [_SingleTryDigestAuth(manager)]


def _soap(
    router: RouterConfig,
    base: str,
    action: str,
    arguments: dict[str, str] | None = None,
    *,
    service: str = SERVICE,
    control_url: str = CONTROL_URL,
) -> dict[str, str]:
    """Call a TR-064 action (default: of the Hosts:1 service); returns the response arguments by element name."""
    args = "".join(f"<{name}>{escape(value)}</{name}>" for name, value in (arguments or {}).items())
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        f'<s:Body><u:{action} xmlns:u="{service}">{args}</u:{action}></s:Body></s:Envelope>'
    ).encode()
    response = http_request(
        router,
        base + control_url,
        data=body,
        headers={"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{service}#{action}"'},
        handlers=_auth_handlers(router, base),
        auth_hint=AUTH_HINT,
        allow_error_status=(500,),
    )
    root = _parse_xml(router, response.body)
    fault = _find(root, "UPnPError")
    if fault is not None or response.status >= 400:
        code = _text(_find(fault, "errorCode")) if fault is not None else str(response.status)
        description = _text(_find(fault, "errorDescription")) if fault is not None else "SOAP fault"
        raise _SoapFaultError(code or "?", description or "SOAP fault")
    result = _find(root, f"{action}Response")
    if result is None:
        raise RouterError(f"{router.label}: unexpected response to TR-064 action {action}")
    return {_local(child.tag): (child.text or "").strip() for child in result}


def _parse_xml(router: RouterConfig, body: bytes) -> ET.Element:
    try:
        # Python 3.13's bundled expat limits entity expansion and ElementTree never fetches external
        # entities, so parsing the router's XML is safe without defusedxml.
        return ET.fromstring(body)  # nosec B314
    except ET.ParseError:
        raise RouterError(f"{router.label}: unexpected (non-XML) response; is the url the TR-064 port?") from None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find(root: ET.Element | None, name: str) -> ET.Element | None:
    if root is None:
        return None
    for element in root.iter():
        if _local(element.tag) == name:
            return element
    return None


def _text(element: ET.Element | None) -> str:
    return (element.text or "").strip() if element is not None else ""


def _clients_from_items(router: RouterConfig, items: Iterable[ET.Element]) -> list[RouterClient]:
    entries = []
    for item in items:
        entries.append({_local(child.tag): (child.text or "").strip() for child in item})
        if len(entries) >= MAX_HOSTS:
            break
    return _clients_from_dicts(router, entries)


def _clients_from_dicts(router: RouterConfig, entries: list[dict[str, str]]) -> list[RouterClient]:
    clients: dict[str, RouterClient] = {}
    for entry in entries:
        try:
            mac = normalize_mac(entry.get("MACAddress", ""))
        except ValueError:
            continue  # e.g. VPN or IPv6-only entries without a MAC
        guest = entry.get("X_AVM-DE_Guest") == "1"
        connection = _INTERFACES.get(entry.get("InterfaceType", "").lower())
        if guest:
            connection = "Guest Wi-Fi" if connection in (None, "Wi-Fi") else f"Guest {connection}"
        online = entry.get("Active") == "1"
        client = RouterClient(
            mac=mac,
            ip=entry.get("IPAddress") or None,
            name=entry.get("HostName") or None,  # the name shown (and editable) in the FRITZ!Box UI
            online=online,
            connection=connection,
            vendor=None,
            router=router.label,
        )
        if mac not in clients or (online and not clients[mac].online):
            clients[mac] = client
    return list(clients.values())
