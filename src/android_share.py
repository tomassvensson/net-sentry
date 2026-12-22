"""APK downloads and opt-in updates on the local network."""

import asyncio
import hashlib
import secrets
import socket
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import segno
from aiohttp import web

APK = Path("android/NetSentry.apk")
MIME = "application/vnd.android.package-archive"
PORT = 8785
TTL = 1800
# The RFC 1918 private ranges are fixed by the standard.
_PRIVATE = tuple(IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))  # NOSONAR


def lan_address() -> str:
    """Ask the routing table for the preferred source address without sending packets."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))
        address = IPv4Address(probe.getsockname()[0])
    if not any(address in net for net in _PRIVATE):
        raise OSError("No private IPv4 interface")
    return str(address)


def update_flag() -> Path:
    return APK.with_name("updates.enabled")


def checksum() -> str:
    with APK.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class ApkShare:
    """Share one listener between temporary QR downloads and opt-in updates."""

    def __init__(self) -> None:
        self.runner: web.AppRunner | None = None
        self.timer: asyncio.TimerHandle | None = None
        self.lock = asyncio.Lock()
        self.host = ""
        self.updates = False
        self.token = ""
        self.deadline = 0.0

    async def close(self) -> None:
        async with self.lock:
            self.updates = False
            await self._stop()

    async def stop_qr(self, expected: str | None = None) -> None:
        async with self.lock:
            if expected is None or expected == self.token:
                await self._stop()

    async def _stop(self) -> None:
        if self.timer:
            self.timer.cancel()
            self.timer = None
        self.token = ""
        if self.runner and not self.updates:
            await self.runner.cleanup()
            self.runner = None

    async def set_updates(self, enabled: bool) -> None:
        async with self.lock:
            if enabled:
                await self._listen()
                try:
                    await asyncio.to_thread(update_flag().touch)
                except OSError:
                    if not self.token:
                        await self._stop()
                    raise
            else:
                await asyncio.to_thread(update_flag().unlink, missing_ok=True)
            self.updates = enabled
            if not enabled and not self.token:
                await self._stop()

    async def _download(self, request: web.Request) -> web.StreamResponse:
        token = request.match_info.get("token")
        if token is None:
            if not self.updates:
                raise web.HTTPNotFound
        elif token != self.token or asyncio.get_running_loop().time() >= self.deadline:
            raise web.HTTPNotFound
        if not await asyncio.to_thread(APK.is_file):
            raise web.HTTPGone
        return web.FileResponse(
            APK,
            headers={
                "Content-Type": MIME,
                "Content-Disposition": 'attachment; filename="NetSentry.apk"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    async def _digest(self, request: web.Request) -> web.Response:
        if not self.updates or not await asyncio.to_thread(APK.is_file):
            raise web.HTTPNotFound
        return web.Response(text=await asyncio.to_thread(checksum), headers={"Cache-Control": "no-store"})

    async def _listen(self) -> None:
        if not await asyncio.to_thread(APK.is_file):
            raise FileNotFoundError
        if self.runner:
            return
        self.host = lan_address()
        app = web.Application()
        app.router.add_get("/updates/sha256", self._digest)
        app.router.add_get("/updates/NetSentry.apk", self._download)
        app.router.add_get("/{token}/NetSentry.apk", self._download)
        runner = web.AppRunner(app, access_log=None, shutdown_timeout=2)
        await runner.setup()
        try:
            await web.TCPSite(runner, self.host, PORT).start()
        except BaseException:
            await runner.cleanup()
            raise
        self.runner = runner

    async def start(self) -> dict[str, str]:
        async with self.lock:
            await self._listen()
            if self.timer:
                self.timer.cancel()
            self.token = secrets.token_urlsafe(24)
            # Plain HTTP on the LAN: a phone would reject a self-signed certificate. The token expires.
            url = f"http://{self.host}:{PORT}/{self.token}/NetSentry.apk"  # NOSONAR
            qr = segno.make_qr(url, error="m").png_data_uri(scale=8)
            loop = asyncio.get_running_loop()
            self.deadline = loop.time() + TTL
            token = self.token
            self.timer = loop.call_at(self.deadline, lambda: loop.create_task(self.stop_qr(token)))
            return {"url": url, "qr": qr}


share = ApkShare()
