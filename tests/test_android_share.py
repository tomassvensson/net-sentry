"""Exercise the isolated download listener using loopback and synthetic packages."""

import asyncio
import socket

import aiohttp
from fastapi.testclient import TestClient

from src import android_share


def test_dashboard_download(tmp_path, monkeypatch):
    from src.api import app

    apk = tmp_path / "NetSentry.apk"
    monkeypatch.setattr(android_share, "APK", apk)
    client = TestClient(app)
    assert client.get("/android/NetSentry.apk").status_code == 404
    apk.write_bytes(b"synthetic build")
    assert "Create QR code" in client.get("/android").text
    assert client.get("/android/NetSentry.apk").content == apk.read_bytes()
    assert client.post("/api/v1/android-share").status_code == 403
    response = client.post("/api/v1/android-share", headers={"X-CSRFToken": client.cookies["csrftoken"]})
    assert response.status_code == 403  # Remote clients cannot start a listener.


def test_private_download(tmp_path, monkeypatch):
    apk = tmp_path / "NetSentry.apk"
    apk.write_bytes(b"first")
    monkeypatch.setattr(android_share, "APK", apk)
    monkeypatch.setattr(android_share, "lan_address", lambda: "127.0.0.1")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        monkeypatch.setattr(android_share, "PORT", sock.getsockname()[1])

    async def exercise():
        share = android_share.ApkShare()
        try:
            async with aiohttp.ClientSession() as client:
                first = await share.start()
                assert first["qr"].startswith("data:image/png;base64,")
                async with client.get(first["url"]) as response:
                    assert response.content_type == android_share.MIME
                    assert await response.read() == b"first"
                second = await share.start()
                for url in (first["url"], f"http://127.0.0.1:{android_share.PORT}/"):
                    async with client.get(url) as response:
                        assert response.status == 404
                apk.write_bytes(b"updated")
                async with client.get(second["url"]) as response:
                    assert await response.read() == b"updated"
                feed = f"http://127.0.0.1:{android_share.PORT}/updates"
                async with client.get(feed + "/sha256") as response:
                    assert response.status == 404
                await share.set_updates(True)
                assert android_share.update_flag().is_file()
                await share.stop_qr()
                async with client.get(second["url"]) as response:
                    assert response.status == 404
                async with client.get(feed + "/sha256") as response:
                    assert await response.text() == android_share.checksum()
                async with client.get(feed + "/NetSentry.apk") as response:
                    assert await response.read() == b"updated"
                await share.set_updates(False)
                assert not android_share.update_flag().exists()
                assert share.runner is None
        finally:
            await share.close()
        assert share.runner is None

    asyncio.run(exercise())
