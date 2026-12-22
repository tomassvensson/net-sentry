"""Keep a single passive capture open across database writes and active scan cycles."""

import contextlib
import logging
import platform
import threading
import time
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from src.config import AppConfig
from src.monitor_scanner import (
    MonitorCapture,
    MonitorModeDevice,
    _ChannelHopper,
    _interface_problem,
    _process_dot11_packet,
    live_radio,
)
from src.radio_diagnostics import CaptureDiagnostics
from src.scan_health import report_failure

logger = logging.getLogger(__name__)
storage_lock = threading.Lock()
current: ContextVar["RadioWorker | None"] = ContextVar("radio_worker", default=None)


class StoredDevices(list[MonitorModeDevice]):
    """Already saved. Forward to scanner health and alert evaluation only."""


class Window:
    def __init__(self, interface: str) -> None:
        self.lock = threading.Lock()
        self.interface = interface
        self.reset()

    def reset(self) -> None:
        self.start = datetime.now(UTC)
        self.devices: dict[str, MonitorModeDevice] = {}
        self.diagnostics = CaptureDiagnostics(self.interface, self.start)

    def packet(self, packet: Any) -> None:
        with self.lock:
            try:
                self.diagnostics.observe(packet)
                _process_dot11_packet(packet, self.devices, self.start)
            except Exception:
                logger.debug("Skipping malformed wireless frame", exc_info=True)

    def take(self, failed: bool = False) -> MonitorCapture:
        with self.lock:
            row = self.diagnostics.finish(failed)
            devices = self.devices
            self.reset()
        return MonitorCapture(list(devices.values()), row)


class RadioWorker:
    def __init__(self, config: AppConfig, save: Callable[[MonitorCapture], None]) -> None:
        self.settings = config.monitor_mode
        self.save = save
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.pending: dict[str, MonitorModeDevice] = {}

    def drain(self) -> StoredDevices:
        with self.lock:
            result = StoredDevices(self.pending.values())
            self.pending.clear()
        if error := live_radio.get("error"):
            report_failure(error)
        return result

    def publish(self, capture: MonitorCapture) -> None:
        self.save(capture)
        with self.lock:
            self.pending.update((device.mac_address, device) for device in capture)

    def run(self) -> None:
        while not self.stop.is_set():
            live_radio.clear()
            try:
                self.listen()
            except Exception as exc:
                logger.exception("Continuous Wi-Fi capture interrupted")
                live_radio.clear()
                live_radio["error"] = str(exc)[:180] or "Capture interrupted"
                self.stop.wait(10)
        live_radio.clear()

    def listen(self) -> None:
        from scapy.all import AsyncSniffer

        settings = self.settings
        interface = settings.interface
        if reason := _interface_problem(interface):
            raise RuntimeError(reason)
        ready = threading.Event()
        window = Window(interface)
        sniffer = AsyncSniffer(
            iface=interface,
            store=False,
            prn=window.packet,
            started_callback=ready.set,
            monitor=True if platform.system() == "Windows" else None,
        )
        hopper = (
            _ChannelHopper(interface, settings.hop_interval_seconds)
            if settings.channel_hop
            else contextlib.nullcontext()
        )
        sniffer.start()
        try:
            if not ready.wait(10):
                raise RuntimeError("The capture adapter did not start")
            with window.lock:
                window.reset()
            live_radio["started"] = window.start
            with hopper:
                self.rotate(window, sniffer)
        finally:
            if sniffer.running and ready.is_set():
                sniffer.stop()
            if ready.is_set():
                self.publish(window.take(failed=not self.stop.is_set()))

    def rotate(self, window: Window, sniffer: Any) -> None:
        seconds = max(1, self.settings.capture_duration_seconds)
        deadline = time.monotonic() + seconds
        while not self.stop.wait(min(1, max(0, deadline - time.monotonic()))):
            if not sniffer.running:
                raise RuntimeError("Wireless capture stopped unexpectedly")
            if time.monotonic() >= deadline:
                capture = window.take()
                deadline = time.monotonic() + seconds
                self.publish(capture)


@contextlib.contextmanager
def watch_radio(config: AppConfig, save: Callable[[MonitorCapture], None]) -> Iterator[None]:
    if not config.scan.monitor_mode_enabled:
        yield
        return
    worker = RadioWorker(config, save)
    thread = threading.Thread(target=worker.run, daemon=True, name="continuous-wifi")
    token = current.set(worker)
    thread.start()
    try:
        yield
    finally:
        current.reset(token)
        worker.stop.set()
        thread.join(timeout=15)
