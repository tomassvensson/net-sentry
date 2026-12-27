"""Local IPv4 adapter inventory. Windows uses a persistent interface GUID, not a DHCP lease."""

import ipaddress
import json
import logging
import subprocess
import sys
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

_WINDOWS = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
foreach($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()){
 if($nic.OperationalStatus -ne 'Up' -or $nic.NetworkInterfaceType -eq 'Loopback'){continue}
 $props=$nic.GetIPProperties()
 foreach($ip in $props.UnicastAddresses){
  if($ip.Address.AddressFamily -ne 'InterNetwork'){continue}
  [pscustomobject]@{name=$nic.Name;description=$nic.Description;id=$nic.Id;address=$ip.Address.ToString()
   mask=$ip.IPv4Mask.ToString();mac=$nic.GetPhysicalAddress().ToString();speed=[long]($nic.Speed/1000000)
   gateways=@($props.GatewayAddresses | ForEach-Object {$_.Address.ToString()})} | ConvertTo-Json -Compress
 }
}
"""


def windows_adapter(row: dict[str, Any]) -> dict[str, Any]:
    subnet = ipaddress.IPv4Network(f"{row['address']}/{row['mask']}", strict=False)
    ident = row["id"].strip("{}").lower()
    row["scope"] = f"{ident}-{subnet}"
    row["mac"] = ":".join(row["mac"][i : i + 2] for i in range(0, len(row["mac"]), 2))
    row["gateways"] = [ip for ip in row["gateways"] if ":" not in ip and ipaddress.IPv4Address(ip) in subnet]
    return row


def _linux() -> list[dict[str, Any]]:
    items = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show", "up"], timeout=4))
    result: list[dict[str, Any]] = []
    for item in items:
        name = item["ifname"]
        if name == "lo" or "/" in name or name in (".", ".."):
            continue
        try:
            speed = int((Path("/sys/class/net") / name / "speed").read_text())
        except (ValueError, OSError):
            speed = 0
        result.extend(
            {
                "name": name,
                "description": "",
                "scope": name,
                "address": ip["local"],
                "mac": item.get("address", ""),
                "speed": speed,
            }
            for ip in item["addr_info"]
        )
    return result


@lru_cache(maxsize=1)
def _inventory(minute: int) -> list[dict[str, Any]]:
    try:
        if sys.platform == "win32":
            data = subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS],
                timeout=8,
                encoding="utf-8-sig",
            )
            return [windows_adapter(json.loads(line)) for line in data.splitlines() if line.strip()]
        return _linux() if sys.platform.startswith("linux") else []
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        logging.getLogger(__name__).debug("Adapter inventory unavailable", exc_info=True)
        return []


def adapters() -> list[dict[str, Any]]:
    return _inventory(int(time.monotonic() // 60))
