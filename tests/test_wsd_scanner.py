"""Tests for the WS-Discovery scanner (no real network)."""

from __future__ import annotations

import io
import urllib.error
from dataclasses import replace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from src import wsd_scanner
from src.categorizer import CATEGORY_CAMERA, CATEGORY_COMPUTER, CATEGORY_PRINTER
from src.wsd_scanner import (
    WsdDevice,
    build_get,
    build_probe,
    discover_wsd_evidence,
    fetch_metadata,
    parse_metadata,
    parse_probe_matches,
    scan_wsd,
    wsd_evidence,
)

# --------------------------------------------------------------------------- sample messages

WINDOWS_PROBE_MATCH = b"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
  xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
  xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07">
<soap:Header>
  <wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
  <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
  <wsa:MessageID>urn:uuid:5a6b1d2c-0000-4000-8000-000000000001</wsa:MessageID>
  <wsa:RelatesTo>urn:uuid:11111111-2222-3333-4444-555555555555</wsa:RelatesTo>
  <wsd:AppSequence InstanceId="12" SequenceId="urn:uuid:aa" MessageNumber="3"/>
</soap:Header>
<soap:Body>
  <wsd:ProbeMatches>
    <wsd:ProbeMatch>
      <wsa:EndpointReference>
        <wsa:Address>urn:uuid:0e3b5c4a-7d0f-4a37-9a4e-1c2b3d4e5f60</wsa:Address>
      </wsa:EndpointReference>
      <wsd:Types>wsdp:Device pub:Computer</wsd:Types>
      <wsd:XAddrs>http://192.168.1.23:5357/0e3b5c4a-7d0f-4a37-9a4e-1c2b3d4e5f60/ http://[fe80::1%2512]:5357/0e3b5c4a/</wsd:XAddrs>
      <wsd:MetadataVersion>2</wsd:MetadataVersion>
    </wsd:ProbeMatch>
  </wsd:ProbeMatches>
</soap:Body>
</soap:Envelope>"""

WINDOWS_METADATA = b"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
  xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:wsx="http://schemas.xmlsoap.org/ws/2004/09/mex"
  xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
  xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07">
<soap:Header>
  <wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
  <wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse</wsa:Action>
  <wsa:MessageID>urn:uuid:b2</wsa:MessageID>
  <wsa:RelatesTo>urn:uuid:b1</wsa:RelatesTo>
</soap:Header>
<soap:Body>
  <wsx:Metadata>
    <wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
      <wsdp:ThisDevice>
        <wsdp:FriendlyName xml:lang="en">Microsoft Publication Service Device Host</wsdp:FriendlyName>
        <wsdp:FirmwareVersion>1.0</wsdp:FirmwareVersion>
        <wsdp:SerialNumber>20050718</wsdp:SerialNumber>
      </wsdp:ThisDevice>
    </wsx:MetadataSection>
    <wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
      <wsdp:ThisModel>
        <wsdp:Manufacturer xml:lang="en">Microsoft Corporation</wsdp:Manufacturer>
        <wsdp:ManufacturerUrl>http://www.microsoft.com/</wsdp:ManufacturerUrl>
        <wsdp:ModelName xml:lang="en">Microsoft Publication Service</wsdp:ModelName>
        <wsdp:ModelNumber>1</wsdp:ModelNumber>
      </wsdp:ThisModel>
    </wsx:MetadataSection>
    <wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
      <wsdp:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
        <wsdp:Host>
          <wsa:EndpointReference><wsa:Address>urn:uuid:0e3b5c4a</wsa:Address></wsa:EndpointReference>
          <wsdp:Types>pub:Computer</wsdp:Types>
          <wsdp:ServiceId>urn:uuid:0e3b5c4a</wsdp:ServiceId>
          <pub:Computer>DESKTOP-K3LP9QX/Workgroup:WORKGROUP</pub:Computer>
        </wsdp:Host>
      </wsdp:Relationship>
    </wsx:MetadataSection>
  </wsx:Metadata>
</soap:Body>
</soap:Envelope>"""

PRINTER_PROBE_MATCH = b"""<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsadis="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
 xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print"
 xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
<SOAP-ENV:Header>
 <wsadis:MessageID>urn:uuid:c1</wsadis:MessageID>
 <wsadis:RelatesTo>urn:uuid:11111111-2222-3333-4444-555555555555</wsadis:RelatesTo>
 <wsadis:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsadis:To>
 <wsadis:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsadis:Action>
</SOAP-ENV:Header>
<SOAP-ENV:Body>
 <wsd:ProbeMatches>
  <wsd:ProbeMatch>
   <wsadis:EndpointReference>
    <wsadis:Address>urn:uuid:e3248000-80ce-11db-8000-30055c8ee0a1</wsadis:Address>
   </wsadis:EndpointReference>
   <wsd:Types>wsdp:Device wscn:ScanDeviceType wprt:PrintDeviceType</wsd:Types>
   <wsd:XAddrs>http://192.168.1.40:80/WebServices/Device</wsd:XAddrs>
   <wsd:MetadataVersion>1</wsd:MetadataVersion>
  </wsd:ProbeMatch>
 </wsd:ProbeMatches>
</SOAP-ENV:Body>
</SOAP-ENV:Envelope>"""

PRINTER_METADATA = b"""<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex"
 xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof">
<SOAP-ENV:Body>
 <mex:Metadata>
  <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
   <wsdp:ThisModel>
    <wsdp:Manufacturer>Brother</wsdp:Manufacturer>
    <wsdp:ManufacturerUrl>http://www.brother.com</wsdp:ManufacturerUrl>
    <wsdp:ModelName>Brother MFC-L2710DW series</wsdp:ModelName>
    <wsdp:ModelNumber>MFC-L2710DW</wsdp:ModelNumber>
    <wsdp:PresentationUrl>http://192.168.1.40/</wsdp:PresentationUrl>
   </wsdp:ThisModel>
  </mex:MetadataSection>
  <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
   <wsdp:ThisDevice>
    <wsdp:FriendlyName xml:lang="de"></wsdp:FriendlyName>
    <wsdp:FriendlyName>Brother MFC-L2710DW Office</wsdp:FriendlyName>
    <wsdp:FirmwareVersion>ZC</wsdp:FirmwareVersion>
   </wsdp:ThisDevice>
  </mex:MetadataSection>
  <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
   <wsdp:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
    <wsdp:Hosted>
     <wsa:EndpointReference><wsa:Address>http://192.168.1.40:80/WebServices/PrinterService</wsa:Address></wsa:EndpointReference>
     <wsdp:Types>wprt:PrinterServiceType</wsdp:Types>
     <wsdp:ServiceId>uri:printer</wsdp:ServiceId>
    </wsdp:Hosted>
   </wsdp:Relationship>
  </mex:MetadataSection>
 </mex:Metadata>
</SOAP-ENV:Body>
</SOAP-ENV:Envelope>"""

CAMERA_PROBE_MATCH = b"""<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl"
 xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
<env:Header>
 <wsa:MessageID>uuid:cam-1</wsa:MessageID>
 <wsa:RelatesTo>urn:uuid:11111111-2222-3333-4444-555555555555</wsa:RelatesTo>
 <wsa:To env:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>
 <wsa:Action env:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
</env:Header>
<env:Body>
 <d:ProbeMatches>
  <d:ProbeMatch>
   <wsa:EndpointReference><wsa:Address>urn:uuid:4c4c-camera-0001</wsa:Address></wsa:EndpointReference>
   <d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
   <d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/Profile/Streaming
    onvif://www.onvif.org/hardware/DS-2CD2043G2-I onvif://www.onvif.org/name/HIKVISION%20Front%20Door
    onvif://www.onvif.org/location/city/hangzhou</d:Scopes>
   <d:XAddrs>http://192.168.1.64/onvif/device_service</d:XAddrs>
   <d:MetadataVersion>10</d:MetadataVersion>
  </d:ProbeMatch>
 </d:ProbeMatches>
</env:Body>
</env:Envelope>"""

WSDD_METADATA = b"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
 xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07">
<soap:Body><wsx:Metadata xmlns:wsx="http://schemas.xmlsoap.org/ws/2004/09/mex">
 <wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
  <wsdp:ThisDevice><wsdp:FriendlyName>WSD Device diskstation</wsdp:FriendlyName></wsdp:ThisDevice>
 </wsx:MetadataSection>
 <wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
  <wsdp:ThisModel><wsdp:Manufacturer>wsdd</wsdp:Manufacturer><wsdp:ModelName>wsdd</wsdp:ModelName></wsdp:ThisModel>
 </wsx:MetadataSection>
 <wsx:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
  <wsdp:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
   <wsdp:Host><wsdp:Types>pub:Computer</wsdp:Types><pub:Computer>DISKSTATION/Workgroup:WORKGROUP</pub:Computer></wsdp:Host>
  </wsdp:Relationship>
 </wsx:MetadataSection>
</wsx:Metadata></soap:Body></soap:Envelope>"""

WIN_IP = "192.168.1.23"
PRINTER_IP = "192.168.1.40"
CAMERA_IP = "192.168.1.64"


# --------------------------------------------------------------------------- probe building / parsing


class TestBuildProbe:
    def test_untyped_probe(self) -> None:
        data = build_probe("urn:uuid:abc")
        text = data.decode()
        assert "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe<" in text
        assert "urn:schemas-xmlsoap-org:ws:2005:04:discovery" in text
        assert "<wsa:MessageID>urn:uuid:abc</wsa:MessageID>" in text
        assert "<wsd:Types>" not in text
        assert "http://www.w3.org/2003/05/soap-envelope" in text

    def test_typed_probe_and_escaping(self) -> None:
        text = build_probe("urn:uuid:<x>", "dn:NetworkVideoTransmitter").decode()
        assert "<wsd:Types>dn:NetworkVideoTransmitter</wsd:Types>" in text
        assert "&lt;x&gt;" in text
        assert 'xmlns:dn="http://www.onvif.org/ver10/network/wsdl"' in text

    def test_probe_is_well_formed(self) -> None:
        # Our own parser must accept it (no DOCTYPE, valid XML) and find nothing to match.
        assert parse_probe_matches(build_probe("urn:uuid:1", "dn:NetworkVideoTransmitter"), "1.2.3.4") == []

    def test_get_message(self) -> None:
        text = build_get("urn:uuid:dev", "urn:uuid:msg").decode()
        assert "<wsa:To>urn:uuid:dev</wsa:To>" in text
        assert "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get<" in text


class TestParseProbeMatches:
    def test_windows(self) -> None:
        [dev] = parse_probe_matches(WINDOWS_PROBE_MATCH, WIN_IP)
        assert dev.ip == WIN_IP
        assert dev.endpoint == "urn:uuid:0e3b5c4a-7d0f-4a37-9a4e-1c2b3d4e5f60"
        assert dev.types == ("Device", "Computer")
        assert dev.xaddrs[0] == "http://192.168.1.23:5357/0e3b5c4a-7d0f-4a37-9a4e-1c2b3d4e5f60/"
        assert len(dev.xaddrs) == 2

    def test_printer_uppercase_prefixes(self) -> None:
        [dev] = parse_probe_matches(PRINTER_PROBE_MATCH, PRINTER_IP)
        assert dev.types == ("Device", "ScanDeviceType", "PrintDeviceType")
        assert dev.xaddrs == ("http://192.168.1.40:80/WebServices/Device",)

    def test_camera_scopes(self) -> None:
        [dev] = parse_probe_matches(CAMERA_PROBE_MATCH, CAMERA_IP)
        assert dev.types == ("NetworkVideoTransmitter", "Device")
        assert "onvif://www.onvif.org/hardware/DS-2CD2043G2-I" in dev.scopes

    def test_no_namespaces_and_multiple_matches(self) -> None:
        data = b"""<Envelope><Body><ProbeMatches>
            <ProbeMatch><EndpointReference><Address>urn:uuid:a</Address></EndpointReference>
              <Types>Computer</Types></ProbeMatch>
            <ProbeMatch><EndpointReference><Address>urn:uuid:b</Address></EndpointReference></ProbeMatch>
            <ProbeMatch><Types>Device</Types></ProbeMatch>
        </ProbeMatches></Body></Envelope>"""
        devices = parse_probe_matches(data, "10.0.0.5")
        assert [d.endpoint for d in devices] == ["urn:uuid:a", "urn:uuid:b"]
        assert devices[0].types == ("Computer",)
        assert devices[1].types == ()
        assert devices[1].xaddrs == ()

    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"not xml",
            b"<Envelope><Body>",
            b"\xff\xfe\x00garbage",
            b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'aaaa'>]><x>&a;</x>",
            b'<!DOCTYPE x SYSTEM "file:///etc/passwd"><x/>',
            b"<Envelope><Body><Hello/></Body></Envelope>",
        ],
    )
    def test_malformed_or_unrelated(self, data: bytes) -> None:
        assert parse_probe_matches(data, "10.0.0.5") == []


# --------------------------------------------------------------------------- metadata


class TestParseMetadata:
    def test_windows(self) -> None:
        [dev] = parse_probe_matches(WINDOWS_PROBE_MATCH, WIN_IP)
        dev = parse_metadata(WINDOWS_METADATA, dev)
        assert dev.computer_name == "DESKTOP-K3LP9QX"
        assert dev.manufacturer == "Microsoft Corporation"
        assert dev.friendly_name == "Microsoft Publication Service Device Host"
        assert dev.model_number == "1"

    def test_printer_skips_empty_localized_name_and_adds_hosted_types(self) -> None:
        [dev] = parse_probe_matches(PRINTER_PROBE_MATCH, PRINTER_IP)
        dev = parse_metadata(PRINTER_METADATA, dev)
        assert dev.manufacturer == "Brother"
        assert dev.model_name == "Brother MFC-L2710DW series"
        assert dev.model_number == "MFC-L2710DW"
        assert dev.friendly_name == "Brother MFC-L2710DW Office"
        assert "PrinterServiceType" in dev.types
        assert dev.computer_name is None

    def test_malformed_keeps_device(self) -> None:
        dev = WsdDevice(ip="1.2.3.4", endpoint="urn:uuid:x", friendly_name="kept")
        assert parse_metadata(b"<broken", dev) == dev
        assert parse_metadata(b"<Envelope><Body/></Envelope>", dev) == dev

    def test_long_and_control_characters_trimmed(self) -> None:
        data = (
            b"<E><ThisDevice><FriendlyName>  A\tB" + b"x" * 500 + b"</FriendlyName></ThisDevice>"
            b"<Computer>  </Computer></E>"
        )
        dev = parse_metadata(data, WsdDevice(ip="1.2.3.4", endpoint="e"))
        assert dev.friendly_name is not None
        assert dev.friendly_name.startswith("ABx")
        assert len(dev.friendly_name) == 200
        assert dev.computer_name is None


def _response(body: bytes) -> MagicMock:
    resp = MagicMock()
    resp.read.side_effect = io.BytesIO(body).read
    resp.__enter__.return_value = resp
    return resp


class TestFetchMetadata:
    def test_fetches_from_own_ip(self) -> None:
        [dev] = parse_probe_matches(PRINTER_PROBE_MATCH, PRINTER_IP)
        with patch.object(wsd_scanner._OPENER, "open", return_value=_response(PRINTER_METADATA)) as opener:
            result = fetch_metadata(dev, timeout=1.0)
        assert result.manufacturer == "Brother"
        request = opener.call_args.args[0]
        assert request.full_url == "http://192.168.1.40:80/WebServices/Device"
        assert request.get_method() == "POST"
        assert request.get_header("Content-type").startswith("application/soap+xml")
        assert b"urn:uuid:e3248000-80ce-11db-8000-30055c8ee0a1" in request.data
        assert opener.call_args.kwargs["timeout"] == 1.0

    def test_ssrf_guard_ignores_foreign_hosts_and_schemes(self) -> None:
        dev = WsdDevice(
            ip="192.168.1.50",
            endpoint="urn:uuid:x",
            xaddrs=(
                "http://169.254.169.254/latest/meta-data/",
                "http://192.168.1.51:5357/x",
                "file:///etc/passwd",
                "ftp://192.168.1.50/x",
                "http://192.168.1.50.evil.example/x",
                "http://192.168.1.50:notaport/x",
                "https://192.168.1.50:443/ok",
            ),
        )
        with patch.object(wsd_scanner._OPENER, "open", return_value=_response(PRINTER_METADATA)) as opener:
            fetch_metadata(dev)
        urls = [c.args[0].full_url for c in opener.call_args_list]
        assert urls == ["https://192.168.1.50:443/ok"]

    def test_no_allowed_xaddr_means_no_request(self) -> None:
        dev = WsdDevice(ip="192.168.1.50", endpoint="urn:uuid:x", xaddrs=("http://10.9.9.9/",))
        with patch.object(wsd_scanner._OPENER, "open") as opener:
            assert fetch_metadata(dev) == dev
        opener.assert_not_called()

    def test_tries_next_xaddr_after_failure(self) -> None:
        dev = WsdDevice(
            ip=PRINTER_IP, endpoint="urn:uuid:p", xaddrs=("http://192.168.1.40:1/a", "http://192.168.1.40:2/b")
        )
        with patch.object(
            wsd_scanner._OPENER,
            "open",
            side_effect=[urllib.error.URLError("refused"), _response(PRINTER_METADATA)],
        ):
            assert fetch_metadata(dev).model_number == "MFC-L2710DW"

    @pytest.mark.parametrize("error", [TimeoutError(), OSError("reset"), ValueError("bad url"), RuntimeError("x")])
    def test_failures_leave_fields_none(self, error: Exception) -> None:
        [dev] = parse_probe_matches(PRINTER_PROBE_MATCH, PRINTER_IP)
        with patch.object(wsd_scanner._OPENER, "open", side_effect=error):
            assert fetch_metadata(dev) == dev

    def test_oversized_response_ignored(self) -> None:
        [dev] = parse_probe_matches(PRINTER_PROBE_MATCH, PRINTER_IP)
        huge = PRINTER_METADATA + b" " * (wsd_scanner._MAX_METADATA_BYTES + 10)
        with patch.object(wsd_scanner._OPENER, "open", return_value=_response(huge)):
            assert fetch_metadata(dev) == dev

    def test_redirects_are_not_followed(self) -> None:
        handler = wsd_scanner._NoRedirect()
        assert handler.redirect_request(MagicMock(), None, 302, "Found", {}, "http://evil/") is None


# --------------------------------------------------------------------------- evidence


class TestEvidence:
    def test_windows_pc(self) -> None:
        [dev] = parse_probe_matches(WINDOWS_PROBE_MATCH, WIN_IP)
        ev = wsd_evidence(parse_metadata(WINDOWS_METADATA, dev))
        assert ev.source == "wsd"
        assert ev.name == "DESKTOP-K3LP9QX"
        assert ev.os == "Windows"
        assert ev.category == CATEGORY_COMPUTER
        assert ev.vendor is None  # Microsoft's publication service, not the PC maker
        assert ev.model is None
        assert ev.detail == "WS-Discovery: computer"

    def test_windows_pc_without_metadata(self) -> None:
        [dev] = parse_probe_matches(WINDOWS_PROBE_MATCH, WIN_IP)
        ev = wsd_evidence(dev)
        assert ev.name is None
        assert ev.os == "Windows"
        assert ev.category == CATEGORY_COMPUTER

    def test_printer(self) -> None:
        [dev] = parse_probe_matches(PRINTER_PROBE_MATCH, PRINTER_IP)
        ev = wsd_evidence(parse_metadata(PRINTER_METADATA, dev))
        assert ev.name == "Brother MFC-L2710DW Office"
        assert ev.vendor == "Brother"
        assert ev.model == "Brother MFC-L2710DW series"  # number already in the name
        assert ev.category == CATEGORY_PRINTER
        assert ev.os is None
        assert ev.detail == "WS-Discovery: printer, scanner"

    def test_model_number_appended(self) -> None:
        dev = WsdDevice(
            ip="1.1.1.1",
            endpoint="e",
            types=("PrintDeviceType",),
            manufacturer="HP",
            model_name="HP OfficeJet Pro",
            model_number="9010",
        )
        assert wsd_evidence(dev).model == "HP OfficeJet Pro 9010"
        assert wsd_evidence(replace(dev, model_name=None)).model == "9010"

    def test_scanner_only_is_printer_category(self) -> None:
        ev = wsd_evidence(WsdDevice(ip="1.1.1.1", endpoint="e", types=("Device", "ScanDeviceType")))
        assert ev.category == CATEGORY_PRINTER
        assert ev.detail == "WS-Discovery: scanner"

    def test_onvif_camera_uses_scopes(self) -> None:
        [dev] = parse_probe_matches(CAMERA_PROBE_MATCH, CAMERA_IP)
        ev = wsd_evidence(dev)
        assert ev.category == CATEGORY_CAMERA
        assert ev.name == "HIKVISION Front Door"
        assert ev.model == "DS-2CD2043G2-I"
        assert ev.detail == "WS-Discovery: camera"

    def test_samba_wsdd(self) -> None:
        dev = parse_metadata(WSDD_METADATA, WsdDevice(ip="1.1.1.1", endpoint="e", types=("Device", "Computer")))
        ev = wsd_evidence(dev)
        assert ev.name == "DISKSTATION"
        assert ev.os is None
        assert ev.vendor is None
        assert ev.model is None
        assert ev.category is None
        assert "Samba" in (ev.detail or "")

    def test_generic_device(self) -> None:
        ev = wsd_evidence(WsdDevice(ip="1.1.1.1", endpoint="e", types=("Device",)))
        assert ev.category is None
        assert ev.os is None
        assert ev.detail == "WS-Discovery: device"


# --------------------------------------------------------------------------- scanning with a mocked socket


class FakeSocket:
    """Minimal UDP socket: records sends, replays queued datagrams, then times out."""

    def __init__(self, replies: list[tuple[bytes, tuple[str, int]]]) -> None:
        self.replies = list(replies)
        self.sent: list[tuple[bytes, Any]] = []
        self.closed = False
        self.timeouts: list[float] = []

    def sendto(self, data: bytes, addr: Any) -> int:
        self.sent.append((data, addr))
        return len(data)

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)

    def recvfrom(self, _size: int) -> tuple[bytes, tuple[str, int]]:
        if not self.replies:
            raise TimeoutError
        return self.replies.pop(0)

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def no_sleep() -> Any:
    with patch.object(wsd_scanner.time, "sleep"):
        yield


class TestScanWsd:
    def test_collects_and_dedupes(self, no_sleep: None) -> None:
        sock_a = FakeSocket(
            [
                (WINDOWS_PROBE_MATCH, (WIN_IP, 3702)),
                (WINDOWS_PROBE_MATCH, (WIN_IP, 3702)),  # reply to the repeated probe
                (b"garbage", ("192.168.1.99", 3702)),
                (PRINTER_PROBE_MATCH, (PRINTER_IP, 49152)),
            ]
        )
        sock_b = FakeSocket([(CAMERA_PROBE_MATCH, (CAMERA_IP, 3702)), (PRINTER_PROBE_MATCH, (PRINTER_IP, 49152))])
        sockets = iter([sock_a, sock_b])
        with (
            patch.object(wsd_scanner, "multicast_interface_addresses", return_value=["192.168.1.2", "10.0.0.2"]),
            patch.object(wsd_scanner, "open_multicast_socket", side_effect=lambda *_a, **_k: next(sockets)),
        ):
            devices = scan_wsd(timeout=0.2)
        assert sorted(d.ip for d in devices) == [WIN_IP, PRINTER_IP, CAMERA_IP]
        for sock in (sock_a, sock_b):
            assert sock.closed
            assert len(sock.sent) == 3  # untyped probe, ONVIF probe, untyped repeat
            assert all(addr == ("239.255.255.250", 3702) for _, addr in sock.sent)
            assert sock.sent[0][0] == sock.sent[2][0]
            assert b"NetworkVideoTransmitter" in sock.sent[1][0]

    def test_default_route_when_no_interfaces(self, no_sleep: None) -> None:
        sock = FakeSocket([(PRINTER_PROBE_MATCH, (PRINTER_IP, 3702))])
        with (
            patch.object(wsd_scanner, "multicast_interface_addresses", return_value=[]),
            patch.object(wsd_scanner, "open_multicast_socket", return_value=sock) as opener,
        ):
            devices = scan_wsd(timeout=0.1)
        assert opener.call_args.args[0] is None
        assert [d.ip for d in devices] == [PRINTER_IP]

    def test_send_errors_and_no_sockets_do_not_raise(self, no_sleep: None) -> None:
        sock = FakeSocket([])
        sock.sendto = MagicMock(side_effect=OSError("no route"))  # type: ignore[method-assign]
        with (
            patch.object(wsd_scanner, "multicast_interface_addresses", return_value=["192.168.1.2"]),
            patch.object(wsd_scanner, "open_multicast_socket", return_value=sock),
        ):
            assert scan_wsd(timeout=0.05) == []
        with (
            patch.object(wsd_scanner, "multicast_interface_addresses", return_value=["192.168.1.2"]),
            patch.object(wsd_scanner, "open_multicast_socket", return_value=None),
        ):
            assert scan_wsd(timeout=0.05) == []
        with patch.object(wsd_scanner, "multicast_interface_addresses", side_effect=RuntimeError("boom")):
            assert scan_wsd(timeout=0.05) == []


class TestDiscoverWsdEvidence:
    def test_end_to_end_with_fetch(self) -> None:
        devices = [
            *parse_probe_matches(WINDOWS_PROBE_MATCH, WIN_IP),
            *parse_probe_matches(PRINTER_PROBE_MATCH, PRINTER_IP),
            *parse_probe_matches(CAMERA_PROBE_MATCH, CAMERA_IP),
        ]

        def fake_open(request: Any, timeout: float) -> MagicMock:
            if WIN_IP in request.full_url:
                return _response(WINDOWS_METADATA)
            if PRINTER_IP in request.full_url:
                return _response(PRINTER_METADATA)
            raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, None)  # type: ignore[arg-type]

        with (
            patch.object(wsd_scanner, "scan_wsd", return_value=devices),
            patch.object(wsd_scanner._OPENER, "open", side_effect=fake_open),
        ):
            result = discover_wsd_evidence(timeout=0.5)
        assert set(result) == {WIN_IP, PRINTER_IP, CAMERA_IP}
        assert result[WIN_IP].name == "DESKTOP-K3LP9QX"
        assert result[PRINTER_IP].vendor == "Brother"
        assert result[CAMERA_IP].category == CATEGORY_CAMERA

    def test_without_fetch_and_merges_endpoints_per_ip(self) -> None:
        devices = [
            WsdDevice(ip="1.1.1.1", endpoint="urn:uuid:print", types=("PrintDeviceType",)),
            WsdDevice(ip="1.1.1.1", endpoint="urn:uuid:scan", types=("ScanDeviceType",)),
        ]
        with (
            patch.object(wsd_scanner, "scan_wsd", return_value=devices),
            patch.object(wsd_scanner, "fetch_metadata") as fetch,
        ):
            result = discover_wsd_evidence(fetch=False)
        fetch.assert_not_called()
        assert result["1.1.1.1"].detail == "WS-Discovery: printer, scanner"

    def test_never_raises(self) -> None:
        with patch.object(wsd_scanner, "scan_wsd", side_effect=RuntimeError("boom")):
            assert discover_wsd_evidence() == {}
