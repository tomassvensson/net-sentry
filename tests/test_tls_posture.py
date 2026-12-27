"""Certificate and handshake labels use explicit identifiers, never trust or key size."""

import ssl
from types import SimpleNamespace

from src import tls_posture as posture


def test_identifiers_are_independent():
    cert = SimpleNamespace(
        public_key_algorithm_oid=SimpleNamespace(dotted_string="2.16.840.1.101.3.4.3.18"),
        signature_algorithm_oid=SimpleNamespace(dotted_string="1.2.840.113549.1.1.11"),
    )
    readings = posture.certificate_readings(cert)
    assert readings["key"] == {"kind": "pqc", "algorithm": "ML-DSA-65"}
    assert readings["signature"]["kind"] == "classical"
    assert posture.certificate_algorithm("2.16.840.1.101.3.4.3.31", signature=True)["algorithm"] == "SLH-DSA-SHAKE-256f"
    assert posture.certificate_algorithm("1.2.3.4", signature=True)["kind"] == "unknown"
    assert posture.certificate_algorithm("1.2.840.113549.1.1.1", signature=False)["algorithm"] == "RSA"
    assert posture.certificate_readings(object())["key"]["kind"] == "unknown"


def test_exchange_uses_selection_only():
    assert posture.exchange(4588) == {"kind": "hybrid", "algorithm": "X25519MLKEM768"}
    assert posture.exchange(513)["kind"] == "pqc"
    assert posture.exchange(29)["kind"] == "classical"
    assert posture.exchange(65535)["kind"] == "unknown"
    assert posture.exchange(None, "ECDHE-RSA-AES256-GCM-SHA384")["kind"] == "classical"
    assert posture.exchange(None, "TLS_AES_256_GCM_SHA384")["kind"] == "unknown"


def test_observer_ignores_offers_retries_and_truncated_messages():
    observer = posture.ExchangeObserver()
    observer.attach(object())

    def hello(share):
        extensions = bytes.fromhex("002b000203040033") + len(share).to_bytes(2) + share
        body = bytes(38) + len(extensions).to_bytes(2) + extensions
        return b"\x02" + len(body).to_bytes(3) + body

    reply = hello(bytes.fromhex("11ec000100"))
    observer._message(None, "write", 0, 22, 2, reply)
    assert observer.group is None
    assert all(posture.server_group(reply[:n]) is None for n in range(len(reply)))
    assert posture.server_group(hello(bytes.fromhex("11ec"))) is None
    assert posture.server_group(hello(bytes.fromhex("11ec000200"))) is None
    observer._message(None, "read", 0, 22, 2, reply)
    assert observer.group == 4588


def test_unverified_metadata_is_separate_from_trust(monkeypatch):
    from src import network_tools
    from src.models import Device

    def fail(*args, **kwargs):
        error = ssl.SSLCertVerificationError()
        error.verify_message = "issuer not trusted"
        raise error

    monkeypatch.setattr(ssl, "get_server_certificate", lambda *a, **kw: "invalid")
    monkeypatch.setattr(network_tools.socket, "create_connection", fail)
    result = network_tools._certificate_check(Device(ip_address="10.0.0.2", open_ports="443/https"), "443")
    assert result["state"] == "warn"
    assert "issuer not trusted" in result["text"]
    assert result["post_quantum"]["key"]["kind"] == "unknown"
