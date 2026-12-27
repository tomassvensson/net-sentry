"""Describe observed TLS algorithms independently of certificate trust.

Only public algorithm identifiers are retained. The labels describe components,
not the whole server, certification path, or future security of an implementation.
"""

import ssl
from contextlib import suppress
from typing import TypedDict

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.x509.oid import SignatureAlgorithmOID


class Reading(TypedDict):
    kind: str
    algorithm: str


def reading(kind: str = "unknown", algorithm: str = "Unavailable") -> Reading:
    return {"kind": kind, "algorithm": algorithm}


# RFC 9881 and RFC 9909 use the same identifiers for keys and pure signatures.
_NIST = "2.16.840.1.101.3.4.3."
_PQ = {
    **{_NIST + str(i): f"ML-DSA-{size}" for i, size in enumerate((44, 65, 87), 17)},
    **{
        _NIST + str(i): f"SLH-DSA-{variant}"
        for i, variant in enumerate(
            (
                f"{family}-{size}"
                for family in ("SHA2", "SHAKE")
                for size in ("128s", "128f", "192s", "192f", "256s", "256f")
            ),
            20,
        )
    },
}
_KEYS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_SIGNATURES = {
    oid.dotted_string: name.replace("_WITH_", " / ").replace("_", "-")
    for name, oid in vars(SignatureAlgorithmOID).items()
    if name.startswith(("RSA_WITH_", "ECDSA_WITH_", "DSA_WITH_")) or name in {"RSASSA_PSS", "ED25519", "ED448"}
}


def certificate_algorithm(oid: str, *, signature: bool) -> Reading:
    if oid in _PQ:
        return reading("pqc", _PQ[oid])
    classical = _SIGNATURES if signature else _KEYS
    if oid in classical:
        return reading("classical", classical[oid])
    return reading("unknown", f"OID {oid}")


def certificate_readings(cert: x509.Certificate) -> dict[str, Reading]:
    result = {}
    for field, attr in (("key", "public_key_algorithm_oid"), ("signature", "signature_algorithm_oid")):
        try:
            result[field] = certificate_algorithm(getattr(cert, attr).dotted_string, signature=field == "signature")
        except (AttributeError, ValueError, UnsupportedAlgorithm):
            result[field] = reading()
    return result


# IANA TLS Supported Groups registry. Never infer a group from the TLS 1.3
# cipher suite, the leaf key, or groups merely offered by the client.
_CLASSICAL = {
    23: "P-256",
    24: "P-384",
    25: "P-521",
    29: "X25519",
    30: "X448",
    **{i: f"ffdhe{size}" for i, size in enumerate((2048, 3072, 4096, 6144, 8192), 256)},
}
_HYBRID = {4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 4589: "SecP384r1MLKEM1024"}
_KEM = {512: "ML-KEM-512", 513: "ML-KEM-768", 514: "ML-KEM-1024"}


def exchange(group: int | None, cipher: str = "") -> Reading:
    if group in _HYBRID:
        return reading("hybrid", _HYBRID[group])
    if group in _KEM:
        return reading("pqc", _KEM[group])
    if group in _CLASSICAL:
        return reading("classical", _CLASSICAL[group])
    if group is not None:
        return reading("unknown", f"TLS group {group}")
    if cipher.startswith(("ECDHE-", "DHE-")):
        return reading("classical", cipher.split("-", 1)[0])
    return reading()


def server_group(hello: bytes) -> int | None:
    """Read only the selected key_share identifier (RFC 8446 §§4.1.3, 4.2.8)."""
    if len(hello) < 44 or hello[0] != 2 or int.from_bytes(hello[1:4]) != len(hello) - 4:
        return None
    # Handshake header, legacy version, random, session ID, suite, compression.
    pos = 42 + hello[38]
    if pos + 2 > len(hello) or int.from_bytes(hello[pos : pos + 2]) != len(hello) - pos - 2:
        return None
    pos += 2
    while pos + 4 <= len(hello):
        kind = int.from_bytes(hello[pos : pos + 2])
        size = int.from_bytes(hello[pos + 2 : pos + 4])
        pos += 4
        if pos + size > len(hello):
            return None
        if kind == 51:
            # A HelloRetryRequest contains only a two-byte requested group.
            if size > 4 and int.from_bytes(hello[pos + 2 : pos + 4]) == size - 4:
                return int.from_bytes(hello[pos : pos + 2])
            return None
        pos += size
    return None


class ExchangeObserver:
    """Optional CPython metadata hook on this check's fresh SSL context only."""

    group: int | None = None

    def attach(self, context: ssl.SSLContext) -> None:
        if getattr(context, "_msg_callback", False) is None:
            with suppress(AttributeError, NotImplementedError, TypeError):
                context._msg_callback = self._message  # type: ignore[attr-defined]

    def _message(self, _socket: object, direction: str, _version: int, content: int, message: int, data: bytes) -> None:
        if direction == "read" and content == 22 and message == 2:
            self.group = server_group(data)
