"""Optional HTTP decoy. Run separately with python -m src.decoy <private-interface-ip/prefix>."""

import argparse
import ipaddress
import socketserver
from datetime import UTC, datetime


class Decoy(socketserver.TCPServer):
    def __init__(self, interface: ipaddress.IPv4Interface) -> None:
        self.network = interface.network
        ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        if not any(self.network.subnet_of(ipaddress.IPv4Network(r)) for r in ranges):
            raise ValueError("Specify a private LAN interface and prefix")
        super().__init__((str(interface.ip), 8181), Reject)

    def verify_request(self, request: object, client_address: tuple[str, int]) -> bool:
        return ipaddress.IPv4Address(client_address[0]) in self.network


class Reject(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        # Inspect the method only. Never parse credentials, URLs, headers or bodies.
        event = "connection"
        try:
            self.request.settimeout(1)
            method = self.request.recv(5)
            if method == b"POST ":
                event = "POST (possible login attempt)"
            elif method.startswith(b"GET "):
                event = "GET"
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
        print(datetime.now(UTC).isoformat(), self.client_address[0], event, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface", type=ipaddress.IPv4Interface)
    with Decoy(parser.parse_args().interface) as server:
        server.serve_forever()
