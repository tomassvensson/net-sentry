"""Test the configured routers: ``python -m src.routers [--config config.yaml]``.

Prints each router's client list, or the reason it could not be read. Exits with 1 if any router failed.
"""

from __future__ import annotations

import argparse
import logging
import sys

from src.config import load_config
from src.routers import RouterClient, RouterError, fetch_router_clients, is_placeholder_name

_COLUMNS = ("MAC", "IP", "Name", "Online", "Connection", "Vendor")


def _rows(clients: list[RouterClient]) -> list[tuple[str, ...]]:
    ordered = sorted(clients, key=lambda c: (not c.online, (c.name or "~").lower(), c.mac))
    return [
        (
            c.mac,
            c.ip or "",
            (c.name or "") + (" (ignored)" if c.name and is_placeholder_name(c.name, c) else ""),
            "yes" if c.online else "no",
            c.connection or "",
            c.vendor or "",
        )
        for c in ordered
    ]


def _table(rows: list[tuple[str, ...]]) -> str:
    widths = [max(len(row[i]) for row in [_COLUMNS, *rows]) for i in range(len(_COLUMNS))]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip() for row in rows]
    header = "  ".join(col.ljust(width) for col, width in zip(_COLUMNS, widths, strict=True)).rstrip()
    return "\n".join([header, "  ".join("-" * w for w in widths), *lines])


def main(argv: list[str] | None = None) -> int:
    """Query every configured router and print its clients; returns the exit code."""
    parser = argparse.ArgumentParser(prog="python -m src.routers", description="Show the client list of each router.")
    parser.add_argument("--config", help="path to config.yaml (default: NET_SENTRY_CONFIG or config.yaml)")
    parser.add_argument("-v", "--verbose", action="store_true", help="show debug logging")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")

    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"Invalid configuration: {exc}", file=sys.stderr)
        return 1
    if not config.routers:
        print("No routers configured. Add a 'routers:' section to config.yaml (see docs/routers.md).", file=sys.stderr)
        return 1

    failed = False
    for router in config.routers:
        print(f"== {router.label} ({router.type}, {router.url})")
        if router.password_env and not router.resolved_password():
            print(f"   warning: environment variable {router.password_env} is not set or empty", file=sys.stderr)
        try:
            clients = fetch_router_clients(router)
        except RouterError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            failed = True
            print()
            continue
        online = sum(1 for c in clients if c.online)
        print(f"{len(clients)} clients, {online} online")
        if clients:
            print(_table(_rows(clients)))
        print()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
