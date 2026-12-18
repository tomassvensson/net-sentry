"""Test the configured routers: ``python -m src.routers [--config config.yaml]``.

Prints each router's client list, or the reason it could not be read. Exits with 1 if any router failed.
``--fritzbox URL --user NAME`` works without a config file and asks for the password.
With ``--dump`` it instead saves each router's raw answers to read-only queries (personal data masked) to a
JSON file, to see what a router model returns; see src/routers/dump.py.
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from src.config import RouterConfig, load_config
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


def _dump(router: RouterConfig, directory: Path, *, mask: bool, include_log: bool) -> bool:
    """Write one router's dump file; returns False if the router could not be read."""
    from src.routers.dump import dump_router, public_label

    try:
        dump = dump_router(router, mask=mask, include_log=include_log)
    except RouterError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return False
    shown = public_label(router) if mask else router.label
    label = re.sub(r"[^A-Za-z0-9]+", "-", shown).strip("-").lower() or "router"
    directory = directory.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    prefix = f"router-dump-{label}-{datetime.now().astimezone().strftime('%Y%m%d-%H%M%S')}-"
    # Create privately and exclusively, even for simultaneous dumps or a pre-existing symlink.
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=directory, prefix=prefix, suffix=".json", delete=False
    ) as output:
        path = Path(output.name)
        json.dump(dump, output, indent=2, ensure_ascii=False)
        output.write("\n")
    summary = dump["summary"]
    print(f"{summary['answered']} queries answered, {summary['failed']} not supported or failed.")
    print(f"Saved to {path}")
    if mask:
        print(
            f"Masked {summary['masked_macs']} MAC addresses, {summary['masked_names']} names, "
            f"{summary['masked_texts']} other texts and {summary['masked_public_ips']} public IP addresses. "
            "Please look through the file before sharing it."
        )
    else:
        print("NOT masked: contains MAC addresses, names and public IPs. Do not share this file.")
    return True


def main(argv: list[str] | None = None) -> int:
    """Query every configured router and print its clients; returns the exit code."""
    parser = argparse.ArgumentParser(prog="python -m src.routers", description="Show the client list of each router.")
    parser.add_argument("--config", help="path to config.yaml (default: NET_SENTRY_CONFIG or config.yaml)")
    parser.add_argument(
        "--fritzbox",
        metavar="URL",
        help="query this FRITZ!Box without a config file, e.g. http://fritz.box:49000 (asks for the password)",
    )
    parser.add_argument("--user", help="--fritzbox: the FRITZ!Box user")
    parser.add_argument("-v", "--verbose", action="store_true", help="show debug logging")
    parser.add_argument(
        "--dump", action="store_true", help="save each router's raw answers to read-only queries to a JSON file"
    )
    parser.add_argument("--out", default=".", help="directory for --dump files (default: current directory)")
    parser.add_argument("--include-log", action="store_true", help="--dump: include the FRITZ!Box event log text")
    parser.add_argument(
        "--unmasked", action="store_true", help="--dump: keep MAC addresses, names and public IPs (local use only)"
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")

    if args.fritzbox:
        user = args.user or input("FRITZ!Box user: ")
        password = getpass.getpass(f"Password for {user}: ")
        routers = [RouterConfig(type="fritzbox", url=args.fritzbox, username=user, password=password)]
    else:
        try:
            routers = load_config(args.config).routers
        except ValueError as exc:
            print(f"Invalid configuration: {exc}", file=sys.stderr)
            return 1
    if not routers:
        print("No routers configured. Add a 'routers:' section to config.yaml (see docs/routers.md).", file=sys.stderr)
        return 1

    failed = False
    for router in routers:
        print(f"== {router.label} ({router.type})")
        if router.password_env and not router.resolved_password():
            print("   warning: the configured router credential is missing or empty", file=sys.stderr)
        if args.dump:
            failed |= not _dump(router, Path(args.out), mask=not args.unmasked, include_log=args.include_log)
            print()
            continue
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
