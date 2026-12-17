"""Export the device inventory from the command line."""

import csv
import json
import logging

from src.config import load_config
from src.database import get_session, init_database
from src.export_utils import sanitize_csv_value

logger = logging.getLogger(__name__)

_EXPORT_CSV_FIELDS = [
    "mac_address",
    "device_type",
    "device_name",
    "ssid",
    "vendor",
    "hostname",
    "ip_address",
    "category",
    "is_whitelisted",
    "reconnect_count",
    "channel",
    "authentication",
    "encryption",
    "radio_type",
    "extra_info",
    "created_at",
    "updated_at",
]


def _run_cli_export() -> None:  # noqa: PLR0912
    """Handle the ``--export`` CLI sub-command."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="net-sentry --export",
        description="Export device data to CSV or JSON.",
    )
    parser.add_argument(
        "--export",
        choices=["csv", "json"],
        required=True,
        help="Output format.",
    )
    parser.add_argument(
        "--output",
        default="-",
        help="Output file path. Use '-' for stdout (default).",
    )
    args = parser.parse_args()

    config = load_config()
    engine = init_database(config.database.url)

    with get_session(engine) as session:
        from src.models import Device

        devices = session.query(Device).order_by(Device.mac_address).all()

        import contextlib
        import io

        with contextlib.ExitStack() as stack:
            if args.output == "-":
                buf: io.StringIO | io.TextIOWrapper = io.StringIO()
            else:
                buf = stack.enter_context(
                    open(args.output, "w", newline="", encoding="utf-8")  # noqa: SIM115  # NOSONAR — operator's own CLI path
                )

            if args.export == "csv":
                writer = csv.DictWriter(buf, fieldnames=_EXPORT_CSV_FIELDS, extrasaction="ignore")
                writer.writeheader()
                for dev in devices:
                    writer.writerow({f: sanitize_csv_value(getattr(dev, f, None) or "") for f in _EXPORT_CSV_FIELDS})
            else:
                rows = [{f: str(getattr(dev, f, None) or "") for f in _EXPORT_CSV_FIELDS} for dev in devices]
                json.dump(rows, buf, indent=2, default=str)
                buf.write("\n")

            if args.output == "-":
                print(buf.getvalue())  # type: ignore[union-attr]
            else:
                logger.info("Exported %d devices to %s", len(devices), args.output)
