"""Generate Android's offline lookup table from the same public inputs as the collector."""

import csv
import runpy
import sys
from pathlib import Path


def build(destination: Path) -> None:
    src = Path(__file__).resolve().parents[1] / "src"
    rules = runpy.run_path(str(src / "categorizer.py"))
    labels = rules["CATEGORY_LABELS"]
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8", newline="") as output:
        for kind, key in (("name", "_HOSTNAME_CATEGORY_RULES"), ("vendor", "_VENDOR_CATEGORY_RULES")):
            for pattern, category in rules[key]:
                print(kind, pattern, labels[category], sep="\t", file=output)
        for prefix, category in rules["_OUI_CATEGORY_MAP"].items():
            print("class", prefix, labels[category], sep="\t", file=output)
        with (src / "data" / "oui.csv").open(encoding="utf-8-sig", newline="") as data:
            for row in csv.DictReader(data):
                org = " ".join(row["Organization Name"].split())
                if org and len(row["Assignment"]) == 6:
                    print("oui", row["Assignment"].upper(), org, sep="\t", file=output)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
