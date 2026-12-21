"""Which CI jobs a set of changed files selects (scripts/ci-changes.sh)."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "ci-changes.sh"
BASH = shutil.which("bash") or "bash"

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="CI runs the script on Linux")


@pytest.mark.parametrize(
    ("paths", "web", "android"),
    [
        (["src/api.py"], True, False),
        (["android/src/main/kotlin/io/netsentry/mobile/Lan.kt"], False, True),
        (["src/api.py", "android/build.gradle"], True, True),
        (["src/categorizer.py"], True, True),
        (["src/data/oui.csv"], True, True),
        (["android/build_identity.py"], True, True),
        ([".github/workflows/ci.yml"], True, True),
        (["README.md", "android/README.md"], False, False),
        ([], True, True),
    ],
)
def test_selects_jobs(paths: list[str], web: bool, android: bool) -> None:
    result = subprocess.run(
        [BASH, str(SCRIPT)], input="".join(f"{path}\n" for path in paths), capture_output=True, text=True, check=True
    )
    assert result.stdout.splitlines() == [f"web={str(web).lower()}", f"android={str(android).lower()}"]
