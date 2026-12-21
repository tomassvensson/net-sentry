#!/usr/bin/env bash
# Reads changed file paths on stdin, one per line, and prints which parts of CI they need, as
# web=true|false and android=true|false. No input means the changes are unknown: run everything.
set -euo pipefail

web=false
android=false
seen=false

while IFS= read -r path; do
    seen=true
    case "$path" in
        # The Android build reads these from the web side, and these decide what CI runs.
        src/categorizer.py | src/data/oui.csv | android/build_identity.py | .github/workflows/ci.yml | scripts/ci-changes.sh)
            web=true
            android=true
            ;;
        *.md) ;;
        android/*) android=true ;;
        *) web=true ;;
    esac
done

if [[ "$seen" == false ]]; then
    web=true
    android=true
fi

echo "web=$web"
echo "android=$android"
