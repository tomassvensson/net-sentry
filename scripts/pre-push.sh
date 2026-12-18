#!/usr/bin/env bash
# Pre-push hook: runs a quick subset of tests before pushing.
# Install with: cp scripts/pre-push.sh .git/hooks/pre-push && chmod +x .git/hooks/pre-push

set -euo pipefail

echo "Running pre-push checks..."

# Activate virtual environment if present
if [[ -f ".venv/bin/activate" ]]; then
    # shellcheck disable=SC1091
    source .venv/bin/activate
elif [[ -f ".venv/Scripts/activate" ]]; then
    # Windows Git Bash
    # shellcheck disable=SC1091
    source .venv/Scripts/activate
fi

# Type-check and lint the browser JavaScript (about 2 seconds). Needs `npm ci` once.
if [[ -d "node_modules" ]]; then
    echo "Checking JavaScript..."
    npm run --silent check
else
    echo "Skipping JavaScript checks: run 'npm ci' to enable them."
fi

echo "Running quick tests..."
pytest tests/ --timeout=60 -x -q

echo "Pre-push checks passed."
