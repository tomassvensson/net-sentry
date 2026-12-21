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

# Everything the pre-commit hooks check (ruff, mypy, bandit, actionlint, shellcheck, hadolint,
# yamllint, codespell, djlint), over the whole repository, as CI does.
if command -v pre-commit >/dev/null 2>&1; then
    echo "Running static checks..."
    pre-commit run --all-files
else
    echo "Skipping static checks: install the dev dependencies to get pre-commit."
fi

# Type-check and lint the browser JavaScript (about 2 seconds). Needs `npm ci` once.
if [[ -d "node_modules" ]]; then
    echo "Checking JavaScript..."
    npm run --silent check
else
    echo "Skipping JavaScript checks: run 'npm ci' to enable them."
fi

echo "Running quick tests..."
# The browser (e2e) and Docker (integration) tests run in their own CI jobs. Running the e2e tests first
# leaves an event loop running that breaks the async tests after them.
pytest tests/ -m "not integration and not e2e" --timeout=60 -x -q

echo "Pre-push checks passed."
