#!/usr/bin/env bash
# The gate: lint, format, then the tests.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
uv sync --locked
.venv/bin/ruff check src tests examples scripts & p1=$!
.venv/bin/ruff format --check src tests examples scripts & p2=$!
status=0
for pid in "$p1" "$p2"; do
    wait "$pid" || status=$?
done
if (( status != 0 )); then exit "$status"; fi
.venv/bin/python -m pytest -n auto --dist worksteal "$@"
