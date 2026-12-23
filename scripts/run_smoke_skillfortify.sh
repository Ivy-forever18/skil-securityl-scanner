#!/bin/sh
set -u

samples=/samples
output=/results/skillfortify
mkdir -p "$output"

python -m pip install --disable-pip-version-check --no-cache-dir /tool >"$output/install.log" 2>&1 || exit 90
skillfortify --version >"$output/version.txt" 2>&1 || true

tail -n +2 /workspace/data/derived/smoke_10.csv | while IFS=, read -r case_id _rest; do
  started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  start_ns=$(date +%s)
  skillfortify scan "$samples/$case_id" --format json >"$output/$case_id.json" 2>"$output/$case_id.stderr"
  exit_code=$?
  end_ns=$(date +%s)
  printf '%s,%s,%s,%s\n' "$case_id" "$started" "$((end_ns-start_ns))" "$exit_code" >>"$output/runs.csv"
done
