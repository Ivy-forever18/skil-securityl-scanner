#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
while [[ ! -f results/skillsbench_1650/summary.json ]]; do
  sleep 60
done
zsh scripts/run_external_benchmark_pipeline.sh skillsbench_1650 --skip-scan
