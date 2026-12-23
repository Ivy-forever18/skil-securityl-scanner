#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
while pgrep -f '^curl -L --fail .*data/raw/MalSkillBench.zip' >/dev/null; do
  sleep 30
done
unzip -tq data/raw/MalSkillBench.zip >/dev/null
zsh scripts/run_external_benchmark_pipeline.sh malskillbench
