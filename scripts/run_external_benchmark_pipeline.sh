#!/bin/zsh
# Reproducible, resumable static scan + benchmark-relative FP/FN analysis.
set -euo pipefail
cd "${0:A:h:h}"

dataset=${1:?Use skillsbench_1650 or malskillbench}
case "$dataset" in
  skillsbench_1650) prep=skillsbench ;;
  malskillbench) prep=malskillbench ;;
  *) print -u2 "Unknown dataset: $dataset"; exit 2 ;;
esac

export PYTHONPATH="$PWD/tmp/scan_pydeps${PYTHONPATH:+:$PYTHONPATH}"
python3 scripts/prepare_external_skill_benchmarks.py "$prep"
if [[ "${2:-}" != "--skip-scan" ]]; then
  python3 scripts/run_popularity_five_scanners.py \
    --worktrees "data/derived/$dataset/skills" \
    --output "results/$dataset" \
    --scanners skillspector,skillfortify,agentseal,cisco \
    --workers 8 --timeout 300
fi
python3 scripts/evaluate_external_skill_benchmarks.py \
  --worktrees "data/derived/$dataset/skills" \
  --reports "results/$dataset"
if [[ -f "results/$dataset/overlap_with_skilltrustbench.csv" ]]; then
  python3 scripts/evaluate_external_disjoint.py --results "results/$dataset"
fi
python3 scripts/index_full_fp_sources.py \
  --skills "data/derived/$dataset/skills" \
  --fp "results/$dataset/evaluation/false_positives.csv" \
  --findings "results/$dataset/evaluation/false_positive_findings.csv" \
  --output "results/$dataset/fp_source_review"
python3 scripts/build_source_aware_fp_taxonomy.py --base "results/$dataset"
