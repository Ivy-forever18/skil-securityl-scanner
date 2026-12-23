#!/bin/sh
set -u

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sample_csv="$root/data/derived/sample_150.csv"
sample_dir="$root/data/derived/skills"
result_root="$root/results/full"
fixture="$result_root/skillfortify_fixture/.claude/skills"

mkdir -p "$result_root/skillfortify" "$result_root/skillspector" "$fixture"

# SkillFortify discovers SKILL.md only below a recognized Agent layout.
tail -n +2 "$sample_csv" | while IFS=, read -r case_id _rest; do
  if [ ! -d "$fixture/$case_id" ]; then
    cp -R "$sample_dir/$case_id" "$fixture/$case_id"
  fi
done

run_skillfortify() {
  : > "$result_root/skillfortify/runs.csv"
  tail -n +2 "$sample_csv" | while IFS=, read -r case_id _rest; do
    started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    start_s=$(date +%s)
    "$root/.venvs/skillfortify/bin/skillfortify" verify "$fixture/$case_id/SKILL.md" --format json \
      > "$result_root/skillfortify/$case_id.json" 2> "$result_root/skillfortify/$case_id.stderr"
    exit_code=$?
    end_s=$(date +%s)
    printf '%s,%s,%s,%s\n' "$case_id" "$started" "$((end_s-start_s))" "$exit_code" >> "$result_root/skillfortify/runs.csv"
  done
}

run_skillspector() {
  : > "$result_root/skillspector/runs.csv"
  tail -n +2 "$sample_csv" | while IFS=, read -r case_id _rest; do
    started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    start_s=$(date +%s)
    "$root/.venvs/skillspector/bin/skillspector" scan "$sample_dir/$case_id" --no-llm --format json \
      --output "$result_root/skillspector/$case_id.json" \
      > "$result_root/skillspector/$case_id.stdout" 2> "$result_root/skillspector/$case_id.stderr"
    exit_code=$?
    end_s=$(date +%s)
    printf '%s,%s,%s,%s\n' "$case_id" "$started" "$((end_s-start_s))" "$exit_code" >> "$result_root/skillspector/runs.csv"
  done
}

run_skillfortify & fortify_pid=$!
run_skillspector & spector_pid=$!
wait "$fortify_pid"; fortify_exit=$?
wait "$spector_pid"; spector_exit=$?
printf 'skillfortify_exit=%s\nskillspector_exit=%s\n' "$fortify_exit" "$spector_exit"
