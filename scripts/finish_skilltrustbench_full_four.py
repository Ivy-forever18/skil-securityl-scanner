#!/usr/bin/env python3
"""Wait for the ongoing full run, retry incomplete tasks, then enumerate FP/TN."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKTREES = ROOT / "data/derived/benchmark_full/skills"
RESULTS = ROOT / "results/skilltrustbench_full_5520"
SCANNERS = "skillspector,skillfortify,agentseal,cisco"
EXPECTED_TASKS = 5520 * 4


def run_is_alive(pid: int) -> bool:
    process = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True)
    return process.returncode == 0 and "run_popularity_five_scanners.py" in process.stdout


def read_summary() -> dict | None:
    path = RESULTS / "summary.json"
    try:
        summary = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return None
    return summary if summary.get("samples") == 5520 and summary.get("tasks") == EXPECTED_TASKS else None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner-pid", type=int, required=True)
    parser.add_argument("--poll-seconds", type=int, default=30)
    parser.add_argument("--max-retries", type=int, default=2)
    args = parser.parse_args()

    while run_is_alive(args.runner_pid):
        time.sleep(args.poll_seconds)
    summary = read_summary()
    attempts = 0
    while (summary is None or summary.get("errors") or summary.get("timeouts")) and attempts < args.max_retries:
        attempts += 1
        cmd = [
            sys.executable, str(ROOT / "scripts/run_popularity_five_scanners.py"),
            "--worktrees", str(WORKTREES), "--output", str(RESULTS),
            "--scanners", SCANNERS, "--workers", "5", "--timeout", "300",
        ]
        with (RESULTS / f"run_recovery_{attempts}.log").open("w", encoding="utf-8") as log:
            completed = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        print(f"recovery attempt {attempts}: exit={completed.returncode}", flush=True)
        summary = read_summary()

    if summary is None:
        raise RuntimeError("Full scan did not produce a 5,520-case summary")
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    evaluation = subprocess.run(
        [sys.executable, str(ROOT / "scripts/evaluate_skilltrustbench_full_four.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    (RESULTS / "evaluation_run.stdout").write_text(evaluation.stdout, encoding="utf-8")
    (RESULTS / "evaluation_run.stderr").write_text(evaluation.stderr, encoding="utf-8")
    if evaluation.returncode:
        raise RuntimeError(f"FP/TN evaluation failed: {evaluation.stderr[-2000:]}")
    print("FP/TN evaluation completed", flush=True)


if __name__ == "__main__":
    main()
