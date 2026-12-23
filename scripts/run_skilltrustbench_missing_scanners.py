#!/usr/bin/env python3
"""Run Cisco Skill Scanner and Semgrep on the fixed SkillTrustBench-150 cohort.

The other three scanner reports already live under results/full. This runner
creates the missing reports in a separate calibration-track directory.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    "cisco": ROOT / ".venvs/cisco-skill-scanner/bin/skill-scanner",
    "semgrep": ROOT / ".venvs/semgrep-native/bin/semgrep",
}


def command(scanner: str, target: Path, report: Path) -> list[str]:
    if scanner == "cisco":
        return [str(TOOLS[scanner]), "scan", str(target), "--lenient", "--use-behavioral", "--format", "json", "--output", str(report)]
    return [str(TOOLS[scanner]), "scan", "--config", str(ROOT / "scanners/semgrep-skill-rules.yml"),
            "--json", "--output", str(report), "--metrics", "off", "--disable-version-check", "--no-git-ignore", str(target)]


def run_one(scanner: str, case: dict, skills: Path, output: Path, timeout: int) -> dict:
    case_id = case["id"]
    target = skills / case_id
    scanner_dir = output / scanner; scanner_dir.mkdir(parents=True, exist_ok=True)
    report = scanner_dir / f"{case_id}.json"
    meta_path = scanner_dir / f"{case_id}.meta.json"
    if meta_path.is_file():
        previous = json.loads(meta_path.read_text(encoding="utf-8"))
        if previous.get("status") == "completed":
            return {**previous, "resumed": True}
    started = datetime.now(timezone.utc).isoformat(); tick = time.monotonic()
    env = {**os.environ, "NO_COLOR": "1", "SEMGREP_SEND_METRICS": "off"}
    try:
        done = subprocess.run(command(scanner, target, report), capture_output=True, text=True, errors="replace", timeout=timeout, env=env)
        valid_json = False
        try:
            json.loads(report.read_text(encoding="utf-8")); valid_json = True
        except Exception:
            pass
        status, error = ("completed", "") if valid_json else ("error", "missing or invalid JSON report")
        exit_code, stdout, stderr = done.returncode, done.stdout, done.stderr
    except subprocess.TimeoutExpired as exc:
        status, error, valid_json, exit_code = "timeout", f"timeout after {timeout}s", False, 124
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    elapsed = round(time.monotonic() - tick, 3)
    (scanner_dir / f"{case_id}.stdout").write_text(stdout, encoding="utf-8")
    (scanner_dir / f"{case_id}.stderr").write_text(stderr, encoding="utf-8")
    record = {"case_id": case_id, "scanner": scanner, "started_at": started, "duration_seconds": elapsed,
              "exit_code": exit_code, "status": status, "valid_json": valid_json, "report": str(report), "error": error,
              "mode": "static/offline; target Skill code and dependencies were not executed"}
    meta_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=Path, default=ROOT / "data/derived/sample_150.jsonl")
    ap.add_argument("--skills", type=Path, default=ROOT / "data/derived/skills")
    ap.add_argument("--output", type=Path, default=ROOT / "results/skilltrustbench_fp_150")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=300)
    args = ap.parse_args()
    missing = [str(path) for path in TOOLS.values() if not path.is_file()]
    if missing: raise SystemExit("Missing scanner executable(s): " + ", ".join(missing))
    cases = [json.loads(line) for line in args.sample.read_text(encoding="utf-8").splitlines()]
    absent = [case["id"] for case in cases if not (args.skills / case["id"] / "SKILL.md").is_file()]
    if absent: raise SystemExit("Missing SKILL.md: " + ", ".join(absent))
    tasks = [(scanner, case) for scanner in TOOLS for case in cases]
    records = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(run_one, scanner, case, args.skills, args.output, args.timeout) for scanner, case in tasks]
        for number, future in enumerate(concurrent.futures.as_completed(futures), 1):
            record = future.result(); records.append(record)
            print(f"[{number}/{len(tasks)}] {record['case_id']} {record['scanner']} {record['status']} {record['duration_seconds']}s", flush=True)
    summary = {"cases": len(cases), "tasks": len(tasks), "completed": sum(x["status"] == "completed" for x in records),
               "errors": sum(x["status"] == "error" for x in records), "timeouts": sum(x["status"] == "timeout" for x in records),
               "safety": "static/offline; no target dependencies or Skill code were executed"}
    (args.output / "run_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__": main()
