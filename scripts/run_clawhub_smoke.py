#!/usr/bin/env python3
"""Run three offline/static scanners over verified ClawHub packages."""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCANNERS = {
    "skillspector": ROOT / ".venvs/skillspector/bin/skillspector",
    "skillfortify": ROOT / ".venvs/skillfortify/bin/skillfortify",
    "agentseal": ROOT / ".venvs/agentseal/bin/agentseal",
    "cisco": ROOT / ".venvs/cisco-skill-scanner/bin/skill-scanner",
    "semgrep": ROOT / ".venvs/semgrep-native/bin/semgrep",
}


def case_id(row: dict[str, str]) -> str:
    return f"{row['publisher']}__{row['slug']}__v{row['version']}"


def package_path(cache: Path, row: dict[str, str]) -> Path:
    return cache / row["publisher"] / row["slug"] / f"v{row['version']}"


def run(command: list[str], stdout_path: Path, stderr_path: Path) -> tuple[int, float]:
    started = time.monotonic()
    with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open("w", encoding="utf-8") as stderr:
        completed = subprocess.run(command, stdout=stdout, stderr=stderr, check=False, timeout=300)
    return completed.returncode, time.monotonic() - started


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--availability", type=Path, default=ROOT / "data/derived/clawhub/history_availability.csv")
    parser.add_argument("--cache", type=Path, default=ROOT / "data/cache/clawhub_history")
    parser.add_argument("--output", type=Path, default=ROOT / "results/clawhub_smoke")
    parser.add_argument("--limit", type=int, default=2)
    parser.add_argument("--scanners", default=",".join(SCANNERS),
                        help="comma-separated scanner names; default runs all")
    args = parser.parse_args()

    selected_scanners = [name.strip() for name in args.scanners.split(",") if name.strip()]
    unknown = sorted(set(selected_scanners) - set(SCANNERS))
    if unknown:
        raise SystemExit("Unknown scanners: " + ", ".join(unknown))

    missing_tools = [str(path) for path in SCANNERS.values() if not path.is_file()]
    if missing_tools:
        raise SystemExit("Missing scanner executables: " + ", ".join(missing_tools))
    with args.availability.open(encoding="utf-8", newline="") as source:
        rows = [row for row in csv.DictReader(source)
                if row.get("remote_status") == "complete" and not row.get("error")]
    rows = rows[:args.limit]
    if not rows:
        raise SystemExit("No complete packages in availability report.")
    missing_packages = [str(package_path(args.cache, row)) for row in rows
                        if not (package_path(args.cache, row) / "SKILL.md").is_file()]
    if missing_packages:
        raise SystemExit("Packages have not been downloaded yet:\n" + "\n".join(missing_packages) +
                         "\nRun: python3 scripts/fetch_clawhub_history_pilot.py --download")

    args.output.mkdir(parents=True, exist_ok=True)
    run_rows: list[dict[str, str | int | float]] = []
    for row in rows:
        identifier = case_id(row)
        skill_dir = package_path(args.cache, row)
        fortify_skill = args.output / "skillfortify_fixture" / ".claude" / "skills" / identifier
        if "skillfortify" in selected_scanners:
            shutil.copytree(skill_dir, fortify_skill, dirs_exist_ok=True)
        agentseal_root = args.output / "agentseal_fixture" / identifier
        agentseal_skill = agentseal_root / ".qwen" / "skills" / identifier
        if "agentseal" in selected_scanners:
            shutil.copytree(skill_dir, agentseal_skill, dirs_exist_ok=True)
        commands = {
            "skillspector": [str(SCANNERS["skillspector"]), "scan", str(skill_dir), "--no-llm", "--format", "json",
                               "--output", str(args.output / "skillspector" / f"{identifier}.json")],
            "skillfortify": [str(SCANNERS["skillfortify"]), "verify", str(fortify_skill / "SKILL.md"), "--format", "json"],
            "agentseal": [str(SCANNERS["agentseal"]), "guard", str(agentseal_root), "--no-semantic", "--no-diff", "--no-registry",
                          "--output", "json", "--save", str(args.output / "agentseal" / f"{identifier}.json")],
            "cisco": [str(SCANNERS["cisco"]), "scan", str(skill_dir), "--lenient", "--use-behavioral", "--format", "json",
                      "--output", str(args.output / "cisco" / f"{identifier}.json")],
            "semgrep": [str(SCANNERS["semgrep"]), "scan", "--config", str(ROOT / "scanners/semgrep-skill-rules.yml"),
                        "--json", "--output", str(args.output / "semgrep" / f"{identifier}.json"), "--metrics", "off",
                        "--disable-version-check", "--no-git-ignore", str(skill_dir)],
        }
        for scanner in selected_scanners:
            command = commands[scanner]
            scanner_dir = args.output / scanner
            scanner_dir.mkdir(parents=True, exist_ok=True)
            stdout_path = scanner_dir / f"{identifier}.stdout"
            stderr_path = scanner_dir / f"{identifier}.stderr"
            if scanner == "skillfortify":
                stdout_path = scanner_dir / f"{identifier}.json"
            started_at = datetime.now(timezone.utc).isoformat()
            try:
                exit_code, duration = run(command, stdout_path, stderr_path)
                status = "completed"
            except subprocess.TimeoutExpired:
                exit_code, duration, status = 124, 300.0, "timeout"
            run_rows.append({"case_id": identifier, "publisher": row["publisher"], "slug": row["slug"],
                             "version": row["version"], "scanner": scanner, "started_at": started_at,
                             "duration_seconds": round(duration, 3), "exit_code": exit_code, "status": status})
            print(f"{identifier}: {scanner} -> {status}, exit={exit_code}, {duration:.2f}s")

    subset_suffix = "" if selected_scanners == list(SCANNERS) else "_" + "_".join(selected_scanners)
    with (args.output / f"runs{subset_suffix}.csv").open("w", encoding="utf-8", newline="") as sink:
        fields = ["case_id", "publisher", "slug", "version", "scanner", "started_at", "duration_seconds", "exit_code", "status"]
        writer = csv.DictWriter(sink, fieldnames=fields)
        writer.writeheader()
        writer.writerows(run_rows)
    summary = {"packages": len(rows), "scanner_runs": len(run_rows),
               "completed": sum(row["status"] == "completed" for row in run_rows),
               "nonzero_exit_codes": sum(row["exit_code"] != 0 for row in run_rows),
               "modes": {"skillspector": "static --no-llm", "skillfortify": "verify through isolated .claude/skills fixture",
                         "agentseal": "guard through isolated .qwen/skills fixture; --no-semantic --no-diff --no-registry",
                         "cisco": "lenient + core analyzers + behavioral; no LLM/cloud/VT",
                         "semgrep": "pinned local rules; --no-git-ignore; metrics off"},
               "safety": "no target dependencies installed; no Skill code or MCP server executed"}
    (args.output / f"summary{subset_suffix}.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
