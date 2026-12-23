#!/usr/bin/env python3
"""Resumable five-scanner run over restored popularity sample worktrees."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    "skillspector": ROOT / ".venvs/skillspector/bin/skillspector",
    "skillfortify": ROOT / ".venvs/skillfortify/bin/skillfortify",
    "agentseal": ROOT / ".venvs/agentseal/bin/agentseal",
    "cisco": ROOT / ".venvs/cisco-skill-scanner/bin/skill-scanner",
    "semgrep": ROOT / ".venvs/semgrep-native/bin/semgrep",
}


def command(scanner: str, sample_id: str, target: Path, report: Path, fixture: Path) -> list[str]:
    if scanner == "skillspector":
        return [str(TOOLS[scanner]), "scan", str(target), "--no-llm", "--format", "json", "--output", str(report)]
    if scanner == "skillfortify":
        skill = fixture / ".claude" / "skills" / sample_id
        shutil.copytree(target, skill, dirs_exist_ok=True)
        return [str(TOOLS[scanner]), "verify", str(skill / "SKILL.md"), "--format", "json"]
    if scanner == "agentseal":
        skill = fixture / ".qwen" / "skills" / sample_id
        shutil.copytree(target, skill, dirs_exist_ok=True)
        return [str(TOOLS[scanner]), "guard", str(fixture), "--no-semantic", "--no-diff", "--no-registry", "--output", "json", "--save", str(report)]
    if scanner == "cisco":
        return [str(TOOLS[scanner]), "scan", str(target), "--lenient", "--use-behavioral", "--format", "json", "--output", str(report)]
    if scanner == "semgrep":
        return [str(TOOLS[scanner]), "scan", "--config", str(ROOT / "scanners/semgrep-skill-rules.yml"),
                "--json", "--output", str(report), "--metrics", "off", "--disable-version-check",
                "--no-git-ignore", str(target)]
    raise ValueError(scanner)


def run_one(scanner: str, item: dict, worktrees: Path, output: Path, timeout: int, force: bool) -> dict:
    sample_id = item["sample_id"]
    target = worktrees / sample_id
    scanner_dir = output / scanner
    scanner_dir.mkdir(parents=True, exist_ok=True)
    report = scanner_dir / f"{sample_id}.json"
    meta_path = scanner_dir / f"{sample_id}.meta.json"
    if meta_path.is_file() and not force:
        old = json.loads(meta_path.read_text())
        if old.get("status") == "completed":
            return {**old, "resumed": True}

    fixture = output / ".fixtures" / scanner / sample_id
    shutil.rmtree(fixture, ignore_errors=True)
    fixture.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()
    start = time.monotonic()
    cmd = command(scanner, sample_id, target, report, fixture)
    env = os.environ.copy()
    env.update({"NO_COLOR": "1", "SEMGREP_SEND_METRICS": "off"})
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, env=env)
        exit_code = done.returncode
        stdout, stderr = done.stdout, done.stderr
        if scanner == "skillfortify":
            report.write_text(stdout, encoding="utf-8")
        try:
            json.loads(report.read_text(encoding="utf-8"))
            valid_json = True
        except Exception:
            valid_json = False
        status = "completed" if valid_json else "error"
        error = "" if valid_json else "missing or invalid JSON report"
    except subprocess.TimeoutExpired as exc:
        exit_code, status, valid_json = 124, "timeout", False
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        error = f"timeout after {timeout}s"
    except Exception as exc:
        exit_code, status, valid_json = 125, "error", False
        stdout, stderr, error = "", "", repr(exc)
    duration = round(time.monotonic() - start, 3)
    (scanner_dir / f"{sample_id}.stdout").write_text(stdout, encoding="utf-8")
    (scanner_dir / f"{sample_id}.stderr").write_text(stderr, encoding="utf-8")
    meta = {
        "sample_id": sample_id, "publisher": item["publisher"], "slug": item["slug"],
        "scanner": scanner, "started_at": started, "duration_seconds": duration,
        "exit_code": exit_code, "status": status, "valid_json": valid_json,
        "report": str(report), "error": error, "command": cmd,
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    shutil.rmtree(fixture, ignore_errors=True)
    return meta


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--worktrees", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--scanners", default=",".join(TOOLS))
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    scanners = [x.strip() for x in args.scanners.split(",") if x.strip()]
    unknown = set(scanners) - set(TOOLS)
    if unknown:
        raise SystemExit(f"unknown scanners: {sorted(unknown)}")
    missing = [str(TOOLS[x]) for x in scanners if not TOOLS[x].is_file()]
    if missing:
        raise SystemExit(f"missing tools: {missing}")
    items = json.loads((args.worktrees / "manifest.json").read_text())
    items = [x for x in items if x["skill_md_exists"]]
    if args.limit:
        items = items[:args.limit]
    tasks = [(scanner, item) for item in items for scanner in scanners]
    args.output.mkdir(parents=True, exist_ok=True)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {
            pool.submit(run_one, scanner, item, args.worktrees, args.output, args.timeout, args.force): (scanner, item["sample_id"])
            for scanner, item in tasks
        }
        for i, future in enumerate(concurrent.futures.as_completed(futures), 1):
            meta = future.result()
            results.append(meta)
            print(f"[{i}/{len(tasks)}] {meta['sample_id']} {meta['scanner']}: {meta['status']} exit={meta['exit_code']} {meta['duration_seconds']}s", flush=True)
    summary = {
        "samples": len(items), "requested_scanners": scanners, "tasks": len(tasks),
        "completed": sum(x["status"] == "completed" for x in results),
        "errors": sum(x["status"] == "error" for x in results),
        "timeouts": sum(x["status"] == "timeout" for x in results),
        "by_scanner": {
            scanner: {
                "completed": sum(x["scanner"] == scanner and x["status"] == "completed" for x in results),
                "errors": sum(x["scanner"] == scanner and x["status"] == "error" for x in results),
                "timeouts": sum(x["scanner"] == scanner and x["status"] == "timeout" for x in results),
            } for scanner in scanners
        },
        "safety": "offline/static modes; target dependencies and target scripts were not executed",
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
