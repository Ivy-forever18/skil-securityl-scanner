#!/usr/bin/env python3
"""Reuse validated four-scanner reports from the identical 600-case cohort."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OLD_SKILLS = ROOT / "data/derived/benchmark_600/skills"
NEW_SKILLS = ROOT / "data/derived/benchmark_full/skills"
OLD_RESULTS = ROOT / "results/skilltrustbench_600"
NEW_RESULTS = ROOT / "results/skilltrustbench_full_5520"
SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco")
REQUIRED_FLAGS = {
    "skillspector": {"scan", "--no-llm"},
    "skillfortify": {"verify"},
    "agentseal": {"guard", "--no-semantic", "--no-diff", "--no-registry"},
    "cisco": {"scan", "--lenient", "--use-behavioral"},
}


def files_under(path: Path) -> dict[str, Path]:
    return {
        str(file.relative_to(path)): file
        for file in path.rglob("*")
        if file.is_file() and file.name != ".DS_Store"
    }


def identical_cases(case_id: str) -> bool:
    old = files_under(OLD_SKILLS / case_id)
    new = files_under(NEW_SKILLS / case_id)
    return old.keys() == new.keys() and all(
        hashlib.sha256(path.read_bytes()).digest() == hashlib.sha256(new[name].read_bytes()).digest()
        for name, path in old.items()
    )


def main() -> None:
    summary = json.loads((OLD_RESULTS / "summary.json").read_text(encoding="utf-8"))
    if summary.get("samples") != 600:
        raise ValueError("Prior result is not the expected 600-case cohort")
    ids = [item["sample_id"] for item in json.loads((OLD_SKILLS / "manifest.json").read_text(encoding="utf-8"))]
    if len(ids) != 600 or len(set(ids)) != 600:
        raise ValueError("Prior case manifest is incomplete")

    reused = {scanner: 0 for scanner in SCANNERS}
    already_present = {scanner: 0 for scanner in SCANNERS}
    for case_id in ids:
        if not identical_cases(case_id):
            raise ValueError(f"Case tree differs between cohorts: {case_id}")
        for scanner in SCANNERS:
            old_dir = OLD_RESULTS / scanner
            new_dir = NEW_RESULTS / scanner
            new_dir.mkdir(parents=True, exist_ok=True)
            old_meta = json.loads((old_dir / f"{case_id}.meta.json").read_text(encoding="utf-8"))
            if old_meta.get("status") != "completed" or old_meta.get("valid_json") is not True:
                raise ValueError(f"Prior report not completed: {scanner}:{case_id}")
            if not REQUIRED_FLAGS[scanner].issubset(set(old_meta.get("command", []))):
                raise ValueError(f"Prior run used different mode: {scanner}:{case_id}")
            old_report = old_dir / f"{case_id}.json"
            json.loads(old_report.read_text(encoding="utf-8"))
            new_meta_path = new_dir / f"{case_id}.meta.json"
            if new_meta_path.is_file():
                existing = json.loads(new_meta_path.read_text(encoding="utf-8"))
                if existing.get("status") == "completed":
                    already_present[scanner] += 1
                    continue
            for suffix in (".json", ".stdout", ".stderr"):
                source = old_dir / f"{case_id}{suffix}"
                if source.is_file():
                    shutil.copy2(source, new_dir / source.name)
            old_meta["report"] = str(new_dir / f"{case_id}.json")
            old_meta["reused_from"] = str(old_dir / f"{case_id}.json")
            new_meta_path.write_text(json.dumps(old_meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            reused[scanner] += 1

    provenance = {
        "source_cohort": str(OLD_RESULTS),
        "source_dataset": str(OLD_SKILLS),
        "target_dataset": str(NEW_SKILLS),
        "case_trees_checked_identical": len(ids),
        "scanner_modes_checked": list(SCANNERS),
        "reused_reports": reused,
        "existing_full_reports_preserved": already_present,
    }
    (NEW_RESULTS / "reused_600_provenance.json").write_text(
        json.dumps(provenance, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(provenance, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
