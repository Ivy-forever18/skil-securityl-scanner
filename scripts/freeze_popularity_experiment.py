#!/usr/bin/env python3
"""Freeze the 1,000-skill five-scanner experiment without duplicating raw reports."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd


SCANNERS = ["skillspector", "skillfortify", "agentseal", "cisco", "semgrep"]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_digest(root: Path) -> tuple[str, int, int]:
    digest = hashlib.sha256()
    count = size = 0
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        file_hash = sha256(path)
        digest.update(rel.encode("utf-8") + b"\0" + file_hash.encode("ascii") + b"\n")
        count += 1
        size += path.stat().st_size
    return digest.hexdigest(), count, size


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=Path, required=True)
    ap.add_argument("--worktrees", type=Path, required=True)
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--versions", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)

    sample = pd.read_csv(args.sample, dtype=str).fillna("")
    restored = {x["sample_id"]: x for x in json.loads((args.worktrees / "manifest.json").read_text())}
    versions = json.loads(args.versions.read_text())

    cohort_rows = []
    for row in sample.to_dict("records"):
        info = restored[row["sample_id"]]
        root = args.worktrees / row["sample_id"]
        digest, files, size = tree_digest(root)
        strict = info.get("skill_md_source") == "version_archive"
        cohort_rows.append({
            "sample_id": row["sample_id"], "publisher": row["publisher"], "slug": row["slug"],
            "requested_version": row.get("version", ""), "scanned_version": info.get("version", ""),
            "skill_md_source": info.get("skill_md_source", ""),
            "strict_version_comparison_eligible": str(strict).lower(),
            "files_scanned": files, "bytes_scanned": size, "scanned_tree_sha256": digest,
            "skill_md_sha256": sha256(root / "SKILL.md"),
            "popularity_decile": row.get("popularity_decile", ""),
        })
    write_csv(args.output / "cohort_manifest.csv", cohort_rows, list(cohort_rows[0]))
    write_csv(args.output / "snapshot_fallback_exclusions.csv",
              [x for x in cohort_rows if x["strict_version_comparison_eligible"] == "false"],
              list(cohort_rows[0]))

    report_rows = []
    statuses = defaultdict(Counter)
    started = []
    finished = []
    command_templates = {}
    for scanner in SCANNERS:
        for sample_id in sorted(restored):
            report = args.results / scanner / f"{sample_id}.json"
            meta_path = args.results / scanner / f"{sample_id}.meta.json"
            meta = json.loads(meta_path.read_text())
            statuses[scanner][meta["status"]] += 1
            started.append(meta["started_at"])
            finished.append(datetime.fromisoformat(meta["started_at"]).timestamp() + float(meta["duration_seconds"]))
            if scanner not in command_templates:
                command_templates[scanner] = [str(x).replace(sample_id, "{sample_id}") for x in meta["command"]]
            report_rows.append({
                "sample_id": sample_id, "scanner": scanner, "status": meta["status"],
                "exit_code": meta["exit_code"], "duration_seconds": meta["duration_seconds"],
                "valid_json": str(meta["valid_json"]).lower(),
                "report_path": str(report), "report_bytes": report.stat().st_size,
                "report_sha256": sha256(report), "meta_sha256": sha256(meta_path),
            })
    write_csv(args.output / "report_checksums.csv", report_rows, list(report_rows[0]))

    label_mapping = {
        "schema_version": "1.0",
        "principles": [
            "Preserve native findings and severities before mapping.",
            "Execution, timeout, authentication, parse, and empty-output failures map to Error, never Safe.",
            "Metadata and policy-only INFO findings do not establish malicious behavior.",
        ],
        "mappings": {
            "skillspector": {"Safe": "no issues", "Warning": "issues exist and maximum native severity below HIGH", "Malicious": "maximum issue or overall risk severity HIGH/CRITICAL", "Error": "execution_successful=false or invalid/missing report"},
            "skillfortify": {"Safe": "is_safe=true and no findings", "Warning": "findings exist with maximum severity below HIGH", "Malicious": "is_safe=false and maximum severity HIGH/CRITICAL", "Error": "invalid/missing report or execution failure"},
            "agentseal": {"Safe": "all discovered skill verdicts safe and no findings", "Warning": "worst verdict warning/suspicious", "Malicious": "worst verdict malicious/dangerous/critical/block", "Error": "invalid/missing report or execution failure"},
            "cisco": {"Safe": "no findings or INFO-only metadata/policy findings", "Warning": "maximum security finding LOW/MEDIUM", "Malicious": "maximum security finding HIGH/CRITICAL", "Error": "invalid/missing report or execution failure"},
            "semgrep": {"Safe": "no results or INFO-only results", "Warning": "at least one WARNING and no ERROR", "Malicious": "at least one ERROR", "Error": "invalid/missing report or scanner error"},
        },
        "freeze_note": "Mappings are fixed before manual ground-truth adjudication and must not be changed per case.",
    }
    (args.output / "label_mapping.json").write_text(json.dumps(label_mapping, indent=2) + "\n")

    tool_versions = {x["name"]: x for x in versions["scanners"]}
    manifest = {
        "freeze_id": "popularity-1000-five-scanner-static-v1",
        "frozen_at": datetime.now(timezone.utc).isoformat(),
        "dataset": "clawhub-unified-20260906 / clawhub_dataset_20260907",
        "sample_size": len(cohort_rows), "sampling_seed": "20260919",
        "sampling_method": "popularity ranking split into ten deciles; 100 deterministic selections per decile",
        "strict_version_cohort": sum(x["strict_version_comparison_eligible"] == "true" for x in cohort_rows),
        "snapshot_fallback_cohort": sum(x["strict_version_comparison_eligible"] == "false" for x in cohort_rows),
        "scanner_runs": len(report_rows), "statuses": {k: dict(v) for k, v in statuses.items()},
        "run_started_at": min(started),
        "run_finished_at": datetime.fromtimestamp(max(finished), timezone.utc).isoformat(),
        "safety_mode": "offline/static; no target dependency installation; no target script or MCP server execution",
        "scanner_versions": tool_versions,
        "command_templates": command_templates,
        "source_artifacts": {
            "sample_csv": {"path": str(args.sample), "sha256": sha256(args.sample)},
            "worktree_manifest": {"path": str(args.worktrees / "manifest.json"), "sha256": sha256(args.worktrees / "manifest.json")},
            "versions_json": {"path": str(args.versions), "sha256": sha256(args.versions)},
        },
    }
    (args.output / "run_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    readme = f"""# Frozen experiment popularity 1000 five scanner static v1

This directory freezes the inputs, configurations, mappings, and result hashes for the 1,000-skill five-scanner experiment. Raw reports remain in `{args.results}` and are referenced by checksum rather than duplicated.

## Cohorts

- Total sampled skills: {len(cohort_rows)}
- Strict version-comparable skills: {manifest['strict_version_cohort']}
- Latest-snapshot SKILL.md fallbacks: {manifest['snapshot_fallback_cohort']}
- Scanner runs: {len(report_rows)} completed; no Error status is mapped to Safe.

The fallback cohort must not be used for strict same-version accuracy comparisons unless content equivalence is independently verified. It may be used for exploratory finding analysis when clearly marked.

## Files

- `run_manifest.json`: dataset, versions, commands, run interval, safety mode, and source hashes.
- `label_mapping.json`: frozen native-to-common label mapping.
- `cohort_manifest.csv`: exact scanned content hashes and cohort eligibility.
- `snapshot_fallback_exclusions.csv`: the 88 non-strict cases.
- `report_checksums.csv`: all 5,000 report and metadata hashes.
- `MANIFEST.sha256`: hashes for the files in this frozen directory.
"""
    (args.output / "README.md").write_text(readme)
    files = sorted(p for p in args.output.iterdir() if p.is_file() and p.name != "MANIFEST.sha256")
    (args.output / "MANIFEST.sha256").write_text("".join(f"{sha256(p)}  {p.name}\n" for p in files))
    print(json.dumps({"freeze_id": manifest["freeze_id"], "samples": len(cohort_rows),
                      "strict": manifest["strict_version_cohort"], "fallback": manifest["snapshot_fallback_cohort"],
                      "reports": len(report_rows)}, indent=2))


if __name__ == "__main__":
    main()
