#!/usr/bin/env python3
"""Aggregate AgentSeal Markdown findings into one result per Skill package."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "results" / "full" / "agentseal" / "agentseal_report.json"
OUTPUT = ROOT / "results" / "full" / "agentseal" / "cases"
VERDICT_RANK = {"safe": 0, "warning": 1, "danger": 2, "error": 3}


def normalize_agentseal(data: dict) -> tuple[str, str, int | None, list[str]]:
    verdict = data.get("verdict", "error")
    labels = {"safe": "Safe", "warning": "Warning", "danger": "Malicious"}
    finding_codes = [finding.get("title") or finding.get("category") or "finding" for finding in data.get("findings", [])]
    return labels.get(verdict, "Error"), verdict.upper(), None, finding_codes


def main() -> None:
    report = json.loads(REPORT.read_text())
    grouped: dict[str, list[dict]] = defaultdict(list)
    for item in report["skill_results"]:
        parts = Path(item["path"]).parts
        case_id = next((part for part in parts if part.startswith("case_")), None)
        if case_id is None:
            raise ValueError(f"could not determine case id: {item['path']}")
        grouped[case_id].append(item)

    OUTPUT.mkdir(parents=True, exist_ok=True)
    for case_id, files in grouped.items():
        worst = max(files, key=lambda item: VERDICT_RANK.get(item.get("verdict", "error"), 3))
        aggregate = {
            "case_id": case_id,
            "verdict": worst["verdict"],
            "findings": [finding for item in files for finding in item.get("findings", [])],
            "scanned_markdown_files": len(files),
            "worst_file": worst["path"],
            "file_results": files,
        }
        (OUTPUT / f"{case_id}.json").write_text(json.dumps(aggregate, ensure_ascii=False, indent=2) + "\n")
    if len(grouped) != 150:
        raise ValueError(f"expected 150 cases, found {len(grouped)}")
    print(json.dumps({"cases": len(grouped), "files": len(report["skill_results"]), "summary": report["summary"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
