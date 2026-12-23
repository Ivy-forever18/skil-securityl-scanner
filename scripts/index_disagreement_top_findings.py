#!/usr/bin/env python3
"""Index highest-severity findings on the alerting side of each pair."""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path

from analyze_skilltrustbench_false_positives import SEVERITY, parse_findings

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/disagreement_guided_v1"
SKILL_DIRS = {
    "skilltrustbench_full_5520": ROOT / "data/derived/benchmark_full/skills",
    "skillsbench_1650": ROOT / "data/derived/skillsbench_1650/skills",
    "malskillbench": ROOT / "data/derived/malskillbench/skills",
}


def resolve_source(dataset: str, case_id: str, reported: str) -> Path | None:
    if not reported:
        return None
    base = (SKILL_DIRS[dataset] / case_id).resolve()
    parts = Path(reported).parts
    if case_id in parts:
        parts = parts[parts.index(case_id) + 1 :]
    elif Path(reported).is_absolute():
        return None
    candidate = (base / Path(*parts)).resolve()
    return candidate if (candidate == base or base in candidate.parents) and candidate.is_file() else None


def excerpt(path: Path | None, line: str) -> str:
    if path is None:
        return ""
    try:
        number = int(line)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (ValueError, OSError):
        return ""
    if not 1 <= number <= len(lines):
        return ""
    return "\n".join(f"{i + 1}: {lines[i]}" for i in range(max(0, number - 2), min(len(lines), number + 1)))[:1500]


def main() -> None:
    pair_rows = list(csv.DictReader((OUT / "disagreement_pairs.csv").open(newline="", encoding="utf-8")))
    selected = {}
    for row in pair_rows:
        key = row["dataset"], row["case_id"], row["alerting_scanner"]
        selected[key] = row["alerting_report_path"]
    findings_out = []
    case_index = {}
    for key, report_path in sorted(selected.items()):
        dataset, case_id, scanner = key
        report = json.loads(Path(report_path).read_text(encoding="utf-8"))
        findings = parse_findings(scanner, report)
        if not findings:
            raise ValueError(f"Alerting result has no findings: {key}")
        ranked = [SEVERITY.get(str(f["severity"]).upper(), -1) for f in findings]
        highest = max(ranked)
        top = [f for f, rank in zip(findings, ranked) if rank == highest]
        case_index[key] = len(top)
        for n, finding in enumerate(top, 1):
            line = finding["line"]
            if scanner == "skillspector" and not line:
                issue = next((x for x in report.get("issues", []) if str(x.get("id") or x.get("rule_id") or "unknown") == finding["rule_id"] and str(x.get("severity") or "").upper() == str(finding["severity"]).upper()), None)
                if issue:
                    line = str((issue.get("location") or {}).get("start_line") or "")
            source = resolve_source(dataset, case_id, finding["file_path"])
            findings_out.append({
                "dataset": dataset,
                "case_id": case_id,
                "scanner": scanner,
                "top_finding_id": f"{dataset}:{case_id}:{scanner}:top{n}",
                "highest_rank": highest,
                "severity": finding["severity"],
                "rule_id": finding["rule_id"],
                "title": finding["title"],
                "reported_file": finding["file_path"],
                "reported_line": line,
                "resolved_source": str(source) if source else "",
                "source_excerpt": excerpt(source, line),
                "native_evidence": finding["evidence"][:1500],
                "report_path": report_path,
                "source_status": "located_with_line" if excerpt(source, line) else "file_only" if source else "unresolved",
            })
    fields = list(findings_out[0])
    with (OUT / "top_findings.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(findings_out)
    links = []
    for row in pair_rows:
        key = row["dataset"], row["case_id"], row["alerting_scanner"]
        links.append({
            "dataset": row["dataset"],
            "case_id": row["case_id"],
            "pair": row["pair"],
            "alerting_scanner": row["alerting_scanner"],
            "safe_scanner": row["safe_scanner"],
            "top_finding_count": case_index[key],
            "top_finding_ids": "|".join(f"{row['dataset']}:{row['case_id']}:{row['alerting_scanner']}:top{n}" for n in range(1, case_index[key] + 1)),
        })
    with (OUT / "pair_top_finding_links.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(links[0]))
        writer.writeheader()
        writer.writerows(links)
    status = defaultdict(int)
    for row in findings_out:
        status[row["source_status"]] += 1
    (OUT / "top_finding_summary.json").write_text(json.dumps({
        "unique_alerting_scanner_cases": len(selected),
        "top_findings_including_ties": len(findings_out),
        "source_status": dict(status),
        "note": "A reported top finding is not necessarily executable code. Missing source location or line is retained explicitly; no inferred source match is presented as verified.",
    }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
