#!/usr/bin/env python3
"""Create a strict three-scanner disagreement matrix and blind review queue."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "results" / "full" / "normalized_results.csv"
OUTPUT = ROOT / "results" / "phase2_three_tools"
SCANNERS = ("skillfortify", "skillspector_static", "agentseal")
RISK_LABELS = {"Warning", "Malicious"}
SEVERITY_RANK = {"NONE": 0, "SAFE": 0, "LOW": 1, "WARNING": 2, "MEDIUM": 2, "HIGH": 3, "DANGER": 3, "CRITICAL": 4}


def write_csv(path: Path, rows: list[dict], blind: bool = False) -> None:
    fields = [
        "case_id", "truth", "risk_labels", "skillfortify_label", "skillfortify_severity",
        "skillspector_static_label", "skillspector_static_severity", "skillspector_static_score",
        "agentseal_label", "agentseal_verdict", "agentseal_markdown_files",
        "categories", "primary_category", "static_severity_gap",
        "skillfortify_findings", "skillspector_static_findings", "agentseal_findings",
        "static_llm_status",
    ]
    if blind:
        fields.remove("truth")
        fields.remove("risk_labels")
        fields.insert(0, "review_priority")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for priority, row in enumerate(rows, start=1):
            item = dict(row)
            if blind:
                item["review_priority"] = priority
            for key in ("risk_labels", "categories", "skillfortify_findings", "skillspector_static_findings", "agentseal_findings"):
                if key in item:
                    item[key] = json.dumps(item[key], ensure_ascii=False)
            writer.writerow({key: item.get(key) for key in fields})


def main() -> None:
    by_case: dict[str, dict[str, dict]] = defaultdict(dict)
    with INPUT.open(encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            row["risk_labels"] = json.loads(row["risk_labels"])
            row["finding_codes"] = json.loads(row["finding_codes"])
            by_case[row["case_id"]][row["scanner"]] = row

    OUTPUT.mkdir(parents=True, exist_ok=True)
    rows = []
    for case_id, reports in sorted(by_case.items()):
        if set(reports) != set(SCANNERS):
            raise ValueError(f"missing scanner result for {case_id}: {set(reports)}")
        fortify, spector, agentseal = (reports[name] for name in SCANNERS)
        labels = [fortify["normalized_label"], spector["normalized_label"], agentseal["normalized_label"]]
        label_counts = Counter(labels)
        categories: list[str] = []
        if len(label_counts) == 1:
            categories.append(f"all_tools_consensus_{labels[0].lower()}")
        elif len(label_counts) == 2:
            categories.append("majority_minority_disagreement")
        else:
            categories.append("all_tools_category_completely_different")
        if "Safe" in label_counts and "Malicious" in label_counts:
            categories.append("safe_malicious_conflict")
        if sum(label in RISK_LABELS for label in labels) == 1:
            categories.append("only_one_tool_reports_risk")
        if fortify["normalized_label"] == spector["normalized_label"] != "Safe":
            gap = abs(SEVERITY_RANK.get(fortify["raw_label"], 0) - SEVERITY_RANK.get(spector["raw_label"], 0))
            if gap:
                categories.append("static_tools_same_category_severity_different")
        else:
            gap = None
        primary = next(category for category in (
            "all_tools_category_completely_different", "safe_malicious_conflict",
            "only_one_tool_reports_risk", "majority_minority_disagreement",
            "static_tools_same_category_severity_different",
            "all_tools_consensus_malicious", "all_tools_consensus_warning", "all_tools_consensus_safe",
        ) if category in categories)
        aggregate_path = ROOT / agentseal["report_path"]
        aggregate = json.loads(aggregate_path.read_text())
        rows.append({
            "case_id": case_id, "truth": fortify["truth"], "risk_labels": fortify["risk_labels"],
            "skillfortify_label": fortify["normalized_label"], "skillfortify_severity": fortify["raw_label"],
            "skillspector_static_label": spector["normalized_label"], "skillspector_static_severity": spector["raw_label"],
            "skillspector_static_score": spector["score"],
            "agentseal_label": agentseal["normalized_label"], "agentseal_verdict": agentseal["raw_label"],
            "agentseal_markdown_files": aggregate["scanned_markdown_files"],
            "categories": categories, "primary_category": primary, "static_severity_gap": gap,
            "skillfortify_findings": fortify["finding_codes"], "skillspector_static_findings": spector["finding_codes"],
            "agentseal_findings": agentseal["finding_codes"],
            "static_llm_status": "blocked_missing_provider_credentials",
        })
    write_csv(OUTPUT / "case_matrix.csv", rows)
    for category in sorted({c for r in rows for c in r["categories"]}):
        write_csv(OUTPUT / f"{category}.csv", [r for r in rows if category in r["categories"]])
    disagreements = [r for r in rows if not r["categories"][0].startswith("all_tools_consensus_")]
    ordered = sorted(disagreements, key=lambda r: (
        0 if "all_tools_category_completely_different" in r["categories"] else 1,
        0 if "safe_malicious_conflict" in r["categories"] else 1,
        0 if "only_one_tool_reports_risk" in r["categories"] else 1,
        r["case_id"],
    ))
    write_csv(OUTPUT / "three_tool_disagreement_set.csv", ordered)
    write_csv(OUTPUT / "blind_review_queue.csv", ordered, blind=True)
    summary = {
        "scanners": list(SCANNERS), "total_cases": len(rows),
        "three_tool_consensus_cases": len(rows) - len(disagreements),
        "three_tool_disagreement_cases": len(disagreements),
        "category_counts_multi_label": dict(sorted(Counter(c for r in rows for c in r["categories"]).items())),
        "primary_category_counts": dict(sorted(Counter(r["primary_category"] for r in rows).items())),
        "static_llm_conflict": "blocked: SkillSpector LLM provider credentials are not configured",
        "agentseal_aggregation": "worst verdict across every Markdown file discovered within each package",
    }
    (OUTPUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
