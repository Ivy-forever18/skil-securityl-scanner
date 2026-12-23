#!/usr/bin/env python3
"""Build the phase-2 disagreement set from normalized scanner results.

Missing scanner outputs are recorded as unavailable; they are never converted
to Safe. Categories are intentionally multi-label so a Safe-vs-Malicious case
is both a complete class disagreement and a one-tool-risk report.
"""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "results" / "full" / "normalized_results.csv"
OUTPUT = ROOT / "results" / "phase2"
LABEL_RANK = {"Safe": 0, "Warning": 1, "Malicious": 2}
SEVERITY_RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def load_rows() -> dict[str, dict[str, dict]]:
    by_case: dict[str, dict[str, dict]] = defaultdict(dict)
    with INPUT.open(encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            row["risk_labels"] = json.loads(row["risk_labels"])
            row["finding_codes"] = json.loads(row["finding_codes"])
            by_case[row["case_id"]][row["scanner"]] = row
    return by_case


def write_csv(path: Path, rows: list[dict]) -> None:
    fields = [
        "case_id", "truth", "risk_labels", "skillfortify_label", "skillfortify_severity",
        "skillspector_static_label", "skillspector_static_severity", "skillspector_score",
        "snyk_agent_scan_status", "skillspector_llm_status", "categories", "primary_category",
        "severity_gap", "skillfortify_findings", "skillspector_static_findings",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            encoded = dict(row)
            for key in ("risk_labels", "categories", "skillfortify_findings", "skillspector_static_findings"):
                encoded[key] = json.dumps(encoded[key], ensure_ascii=False)
            writer.writerow(encoded)


def write_blind_review_queue(path: Path, rows: list[dict]) -> None:
    """Write reviewer evidence without exposing benchmark ground truth."""
    fields = [
        "review_priority", "case_id", "skillfortify_label", "skillfortify_severity",
        "skillspector_static_label", "skillspector_static_severity", "skillspector_score",
        "categories", "severity_gap", "skillfortify_findings", "skillspector_static_findings",
        "snyk_agent_scan_status", "skillspector_llm_status",
    ]
    ordered = sorted(
        rows,
        key=lambda r: (
            0 if "category_completely_different" in r["categories"] else 1,
            0 if "only_one_tool_reports_risk" in r["categories"] else 1,
            -r["severity_gap"],
            r["case_id"],
        ),
    )
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for priority, row in enumerate(ordered, start=1):
            item = {key: row[key] for key in fields if key in row}
            item["review_priority"] = priority
            for key in ("categories", "skillfortify_findings", "skillspector_static_findings"):
                item[key] = json.dumps(item[key], ensure_ascii=False)
            writer.writerow(item)


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    by_case = load_rows()
    extracted = []
    for case_id, scanners in sorted(by_case.items()):
        fortify = scanners["skillfortify"]
        spector = scanners["skillspector_static"]
        f_label, s_label = fortify["normalized_label"], spector["normalized_label"]
        f_severity, s_severity = fortify["raw_label"], spector["raw_label"]
        risk_f, risk_s = f_label != "Safe", s_label != "Safe"
        categories: list[str] = []

        if f_label == s_label == "Safe":
            categories.append("pairwise_consensus_safe")
        if f_label == s_label == "Malicious":
            categories.append("pairwise_consensus_malicious")
        if risk_f != risk_s:
            categories.append("only_one_tool_reports_risk")
        if {f_label, s_label} == {"Safe", "Malicious"}:
            categories.append("category_completely_different")
        elif f_label != s_label:
            categories.append("category_adjacent_difference")
        severity_gap = abs(SEVERITY_RANK.get(f_severity, 0) - SEVERITY_RANK.get(s_severity, 0))
        if f_label == s_label and f_label != "Safe" and severity_gap:
            categories.append("same_category_severity_different")
        if not categories:
            categories.append("pairwise_other")

        primary = next(
            category for category in (
                "category_completely_different",
                "only_one_tool_reports_risk",
                "category_adjacent_difference",
                "same_category_severity_different",
                "pairwise_consensus_malicious",
                "pairwise_consensus_safe",
                "pairwise_other",
            ) if category in categories
        )
        extracted.append({
            "case_id": case_id,
            "truth": fortify["truth"],
            "risk_labels": fortify["risk_labels"],
            "skillfortify_label": f_label,
            "skillfortify_severity": f_severity,
            "skillspector_static_label": s_label,
            "skillspector_static_severity": s_severity,
            "skillspector_score": spector["score"],
            "snyk_agent_scan_status": "blocked_missing_SNYK_TOKEN",
            "skillspector_llm_status": "blocked_missing_provider_credentials",
            "categories": categories,
            "primary_category": primary,
            "severity_gap": severity_gap,
            "skillfortify_findings": fortify["finding_codes"],
            "skillspector_static_findings": spector["finding_codes"],
        })

    write_csv(OUTPUT / "case_matrix.csv", extracted)
    for category in sorted({c for row in extracted for c in row["categories"]}):
        write_csv(OUTPUT / f"{category}.csv", [row for row in extracted if category in row["categories"]])
    disagreement_rows = [row for row in extracted if "pairwise_consensus_safe" not in row["categories"] and "pairwise_consensus_malicious" not in row["categories"]]
    write_csv(OUTPUT / "pairwise_disagreement_set.csv", disagreement_rows)
    write_blind_review_queue(OUTPUT / "blind_review_queue.csv", disagreement_rows)

    summary = {
        "scope": "Two evaluated scanners: SkillFortify and SkillSpector static; Snyk and SkillSpector LLM unavailable.",
        "total_cases": len(extracted),
        "pairwise_consensus_cases": sum(row["skillfortify_label"] == row["skillspector_static_label"] for row in extracted),
        "pairwise_disagreement_cases": len(disagreement_rows),
        "category_counts_multi_label": dict(sorted(Counter(c for row in extracted for c in row["categories"]).items())),
        "primary_category_counts": dict(sorted(Counter(row["primary_category"] for row in extracted).items())),
        "unavailable_comparisons": {
            "all_three_tool_consensus": "blocked: Snyk Agent Scan has no SNYK_TOKEN",
            "static_llm_conflict": "blocked: no configured LLM provider credential",
        },
    }
    (OUTPUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
