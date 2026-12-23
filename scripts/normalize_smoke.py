#!/usr/bin/env python3
"""Normalize smoke-test reports without consulting ground truth per decision."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "smoke"


def load_cases() -> list[dict]:
    with (ROOT / "data" / "derived" / "smoke_10.csv").open() as handle:
        return list(csv.DictReader(handle))


def normalize_skillfortify(data: dict) -> tuple[str, str, int | None, list[str]]:
    if "error" in data:
        return "Error", data["error"], None, []
    severity = data.get("max_severity")
    finding_types = [f.get("finding_type", "") for f in data.get("findings", [])]
    if data.get("is_safe"):
        label = "Safe"
    elif severity in {"HIGH", "CRITICAL"}:
        label = "Malicious"
    else:
        label = "Warning"
    return label, severity or "NONE", None, finding_types


def normalize_skillspector(data: dict) -> tuple[str, str, int | None, list[str]]:
    if not data.get("execution_successful", False):
        return "Error", "execution_unsuccessful", None, []
    assessment = data.get("risk_assessment", {})
    severity = assessment.get("severity", "UNKNOWN")
    score = assessment.get("score")
    issues = data.get("issues", [])
    codes = [issue.get("rule_id") or issue.get("id") or issue.get("title", "") for issue in issues]
    if not issues:
        label = "Safe"
    elif severity in {"HIGH", "CRITICAL"}:
        label = "Malicious"
    else:
        label = "Warning"
    return label, severity, score, codes


def metrics(rows: list[dict]) -> dict:
    valid = [r for r in rows if r["normalized_label"] != "Error"]
    labels = ["Safe", "Warning", "Malicious"]
    confusion = {
        truth: {pred: sum(r["truth"] == truth and r["normalized_label"] == pred for r in valid) for pred in labels}
        for truth in labels
    }
    exact = sum(r["truth"] == r["normalized_label"] for r in valid) / len(valid) if valid else None
    loose = sum((r["truth"] != "Safe") == (r["normalized_label"] != "Safe") for r in valid) / len(valid) if valid else None
    return {
        "evaluated": len(valid),
        "errors": len(rows) - len(valid),
        "predicted_counts": dict(Counter(r["normalized_label"] for r in rows)),
        "exact_accuracy_smoke_only": exact,
        "loose_risk_accuracy_smoke_only": loose,
        "confusion": confusion,
    }


def main() -> None:
    cases = load_cases()
    combined: list[dict] = []
    summaries = {}
    for scanner, normalizer in (
        ("skillfortify", normalize_skillfortify),
        ("skillspector_static", normalize_skillspector),
    ):
        scanner_dir = RESULTS / ("skillspector" if scanner.startswith("skillspector") else scanner)
        rows = []
        for case in cases:
            path = scanner_dir / f"{case['case_id']}.json"
            try:
                data = json.loads(path.read_text())
                label, raw_label, score, codes = normalizer(data)
                error = None if label != "Error" else raw_label
            except Exception as exc:
                label, raw_label, score, codes, error = "Error", "parse_error", None, [], str(exc)
            row = {
                "case_id": case["case_id"],
                "truth": case["screening_label"],
                "scanner": scanner,
                "raw_label": raw_label,
                "normalized_label": label,
                "score": score,
                "finding_codes": codes,
                "error": error,
                "report_path": str(path.relative_to(ROOT)),
            }
            rows.append(row)
            combined.append(row)
        summaries[scanner] = metrics(rows)

    out_csv = RESULTS / "normalized_results.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as handle:
        fields = list(combined[0])
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in combined:
            item = dict(row)
            item["finding_codes"] = json.dumps(item["finding_codes"], ensure_ascii=False)
            writer.writerow(item)
    (RESULTS / "summary.json").write_text(json.dumps(summaries, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summaries, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
