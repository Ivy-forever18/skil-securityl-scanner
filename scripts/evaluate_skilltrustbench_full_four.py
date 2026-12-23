#!/usr/bin/env python3
"""Enumerate every FP and TN for the four static SkillTrustBench scanners."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from analyze_skilltrustbench_false_positives import normalized_label, parse_findings


ROOT = Path(__file__).resolve().parents[1]
SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco")


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({
                key: value.replace("\0", "\\0") if isinstance(value, str) else value
                for key, value in row.items()
            })


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, default=ROOT / "data/raw/case_metadata.jsonl")
    parser.add_argument("--reports", type=Path, default=ROOT / "results/skilltrustbench_full_5520")
    parser.add_argument("--output", type=Path, default=ROOT / "results/skilltrustbench_full_5520/evaluation")
    args = parser.parse_args()

    cases = [json.loads(line) for line in args.metadata.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(cases) != 5520 or len({case["id"] for case in cases}) != len(cases):
        raise ValueError("Expected 5,520 distinct SkillTrustBench cases")

    expected = len(cases) * len(SCANNERS)
    missing = [
        f"{case['id']}:{scanner}"
        for case in cases
        for scanner in SCANNERS
        if not (args.reports / scanner / f"{case['id']}.meta.json").is_file()
    ]
    if missing:
        raise RuntimeError(f"Scan unfinished: {len(missing)}/{expected} missing metadata; first: {missing[:8]}")

    predictions: list[dict] = []
    false_positives: list[dict] = []
    true_negatives: list[dict] = []
    fp_findings: list[dict] = []
    rule_cases: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    rule_counts: Counter[tuple[str, str, str]] = Counter()
    case_predictions: dict[str, dict[str, str]] = defaultdict(dict)

    for case in sorted(cases, key=lambda item: item["id"]):
        case_id = case["id"]
        for scanner in SCANNERS:
            report_path = args.reports / scanner / f"{case_id}.json"
            meta_path = args.reports / scanner / f"{case_id}.meta.json"
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            status = meta.get("status", "error")
            report: dict = {}
            findings: list[dict] = []
            if status == "completed":
                try:
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                    label, native = normalized_label(scanner, report)
                    findings = parse_findings(scanner, report)
                    error = "" if label != "Error" else "scanner reported an internal error"
                except Exception as exc:
                    label, native, error = "Error", "", str(exc)
            else:
                label, native, error = "Error", "", str(meta.get("error") or status)

            row = {
                "case_id": case_id,
                "scanner": scanner,
                "ground_truth": case["judgment"],
                "prediction": label,
                "native_severity": native,
                "finding_count": len(findings),
                "status": status,
                "exit_code": meta.get("exit_code"),
                "source": case.get("source", ""),
                "base_category": case.get("base_category", ""),
                "primary_pattern": case.get("primary_pattern") or "",
                "risk_labels": "|".join(case.get("risk_labels") or []),
                "report_path": str(report_path.resolve()),
                "meta_path": str(meta_path.resolve()),
                "error": error,
            }
            predictions.append(row)
            if case["judgment"] != "normal":
                continue
            case_predictions[case_id][scanner] = label
            if label in {"Warning", "Malicious"}:
                false_positives.append(row)
                for index, finding in enumerate(findings, 1):
                    fp_findings.append({**row, "finding_index": index, **finding})
                    key = (scanner, finding["rule_id"], finding["severity"])
                    rule_cases[key].add(case_id)
                    rule_counts[key] += 1
            elif label == "Safe":
                true_negatives.append(row)

    normal_cases = [case for case in sorted(cases, key=lambda item: item["id"]) if case["judgment"] == "normal"]
    matrix = [
        {
            "case_id": case["id"],
            "base_category": case.get("base_category", ""),
            "source": case.get("source", ""),
            **{scanner: case_predictions[case["id"]].get(scanner, "Error") for scanner in SCANNERS},
            "fp_scanners": "|".join(
                scanner for scanner in SCANNERS
                if case_predictions[case["id"]].get(scanner) in {"Warning", "Malicious"}
            ),
            "tn_scanners": "|".join(
                scanner for scanner in SCANNERS if case_predictions[case["id"]].get(scanner) == "Safe"
            ),
        }
        for case in normal_cases
    ]
    rules = [
        {
            "scanner": scanner,
            "rule_id": rule_id,
            "severity": severity,
            "finding_count": count,
            "fp_case_count": len(rule_cases[(scanner, rule_id, severity)]),
            "example_case_ids": "|".join(sorted(rule_cases[(scanner, rule_id, severity)])[:10]),
        }
        for (scanner, rule_id, severity), count in rule_counts.most_common()
    ]

    args.output.mkdir(parents=True, exist_ok=True)
    write_csv(args.output / "all_predictions.csv", predictions, list(predictions[0]))
    write_csv(args.output / "false_positives.csv", false_positives, list(predictions[0]))
    write_csv(args.output / "true_negatives.csv", true_negatives, list(predictions[0]))
    write_csv(args.output / "false_positive_findings.csv", fp_findings,
              list(fp_findings[0]) if fp_findings else list(predictions[0]) + ["finding_index", "rule_id"])
    write_csv(args.output / "normal_case_matrix.csv", matrix, list(matrix[0]))
    write_csv(args.output / "false_positive_rules.csv", rules,
              list(rules[0]) if rules else ["scanner", "rule_id", "severity", "finding_count", "fp_case_count", "example_case_ids"])

    summary = {
        "dataset_cases": len(cases),
        "normal_cases": len(normal_cases),
        "scanner_case_tasks": expected,
        "definition": "For ground_truth=normal: Warning/Malicious=FP, Safe=TN, Error=unclassified; suspicious and malicious cases excluded.",
        "by_scanner": {},
        "normal_cases_any_fp": sum(bool(row["fp_scanners"]) for row in matrix),
        "normal_cases_all_four_tn": sum(len(row["tn_scanners"].split("|")) == len(SCANNERS) for row in matrix),
    }
    for scanner in SCANNERS:
        scanner_rows = [row for row in predictions if row["scanner"] == scanner]
        fp = sum(row["scanner"] == scanner for row in false_positives)
        tn = sum(row["scanner"] == scanner for row in true_negatives)
        normal_error = len(normal_cases) - fp - tn
        summary["by_scanner"][scanner] = {
            "completed": sum(row["status"] == "completed" for row in scanner_rows),
            "scan_errors": sum(row["prediction"] == "Error" for row in scanner_rows),
            "false_positives": fp,
            "true_negatives": tn,
            "normal_errors": normal_error,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        }
    (args.output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# SkillTrustBench full 5,520: false positives and true negatives", "",
        summary["definition"], "",
        "| Scanner | FP | TN | Normal errors | FPR (valid normal) |",
        "|---|---:|---:|---:|---:|",
    ]
    for scanner, item in summary["by_scanner"].items():
        fpr = "NA" if item["false_positive_rate"] is None else f"{item['false_positive_rate']:.1%}"
        lines.append(f"| {scanner} | {item['false_positives']} | {item['true_negatives']} | {item['normal_errors']} | {fpr} |")
    lines += [
        "", f"Normal cases flagged by at least one scanner: {summary['normal_cases_any_fp']} / {len(normal_cases)}.",
        f"Normal cases marked Safe by all four: {summary['normal_cases_all_four_tn']} / {len(normal_cases)}.",
        "", "Complete case-level lists: `false_positives.csv`, `true_negatives.csv`, `normal_case_matrix.csv`.",
        "All native findings underlying FP calls: `false_positive_findings.csv`; grouped rules: `false_positive_rules.csv`.",
    ]
    (args.output / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
