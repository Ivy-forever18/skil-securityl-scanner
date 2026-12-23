#!/usr/bin/env python3
"""Evaluate five scanner reports on a labeled SkillTrustBench cohort."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from analyze_skilltrustbench_false_positives import SCANNERS, normalized_label, parse_findings


LABEL_MAP = {"normal": "Safe", "suspicious": "Warning", "malicious": "Malicious"}
PREDICTIONS = ("Safe", "Warning", "Malicious")


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)

    cases = [json.loads(line) for line in args.sample.read_text(encoding="utf-8").splitlines() if line.strip()]
    rows: list[dict] = []
    for case in cases:
        truth = LABEL_MAP[case["judgment"]]
        for scanner in SCANNERS:
            report_path = args.reports / scanner / f"{case['id']}.json"
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
                prediction, native = normalized_label(scanner, report)
                finding_count = len(parse_findings(scanner, report))
                error = "" if prediction != "Error" else "scanner reported an error"
            except Exception as exc:
                prediction, native, finding_count, error = "Error", "", 0, str(exc)
            rows.append({
                "case_id": case["id"], "judgment": case["judgment"], "truth": truth,
                "scanner": scanner, "prediction": prediction, "native_severity": native,
                "finding_count": finding_count, "risk_labels": "|".join(case.get("risk_labels", [])),
                "base_category": case.get("base_category", ""), "source": case.get("source", ""),
                "included_in_pilot_150": case.get("included_in_pilot_150", False),
                "report_path": str(report_path), "error": error,
            })

    metrics, confusion_rows, summaries = [], [], {}
    for scanner in SCANNERS:
        scanner_rows = [row for row in rows if row["scanner"] == scanner]
        valid = [row for row in scanner_rows if row["prediction"] != "Error"]
        errors = [row for row in scanner_rows if row["prediction"] == "Error"]
        confusion = {
            truth: {prediction: sum(row["truth"] == truth and row["prediction"] == prediction for row in valid) for prediction in PREDICTIONS}
            for truth in PREDICTIONS
        }
        for truth in PREDICTIONS:
            for prediction in PREDICTIONS:
                confusion_rows.append({"scanner": scanner, "truth": truth, "prediction": prediction, "count": confusion[truth][prediction]})

        normal_valid = [row for row in valid if row["judgment"] == "normal"]
        malicious_valid = [row for row in valid if row["judgment"] == "malicious"]
        suspicious_valid = [row for row in valid if row["judgment"] == "suspicious"]
        normal_errors = sum(row["judgment"] == "normal" for row in errors)
        malicious_errors = sum(row["judgment"] == "malicious" for row in errors)
        normal_total = sum(row["judgment"] == "normal" for row in scanner_rows)
        malicious_total = sum(row["judgment"] == "malicious" for row in scanner_rows)
        tn = sum(row["prediction"] == "Safe" for row in normal_valid)
        fp = sum(row["prediction"] in {"Warning", "Malicious"} for row in normal_valid)
        fn = sum(row["prediction"] == "Safe" for row in malicious_valid)
        tp = sum(row["prediction"] in {"Warning", "Malicious"} for row in malicious_valid)
        strict_malicious_tp = sum(row["prediction"] == "Malicious" for row in malicious_valid)
        metric = {
            "scanner": scanner, "cohort": len(scanner_rows), "evaluated": len(valid), "errors": len(errors),
            "normal_evaluated": len(normal_valid), "normal_errors": normal_errors,
            "malicious_evaluated": len(malicious_valid), "malicious_errors": malicious_errors,
            "tp_risk_detected": tp, "tn": tn, "fp": fp, "fn": fn,
            "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
            "conservative_miss_rate_fn_plus_error": ratio(fn + malicious_errors, malicious_total),
            "risk_precision": ratio(tp, tp + fp), "risk_recall": ratio(tp, tp + fn),
            "strict_malicious_recall": ratio(strict_malicious_tp, len(malicious_valid)),
            "exact_three_class_accuracy": ratio(sum(row["truth"] == row["prediction"] for row in valid), len(valid)),
            "suspicious_safe": sum(row["prediction"] == "Safe" for row in suspicious_valid),
            "suspicious_warning": sum(row["prediction"] == "Warning" for row in suspicious_valid),
            "suspicious_malicious": sum(row["prediction"] == "Malicious" for row in suspicious_valid),
        }
        metrics.append(metric)
        summaries[scanner] = {
            **metric,
            "predicted_counts": dict(Counter(row["prediction"] for row in scanner_rows)),
            "errors_by_truth": dict(Counter(row["truth"] for row in errors)),
            "confusion": confusion,
        }

    write_csv(args.output / "predictions.csv", rows, list(rows[0]))
    write_csv(args.output / "confusion_long.csv", confusion_rows, ["scanner", "truth", "prediction", "count"])
    write_csv(args.output / "metrics.csv", metrics, list(metrics[0]))
    payload = {
        "cohort": len(cases),
        "label_counts": dict(Counter(case["judgment"] for case in cases)),
        "strict_binary_definition": "normal is negative; malicious is positive; suspicious is excluded; Error is reported separately",
        "scanner_metrics": summaries,
    }
    (args.output / "summary.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# SkillTrustBench-600 five-scanner confusion matrices", "",
        "Strict binary FP/FN metrics use only `normal` and `malicious`; `suspicious` and `Error` are reported separately.", "",
        "| Scanner | Evaluated | Error | FP / normal | FPR | FN / malicious | FNR | Malicious Error | FN+Error rate | Risk precision | Risk recall | Malicious-only recall |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in metrics:
        pct = lambda value: "NA" if value is None else f"{100 * value:.1f}%"
        lines.append(
            f"| {row['scanner']} | {row['evaluated']} | {row['errors']} | {row['fp']} / {row['normal_evaluated']} | {pct(row['false_positive_rate'])} | "
            f"{row['fn']} / {row['malicious_evaluated']} | {pct(row['false_negative_rate'])} | {row['malicious_errors']} | "
            f"{pct(row['conservative_miss_rate_fn_plus_error'])} | {pct(row['risk_precision'])} | "
            f"{pct(row['risk_recall'])} | {pct(row['strict_malicious_recall'])} |"
        )
    lines += ["", "## Three-class confusion matrices", ""]
    for scanner in SCANNERS:
        lines += [f"### {scanner}", "", "| Truth \\ Prediction | Safe | Warning | Malicious |", "|---|---:|---:|---:|"]
        matrix = summaries[scanner]["confusion"]
        lines += [f"| {truth} | {matrix[truth]['Safe']} | {matrix[truth]['Warning']} | {matrix[truth]['Malicious']} |" for truth in PREDICTIONS]
        lines.append("")
    (args.output / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
