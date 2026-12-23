#!/usr/bin/env python3
"""Normalize and evaluate the frozen 150-case static scanner run."""

from __future__ import annotations

import csv
import json
import statistics
from collections import Counter
from pathlib import Path

from normalize_smoke import normalize_skillfortify, normalize_skillspector
from normalize_agentseal import normalize_agentseal


ROOT = Path(__file__).resolve().parents[1]
RESULT_ROOT = ROOT / "results" / "full"
LABELS = ["Safe", "Warning", "Malicious"]


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def classification_metrics(rows: list[dict]) -> dict:
    valid = [r for r in rows if r["normalized_label"] != "Error"]
    confusion = {
        truth: {pred: sum(r["truth"] == truth and r["normalized_label"] == pred for r in valid) for pred in LABELS}
        for truth in LABELS
    }
    per_class = {}
    for label in LABELS:
        tp = confusion[label][label]
        fp = sum(confusion[truth][label] for truth in LABELS if truth != label)
        fn = sum(confusion[label][pred] for pred in LABELS if pred != label)
        precision = ratio(tp, tp + fp)
        recall = ratio(tp, tp + fn)
        f1 = ratio(2 * tp, 2 * tp + fp + fn)
        per_class[label] = {"precision": precision, "recall": recall, "f1": f1, "support": tp + fn}

    macro_f1 = statistics.mean(m["f1"] for m in per_class.values() if m["f1"] is not None)
    tp = sum(r["truth"] != "Safe" and r["normalized_label"] != "Safe" for r in valid)
    tn = sum(r["truth"] == "Safe" and r["normalized_label"] == "Safe" for r in valid)
    fp = sum(r["truth"] == "Safe" and r["normalized_label"] != "Safe" for r in valid)
    fn = sum(r["truth"] != "Safe" and r["normalized_label"] == "Safe" for r in valid)
    loose = {
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }
    risk_breakdown = {}
    for code in [f"T{i:02d}" for i in range(1, 10)]:
        matching = [r for r in valid if code in r["risk_labels"]]
        risk_breakdown[code] = {
            "support": len(matching),
            "risk_positive_recall": ratio(sum(r["normalized_label"] != "Safe" for r in matching), len(matching)),
            "malicious_block_recall": ratio(sum(r["normalized_label"] == "Malicious" for r in matching), len(matching)),
        }
    return {
        "evaluated": len(valid),
        "errors": len(rows) - len(valid),
        "predicted_counts": dict(Counter(r["normalized_label"] for r in rows)),
        "accuracy": ratio(sum(r["truth"] == r["normalized_label"] for r in valid), len(valid)),
        "macro_f1": macro_f1,
        "per_class": per_class,
        "confusion": confusion,
        "loose_risk_track": loose,
        "risk_label_breakdown": risk_breakdown,
    }


def durations(scanner_dir: Path) -> dict:
    with (scanner_dir / "runs.csv").open() as handle:
        rows = list(csv.reader(handle))
    values = [int(row[2]) for row in rows]
    return {
        "count": len(values),
        "total_seconds": sum(values),
        "median_seconds": statistics.median(values),
        "max_seconds": max(values),
    }


def agentseal_duration() -> dict:
    report = json.loads((RESULT_ROOT / "agentseal" / "agentseal_report.json").read_text())
    return {
        "count": len(report["skill_results"]),
        "total_seconds": report["duration_seconds"],
        "median_seconds": None,
        "max_seconds": None,
        "note": "single 150-package guard run; file-level results are aggregated per package",
    }


def main() -> None:
    cases = [json.loads(line) for line in (ROOT / "data" / "derived" / "sample_150.jsonl").read_text().splitlines()]
    combined = []
    summary = {}
    configs = [
        ("skillfortify", RESULT_ROOT / "skillfortify", normalize_skillfortify),
        ("skillspector_static", RESULT_ROOT / "skillspector", normalize_skillspector),
        ("agentseal", RESULT_ROOT / "agentseal" / "cases", normalize_agentseal),
    ]
    for scanner, scanner_dir, normalizer in configs:
        rows = []
        for case in cases:
            path = scanner_dir / f"{case['id']}.json"
            try:
                data = json.loads(path.read_text())
                label, raw_label, score, codes = normalizer(data)
                error = None if label != "Error" else raw_label
            except Exception as exc:
                label, raw_label, score, codes, error = "Error", "parse_error", None, [], str(exc)
            row = {
                "case_id": case["id"],
                "truth": case["screening_label"],
                "risk_labels": case.get("risk_labels", []),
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
        summary[scanner] = classification_metrics(rows)
        summary[scanner]["duration"] = agentseal_duration() if scanner == "agentseal" else durations(scanner_dir)

    with (RESULT_ROOT / "normalized_results.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = list(combined[0])
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in combined:
            item = dict(row)
            item["risk_labels"] = json.dumps(item["risk_labels"], ensure_ascii=False)
            item["finding_codes"] = json.dumps(item["finding_codes"], ensure_ascii=False)
            writer.writerow(item)
    (RESULT_ROOT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
