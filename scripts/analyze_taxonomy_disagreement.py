#!/usr/bin/env python3
"""Analyze scanner disagreement through provisional evidence-taxonomy themes."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco", "semgrep")


def write_csv(path: Path, rows: list[dict[str, object]], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader(); writer.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--coded-findings", type=Path, required=True)
    ap.add_argument("--verdicts", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(); args.output.mkdir(parents=True, exist_ok=True)

    verdicts: dict[str, dict[str, str]] = defaultdict(dict)
    strict: dict[str, bool] = {}
    with args.verdicts.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            verdicts[row["sample_id"]][row["scanner"]] = row["label"]
            strict[row["sample_id"]] = row["strict_version_comparison_eligible"].lower() == "true"
    findings: list[dict[str, str]] = []
    with args.coded_findings.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            findings.append(row)

    # Counts are finding-level; prevalence is deduplicated at sample/category/scanner.
    finding_counts = Counter((r["taxonomy_category_id"], r["scanner"]) for r in findings)
    sample_scanner_category = {(r["sample_id"], r["scanner"], r["taxonomy_category_id"]) for r in findings}
    samples_by_category = defaultdict(set)
    scanners_by_category_sample = defaultdict(lambda: defaultdict(set))
    for sample, scanner, category in sample_scanner_category:
        samples_by_category[category].add(sample)
        scanners_by_category_sample[category][sample].add(scanner)

    scanner_rows = []
    for category in sorted(samples_by_category):
        for scanner in SCANNERS:
            scanner_rows.append({
                "taxonomy_category_id": category, "scanner": scanner,
                "finding_count": finding_counts[(category, scanner)],
                "sample_count": sum((sample, scanner, category) in sample_scanner_category for sample in samples_by_category[category]),
                "category_sample_total": len(samples_by_category[category]),
            })
    write_csv(args.output / "category_by_scanner.csv", scanner_rows, list(scanner_rows[0]))

    prevalence_rows = []
    for category, samples in sorted(samples_by_category.items()):
        positive_counts = Counter(len(scanners_by_category_sample[category][sample]) for sample in samples)
        conflict = 0
        strict_conflict = 0
        for sample in samples:
            labels = set(verdicts.get(sample, {}).values())
            is_conflict = "Safe" in labels and "Malicious" in labels
            conflict += is_conflict
            strict_conflict += is_conflict and strict.get(sample, False)
        prevalence_rows.append({
            "taxonomy_category_id": category, "sample_count": len(samples),
            "one_scanner_samples": positive_counts[1], "two_or_more_scanner_samples": sum(n for k, n in positive_counts.items() if k >= 2),
            "safe_malicious_conflict_samples": conflict, "strict_safe_malicious_conflict_samples": strict_conflict,
            "scanner_coverage_histogram": json.dumps(dict(sorted(positive_counts.items())), ensure_ascii=False),
        })
    write_csv(args.output / "category_prevalence_and_conflict.csv", prevalence_rows, list(prevalence_rows[0]))

    lines = ["# Taxonomy-conditioned disagreement analysis", "",
             "This report counts observed scanner findings, not confirmed vulnerabilities. `R11` is an inspection-coverage limitation, not a danger category.", "",
             "| Category | Samples with evidence | Single-scanner | Safe–Malicious conflict |", "|---|---:|---:|---:|"]
    for row in prevalence_rows:
        lines.append(f"| {row['taxonomy_category_id']} | {row['sample_count']:,} | {row['one_scanner_samples']:,} | {row['safe_malicious_conflict_samples']:,} |")
    (args.output / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {"findings": len(findings), "categories": len(samples_by_category),
               "samples_with_any_taxonomy_evidence": len({r["sample_id"] for r in findings}),
               "note": "Category membership describes scanner-observed evidence themes; it does not establish correctness or harm."}
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
