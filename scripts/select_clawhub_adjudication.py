#!/usr/bin/env python3
"""Select a diverse manual-adjudication queue from normalized scanner conflicts."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco", "semgrep")


def priority(row: dict[str, str]) -> tuple[int, int, int]:
    labels = [row[scanner] for scanner in SCANNERS]
    counts = Counter(labels)
    return (
        int(row["safe_malicious_conflict"] == "True"),
        int(row["distinct_labels"]),
        -max(counts.values()),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--matrix", type=Path, default=Path("results/clawhub_smoke/case_matrix.csv"))
    parser.add_argument("--normalized", type=Path, default=Path("results/clawhub_smoke/normalized_results.csv"))
    parser.add_argument("--limit", type=int, default=15)
    parser.add_argument("--output", type=Path, default=Path("data/derived/clawhub/adjudication_queue_15.csv"))
    args = parser.parse_args()

    with args.matrix.open(encoding="utf-8", newline="") as source:
        matrix = list(csv.DictReader(source))
    with args.normalized.open(encoding="utf-8", newline="") as source:
        normalized = list(csv.DictReader(source))
    evidence = {
        (row["publisher"], row["slug"], row["version"], row["scanner"]): row["finding_codes_json"]
        for row in normalized
    }

    candidates = sorted(matrix, key=priority, reverse=True)
    selected: list[dict[str, str]] = []
    patterns: Counter[tuple[str, ...]] = Counter()
    groups: Counter[str] = Counter()
    while candidates and len(selected) < args.limit:
        best_index = max(
            range(len(candidates)),
            key=lambda index: (
                priority(candidates[index]),
                -patterns[tuple(candidates[index][scanner] for scanner in SCANNERS)],
                -groups[candidates[index]["pilot_group"]],
            ),
        )
        row = candidates.pop(best_index)
        selected.append(row)
        patterns[tuple(row[scanner] for scanner in SCANNERS)] += 1
        groups[row["pilot_group"]] += 1

    output_rows = []
    for rank, row in enumerate(selected, 1):
        item = {
            "review_rank": str(rank),
            "pilot_group": row["pilot_group"],
            "publisher": row["publisher"],
            "slug": row["slug"],
            "version": row["version"],
            **{scanner: row[scanner] for scanner in SCANNERS},
            "scanner_evidence_json": json.dumps(
                {
                    scanner: json.loads(evidence[(row["publisher"], row["slug"], row["version"], scanner)])
                    for scanner in SCANNERS
                },
                ensure_ascii=False,
            ),
            "declared_purpose": "",
            "observed_capabilities": "",
            "source_to_sink_chain": "",
            "context_justification": "",
            "adjudicated_label": "",
            "disagreement_cause": "",
            "reviewer": "",
            "notes": "",
        }
        output_rows.append(item)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=list(output_rows[0]))
        writer.writeheader()
        writer.writerows(output_rows)
    print(f"Wrote {args.output} with {len(output_rows)} cases; no Skill code was executed.")


if __name__ == "__main__":
    main()
