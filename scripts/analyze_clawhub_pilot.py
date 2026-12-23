#!/usr/bin/env python3
"""Compute reproducible agreement statistics for the normalized ClawHub pilot."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path


SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco", "semgrep")
LABELS = ("Safe", "Warning", "Malicious")


def cohen_kappa(left: list[str], right: list[str]) -> float | None:
    """Return unweighted Cohen's kappa, or None when expected agreement is 1."""
    if len(left) != len(right) or not left:
        raise ValueError("paired non-empty label vectors are required")
    observed = sum(a == b for a, b in zip(left, right)) / len(left)
    left_counts, right_counts = Counter(left), Counter(right)
    expected = sum(
        (left_counts[label] / len(left)) * (right_counts[label] / len(right))
        for label in LABELS
    )
    return None if expected == 1 else (observed - expected) / (1 - expected)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--matrix",
        type=Path,
        default=Path("results/clawhub_smoke/case_matrix.csv"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("results/clawhub_smoke/agreement_analysis.json"),
    )
    args = parser.parse_args()

    with args.matrix.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    if not rows:
        raise SystemExit("matrix is empty")
    if any(row[scanner] not in LABELS for row in rows for scanner in SCANNERS):
        raise SystemExit("matrix contains Error or an unknown normalized label")

    pairwise = []
    for left, right in combinations(SCANNERS, 2):
        left_labels = [row[left] for row in rows]
        right_labels = [row[right] for row in rows]
        exact = sum(a == b for a, b in zip(left_labels, right_labels))
        safe_malicious = sum(
            {a, b} == {"Safe", "Malicious"}
            for a, b in zip(left_labels, right_labels)
        )
        kappa = cohen_kappa(left_labels, right_labels)
        pairwise.append(
            {
                "left": left,
                "right": right,
                "n": len(rows),
                "exact_agreement_count": exact,
                "exact_agreement_rate": round(exact / len(rows), 4),
                "cohen_kappa": None if kappa is None else round(kappa, 4),
                "safe_malicious_conflict_count": safe_malicious,
            }
        )

    group_rows: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        group_rows[row["pilot_group"]].append(row)
    by_group = {}
    for group, items in sorted(group_rows.items()):
        by_group[group] = {
            "n": len(items),
            "all_five_agree": sum(row["all_five_agree"] == "True" for row in items),
            "has_disagreement": sum(row["has_disagreement"] == "True" for row in items),
            "safe_malicious_conflict": sum(
                row["safe_malicious_conflict"] == "True" for row in items
            ),
        }

    patterns = Counter(tuple(row[scanner] for scanner in SCANNERS) for row in rows)
    output = {
        "n": len(rows),
        "scanners": list(SCANNERS),
        "pairwise": pairwise,
        "by_pilot_group": by_group,
        "most_common_label_patterns": [
            {"labels": dict(zip(SCANNERS, pattern)), "count": count}
            for pattern, count in patterns.most_common()
        ],
        "interpretation_limit": (
            "The pilot deliberately enriches metadata disagreements and risk signals; "
            "these rates characterize this pilot and are not ecosystem prevalence estimates."
        ),
    }
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
