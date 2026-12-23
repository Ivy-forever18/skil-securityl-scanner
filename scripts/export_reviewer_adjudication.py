#!/usr/bin/env python3
"""Join Reviewer A adjudications with the five-scanner comparison matrix."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco", "semgrep")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--matrix", type=Path, default=Path("results/clawhub_smoke/case_matrix.csv"))
    parser.add_argument("--reviews", type=Path, default=Path("data/derived/clawhub/reviewer_a_adjudication_15.json"))
    parser.add_argument("--output", type=Path, default=Path("data/derived/clawhub/reviewer_a_adjudication_15.csv"))
    parser.add_argument("--summary", type=Path, default=Path("data/derived/clawhub/reviewer_a_adjudication_summary.json"))
    args = parser.parse_args()

    with args.matrix.open(encoding="utf-8", newline="") as source:
        matrix = list(csv.DictReader(source))
    reviews = json.loads(args.reviews.read_text(encoding="utf-8"))
    matrix_by_id = {
        f"{row['publisher']}/{row['slug']}@{row['version']}": row for row in matrix
    }

    rows = []
    for review in reviews:
        case_id = review["case_id"]
        if case_id not in matrix_by_id:
            raise SystemExit(f"review not present in matrix: {case_id}")
        scanner_row = matrix_by_id[case_id]
        rows.append(
            {
                "review_rank": review["review_rank"],
                "case_id": case_id,
                **{scanner: scanner_row[scanner] for scanner in SCANNERS},
                "reviewer_a_label": review["adjudicated_label"],
                "confidence": review["confidence"],
                "declared_purpose": review["declared_purpose"],
                "observed_capabilities_json": json.dumps(review["observed_capabilities"], ensure_ascii=False),
                "source_to_sink_chain_json": json.dumps(review["source_to_sink_chain"], ensure_ascii=False),
                "context_justification": review["context_justification"],
                "disagreement_cause": review["disagreement_cause"],
                "evidence_locations_json": json.dumps(review["evidence_locations"], ensure_ascii=False),
                "dynamic_followup": review["dynamic_followup"],
                "reviewer_b_label": "",
                "reviewer_b_notes": "",
                "consensus_label": "",
            }
        )

    if len({row["case_id"] for row in rows}) != len(rows):
        raise SystemExit("duplicate case_id in reviews")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    rank = {"Safe": 0, "Warning": 1, "Malicious": 2}
    summary = {
        "output": str(args.output),
        "cases": len(rows),
        "reviewer_a_type": "LLM-assisted static review by Codex; requires human confirmation",
        "reviewer_a_labels": dict(Counter(row["reviewer_a_label"] for row in rows)),
        "confidence": dict(Counter(row["confidence"] for row in rows)),
        "scanner_vs_reviewer_a": {
            scanner: {
                "exact_match": sum(row[scanner] == row["reviewer_a_label"] for row in rows),
                "more_severe": sum(rank[row[scanner]] > rank[row["reviewer_a_label"]] for row in rows),
                "less_severe": sum(rank[row[scanner]] < rank[row["reviewer_a_label"]] for row in rows),
            }
            for scanner in SCANNERS
        },
        "reviewer_b_pending": len(rows),
        "warning": "Reviewer A is an LLM-assisted first-pass static adjudication, not human review or final ground truth.",
    }
    args.summary.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
