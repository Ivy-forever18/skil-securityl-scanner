#!/usr/bin/env python3
"""Build reproducible scanner-pair disagreement tables from frozen predictions."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "disagreement_guided_v1"
SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco")
INPUTS = {
    "skilltrustbench_full_5520": ROOT / "results/skilltrustbench_full_5520/evaluation/all_predictions.csv",
    "skillsbench_1650": ROOT / "results/skillsbench_1650/evaluation/all_predictions.csv",
    "malskillbench": ROOT / "results/malskillbench/evaluation/all_predictions.csv",
}


def binary(prediction: str) -> str:
    if prediction == "Safe":
        return "0"
    if prediction in {"Warning", "Malicious"}:
        return "1"
    if prediction == "Error":
        return "Error"
    raise ValueError(f"Unexpected prediction: {prediction!r}")


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    cases = []
    pair_rows = []
    by_pair: dict[str, list[dict]] = defaultdict(list)
    counts: dict[str, Counter] = defaultdict(Counter)
    for dataset, path in INPUTS.items():
        grouped: dict[str, dict[str, dict]] = defaultdict(dict)
        for row in csv.DictReader(path.open(newline="", encoding="utf-8")):
            scanner = row["scanner"]
            if scanner not in SCANNERS:
                continue
            case_id = row["case_id"]
            if scanner in grouped[case_id]:
                raise ValueError(f"Duplicate {dataset}/{case_id}/{scanner}")
            grouped[case_id][scanner] = row
        for case_id in sorted(grouped):
            by_scanner = grouped[case_id]
            if set(by_scanner) != set(SCANNERS):
                raise ValueError(f"Incomplete scanner records: {dataset}/{case_id}")
            truths = {row["ground_truth"] for row in by_scanner.values()}
            if len(truths) != 1:
                raise ValueError(f"Inconsistent labels: {dataset}/{case_id}")
            truth = truths.pop()
            bits = {s: binary(by_scanner[s]["prediction"]) for s in SCANNERS}
            valid = [x for x in bits.values() if x != "Error"]
            disagrees = "0" in valid and "1" in valid
            n_pairs = sum(bits[a] != bits[b] and "Error" not in (bits[a], bits[b]) for a, b in combinations(SCANNERS, 2))
            item = {
                "dataset": dataset,
                "case_id": case_id,
                "ground_truth": truth,
                "has_error": int("Error" in bits.values()),
                "complete_four": int(len(valid) == 4),
                "case_disagreement": int(disagrees),
                "disagreement_pair_count": n_pairs,
            }
            for scanner in SCANNERS:
                item[f"{scanner}_prediction"] = by_scanner[scanner]["prediction"]
                item[f"{scanner}_binary"] = bits[scanner]
            cases.append(item)
            counts[dataset]["cases"] += 1
            counts[dataset]["case_disagreements"] += int(disagrees)
            counts[dataset]["complete_four_cases"] += int(len(valid) == 4)
            counts[dataset]["complete_four_disagreements"] += int(disagrees and len(valid) == 4)
            counts[dataset]["error_cases"] += int("Error" in bits.values())
            for a, b in combinations(SCANNERS, 2):
                if "Error" in (bits[a], bits[b]) or bits[a] == bits[b]:
                    continue
                pair = f"{a}__{b}"
                row = {
                    "dataset": dataset,
                    "case_id": case_id,
                    "ground_truth": truth,
                    "pair": pair,
                    "scanner_a": a,
                    "scanner_b": b,
                    "a_prediction": by_scanner[a]["prediction"],
                    "b_prediction": by_scanner[b]["prediction"],
                    "a_binary": bits[a],
                    "b_binary": bits[b],
                    "alerting_scanner": a if bits[a] == "1" else b,
                    "safe_scanner": a if bits[a] == "0" else b,
                    "alerting_report_path": by_scanner[a if bits[a] == "1" else b]["report_path"],
                    "safe_report_path": by_scanner[a if bits[a] == "0" else b]["report_path"],
                    "alerting_highest_severity": by_scanner[a if bits[a] == "1" else b]["native_severity"],
                    "alerting_finding_count": by_scanner[a if bits[a] == "1" else b]["finding_count"],
                    "case_has_other_scanner_error": int("Error" in bits.values()),
                }
                pair_rows.append(row)
                by_pair[pair].append(row)
                counts[dataset][f"pair_{pair}"] += 1
    case_fields = list(cases[0])
    pair_fields = list(pair_rows[0])
    write_csv(OUT / "case_matrix.csv", case_fields, cases)
    write_csv(OUT / "disagreement_pairs.csv", pair_fields, pair_rows)
    for a, b in combinations(SCANNERS, 2):
        pair = f"{a}__{b}"
        write_csv(OUT / f"pair_{pair}.csv", pair_fields, by_pair[pair])
    summary = {
        "policy": "Existing frozen finding-based Safe=0, Warning/Malicious=1, Error=excluded pairwise",
        "scanner_order": list(SCANNERS),
        "inputs": {name: str(path) for name, path in INPUTS.items()},
        "by_dataset": {name: dict(counts[name]) for name in INPUTS},
        "total_cases": len(cases),
        "total_disagreement_pairs": len(pair_rows),
        "note": "Pair disagreement is an output difference, not evidence that the safe scanner inspected the alerting scanner's finding or that either scanner is correct.",
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
