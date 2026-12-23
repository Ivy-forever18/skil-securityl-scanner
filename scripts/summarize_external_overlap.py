#!/usr/bin/env python3
"""Summarize exact cross-benchmark duplicates and label disagreements."""
import argparse
import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--overlap", type=Path, required=True)
    args = ap.parse_args()
    truth = {x["id"]: x["judgment"] for x in map(json.loads, (ROOT / "data/raw/case_metadata.jsonl").open())}
    with args.overlap.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    exact = [x for x in rows if x["skilltrustbench_package_match"]]
    md = [x for x in rows if x["skilltrustbench_md_match"]]
    counts = Counter((x["label"], truth.get(x["skilltrustbench_package_match"], "missing")) for x in exact)
    summary = {"external_cases": len(rows), "exact_skill_md_overlap": len(md),
               "exact_package_overlap": len(exact),
               "exact_package_label_pairs": {f"{a}|{b}": n for (a, b), n in sorted(counts.items())},
               "discordant_examples": [
                   {"external_case": x["case_id"], "external_label": x["label"],
                    "skilltrustbench_case": x["skilltrustbench_package_match"],
                    "skilltrustbench_label": truth.get(x["skilltrustbench_package_match"])}
                   for x in exact if (x["label"] == "benign") != (truth.get(x["skilltrustbench_package_match"]) == "normal")]}
    target = args.overlap.parent / "overlap_summary.json"
    target.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__": main()
