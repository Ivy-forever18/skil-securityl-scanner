#!/usr/bin/env python3
"""Recompute scanner metrics after excluding exact SkillTrustBench package duplicates."""
import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, required=True)
    args = ap.parse_args()
    with (args.results / "overlap_with_skilltrustbench.csv").open(newline="", encoding="utf-8") as f:
        overlaps = {x["case_id"]: bool(x["skilltrustbench_package_match"]) for x in csv.DictReader(f)}
    with (args.results / "evaluation/all_predictions.csv").open(newline="", encoding="utf-8") as f:
        rows = [x for x in csv.DictReader(f) if not overlaps[x["case_id"]]]
    result = {"exclusion": "Exact byte-identical package overlap with SkillTrustBench",
              "cases": len(set(x["case_id"] for x in rows)),
              "labels": dict(Counter(x["ground_truth"] for x in rows if x["scanner"] == rows[0]["scanner"])),
              "scanners": {}}
    for scanner in sorted(set(x["scanner"] for x in rows)):
        group = [x for x in rows if x["scanner"] == scanner]
        c = Counter((x["ground_truth"], x["prediction"]) for x in group)
        fp = c[("benign", "Warning")] + c[("benign", "Malicious")]
        tn = c[("benign", "Safe")]
        fn = c[("malicious", "Safe")]
        tp = c[("malicious", "Warning")] + c[("malicious", "Malicious")]
        result["scanners"][scanner] = {"FP": fp, "TN": tn, "benign_error": c[("benign", "Error")],
                                        "FPR": fp/(fp+tn) if fp+tn else None,
                                        "FN": fn, "TP": tp, "malicious_error": c[("malicious", "Error")],
                                        "FNR": fn/(fn+tp) if fn+tp else None}
    (args.results / "evaluation/disjoint_summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__": main()
