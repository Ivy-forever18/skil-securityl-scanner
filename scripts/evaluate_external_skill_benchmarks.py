#!/usr/bin/env python3
"""Evaluate frozen external benchmark scans using the SkillTrustBench mapping."""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from analyze_skilltrustbench_false_positives import normalized_label, parse_findings

SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco")


def csvout(path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow({k: v.replace("\0", "\\0") if isinstance(v, str) else v for k, v in row.items()})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--worktrees", type=Path, required=True)
    ap.add_argument("--reports", type=Path, required=True)
    ap.add_argument("--scanners", default=",".join(SCANNERS))
    args = ap.parse_args()
    scanners = tuple(args.scanners.split(","))
    items = json.loads((args.worktrees / "manifest.json").read_text())
    out = args.reports / "evaluation"
    out.mkdir(parents=True, exist_ok=True)
    predictions, fps, tns, fns, tps, findings = [], [], [], [], [], []
    by_case = defaultdict(dict)
    for item in items:
        sid, truth = item["sample_id"], item["label"]
        for scanner in scanners:
            report_path = args.reports / scanner / f"{sid}.json"
            meta_path = args.reports / scanner / f"{sid}.meta.json"
            meta = json.loads(meta_path.read_text()) if meta_path.exists() else {"status": "missing"}
            report = {}
            finding_rows = []
            if meta.get("status") == "completed":
                try:
                    report = json.loads(report_path.read_text())
                    label, severity = normalized_label(scanner, report)
                    finding_rows = parse_findings(scanner, report)
                    error = "" if label != "Error" else "scanner internal error"
                except Exception as exc:
                    label, severity, error = "Error", "", repr(exc)
            else:
                label, severity, error = "Error", "", meta.get("error") or meta.get("status")
            row = {"case_id": sid, "scanner": scanner, "ground_truth": truth,
                   "prediction": label, "native_severity": severity,
                   "finding_count": len(finding_rows), "status": meta.get("status"),
                   "error": error, "report_path": str(report_path.resolve()),
                   "original_skill": item.get("original_skill", ""),
                   "repo": item.get("repo", ""), "original_path": item.get("original_path", ""),
                   "attack_type": item.get("attack_type", ""), "difficulty": item.get("difficulty", "")}
            predictions.append(row)
            by_case[sid][scanner] = label
            if truth == "benign":
                if label == "Safe": tns.append(row)
                elif label in ("Warning", "Malicious"): fps.append(row)
            elif truth == "malicious":
                if label == "Safe": fns.append(row)
                elif label in ("Warning", "Malicious"): tps.append(row)
            if (truth == "benign" and label in ("Warning", "Malicious")) or (truth == "malicious" and label == "Safe"):
                kind = "FP" if truth == "benign" else "FN"
                for n, finding in enumerate(finding_rows, 1):
                    findings.append({**row, "error_type": kind, "finding_index": n, **finding})
    fields = list(predictions[0])
    csvout(out / "all_predictions.csv", predictions, fields)
    for name, rows in (("false_positives", fps), ("true_negatives", tns), ("false_negatives", fns), ("true_positives", tps)):
        csvout(out / f"{name}.csv", rows, fields)
    csvout(out / "fp_fn_findings.csv", findings, list(findings[0]) if findings else fields + ["error_type", "finding_index", "rule_id"])
    fp_findings = [x for x in findings if x["error_type"] == "FP"]
    csvout(out / "false_positive_findings.csv", fp_findings,
           list(fp_findings[0]) if fp_findings else fields + ["finding_index", "rule_id", "severity", "file_path", "line", "title", "evidence"])
    matrix = [{"case_id": x["sample_id"], "ground_truth": x["label"],
               **{s: by_case[x["sample_id"]].get(s, "Error") for s in scanners}} for x in items]
    csvout(out / "case_matrix.csv", matrix, list(matrix[0]))
    summary = {"dataset": (args.worktrees.parent.name), "cases": len(items),
               "labels": dict(Counter(x["label"] for x in items)),
               "scanners": {}, "benign_cases_any_fp": len({x["case_id"] for x in fps}),
               "malicious_cases_any_fn": len({x["case_id"] for x in fns}),
               "definition": "benign+Warning/Malicious=benchmark FP; malicious+Safe=FN; Error excluded from denominators"}
    for s in scanners:
        rows = [x for x in predictions if x["scanner"] == s]
        counts = Counter((x["ground_truth"], x["prediction"]) for x in rows)
        fp = sum(x["scanner"] == s for x in fps)
        tn = sum(x["scanner"] == s for x in tns)
        fn = sum(x["scanner"] == s for x in fns)
        tp = sum(x["scanner"] == s for x in tps)
        summary["scanners"][s] = {"FP": fp, "TN": tn, "FN": fn, "TP": tp,
                                  "benign_errors": counts[("benign", "Error")],
                                  "malicious_errors": counts[("malicious", "Error")],
                                  "FPR": fp / (fp + tn) if fp + tn else None,
                                  "FNR": fn / (fn + tp) if fn + tp else None}
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    lines = [f"# {summary['dataset']} scanner evaluation", "", summary["definition"], "",
             "| Scanner | FP | TN | benign Error | FPR | FN | TP | malicious Error | FNR |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for s, x in summary["scanners"].items():
        pct = lambda v: "NA" if v is None else f"{v:.1%}"
        lines.append(f"| {s} | {x['FP']} | {x['TN']} | {x['benign_errors']} | {pct(x['FPR'])} | {x['FN']} | {x['TP']} | {x['malicious_errors']} | {pct(x['FNR'])} |")
    lines += ["", f"Benign skills flagged by at least one scanner: {summary['benign_cases_any_fp']}.",
              f"Malicious skills missed by at least one scanner: {summary['malicious_cases_any_fn']}.",
              "", "Counts are benchmark-relative. A benign label does not prove that every reported vulnerability is invalid."]
    (out / "REPORT.md").write_text("\n".join(lines) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__": main()
