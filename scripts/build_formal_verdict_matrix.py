#!/usr/bin/env python3
"""Apply the frozen label mapping and classify five-scanner disagreements."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import pandas as pd


SCANNERS = ["skillspector", "skillfortify", "agentseal", "cisco", "semgrep"]
SEVERITY = {"SAFE": -1, "NONE": -1, "INFO": 0, "LOW": 1, "MEDIUM": 2, "WARNING": 2, "HIGH": 3, "CRITICAL": 4}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def max_severity(values) -> str:
    clean = [str(x or "NONE").upper() for x in values]
    return max(clean or ["NONE"], key=lambda x: SEVERITY.get(x, -1))


def codes(items) -> str:
    values = []
    for item in items:
        value = item.get("rule_id") or item.get("code") or item.get("check_id") or item.get("id") or "unknown"
        if value not in values:
            values.append(str(value))
    return "|".join(values)


def normalize(scanner: str, report: dict) -> dict:
    if scanner == "skillspector":
        issues = report.get("issues", [])
        native = max_severity([x.get("severity") for x in issues] + [report.get("risk_assessment", {}).get("severity")])
        if report.get("execution_successful") is False:
            label, error = "Error", "execution_successful=false"
        elif not issues:
            label, error = "Safe", ""
        else:
            label, error = ("Malicious" if SEVERITY.get(native, -1) >= 3 else "Warning"), ""
        return {"label": label, "native_severity": native, "finding_count": len(issues), "finding_codes": codes(issues), "error": error}
    if scanner == "skillfortify":
        findings = report.get("findings", [])
        native = max_severity([x.get("severity") for x in findings] + [report.get("max_severity")])
        if report.get("is_safe") is True and not findings:
            label = "Safe"
        elif report.get("is_safe") is False and SEVERITY.get(native, -1) >= 3:
            label = "Malicious"
        else:
            label = "Warning"
        return {"label": label, "native_severity": native, "finding_count": len(findings), "finding_codes": codes(findings), "error": ""}
    if scanner == "agentseal":
        results = report.get("skill_results", [])
        findings = [f for result in results for f in result.get("findings", [])]
        verdicts = [str(x.get("verdict", "safe")).lower() for x in results]
        if not results:
            label, error = "Error", "no skill_results"
        elif any(v in {"malicious", "danger", "dangerous", "critical", "block", "blocked"} for v in verdicts):
            label, error = "Malicious", ""
        elif any(v in {"warning", "suspicious"} for v in verdicts):
            label, error = "Warning", ""
        else:
            label, error = "Safe", ""
        native = "DANGER" if label == "Malicious" else ("WARNING" if label == "Warning" else "SAFE")
        return {"label": label, "native_severity": native, "finding_count": len(findings), "finding_codes": codes(findings), "error": error}
    if scanner == "cisco":
        findings = report.get("findings", [])
        native = max_severity([x.get("severity") for x in findings])
        rank = max((SEVERITY.get(str(x.get("severity") or "NONE").upper(), -1) for x in findings), default=-1)
        label = "Malicious" if rank >= 3 else ("Warning" if rank >= 1 else "Safe")
        return {"label": label, "native_severity": native, "finding_count": len(findings), "finding_codes": codes(findings), "error": ""}
    if scanner == "semgrep":
        findings = report.get("results", [])
        errors = report.get("errors", [])
        native = max_severity([x.get("extra", {}).get("severity") for x in findings])
        rank = max((SEVERITY.get(str(x.get("extra", {}).get("severity") or "NONE").upper(), -1) for x in findings), default=-1)
        if errors:
            label, error = "Error", f"{len(errors)} scanner parse/error records"
        else:
            label, error = ("Malicious" if rank >= 3 else ("Warning" if rank >= 2 else "Safe")), ""
        return {"label": label, "native_severity": native, "finding_count": len(findings), "finding_codes": codes([{"check_id": x.get("check_id")} for x in findings]), "error": error}
    raise ValueError(scanner)


def classify(labels: dict[str, str]) -> dict:
    available = [x for x in labels.values() if x != "Error"]
    counts = Counter(available)
    distinct = len(counts)
    maximum = max(counts.values(), default=0)
    all_agree = len(available) == 5 and distinct == 1
    majority = counts.most_common(1)[0][0] if maximum >= 3 else ""
    safe_malicious = "Safe" in counts and "Malicious" in counts
    single_alert = counts.get("Safe", 0) == 4 and counts.get("Warning", 0) + counts.get("Malicious", 0) == 1
    if len(available) < 5:
        primary = "error_or_incomplete"
    elif all_agree:
        primary = f"all_{available[0].lower()}"
    elif safe_malicious:
        primary = "safe_malicious_conflict"
    elif single_alert:
        primary = "single_scanner_alert"
    elif maximum >= 3:
        primary = "majority_minority_split"
    else:
        primary = "no_majority"
    return {
        "available_scanner_count": len(available), "distinct_label_count": distinct,
        "safe_count": counts.get("Safe", 0), "warning_count": counts.get("Warning", 0),
        "malicious_count": counts.get("Malicious", 0), "error_count": 5 - len(available),
        "all_agree": all_agree, "majority_label": majority,
        "safe_malicious_conflict": safe_malicious, "single_scanner_alert": single_alert,
        "majority_minority_split": bool(len(available) == 5 and not all_agree and maximum >= 3),
        "no_majority": bool(len(available) == 5 and maximum < 3), "primary_category": primary,
    }


def summarize(frame: pd.DataFrame) -> dict:
    return {
        "cases": len(frame),
        "labels_by_scanner": {s: frame[f"{s}_label"].value_counts().to_dict() for s in SCANNERS},
        "primary_categories": frame["primary_category"].value_counts().to_dict(),
        "all_agree": int(frame["all_agree"].sum()),
        "safe_malicious_conflicts": int(frame["safe_malicious_conflict"].sum()),
        "single_scanner_alerts": int(frame["single_scanner_alert"].sum()),
        "majority_minority_splits": int(frame["majority_minority_split"].sum()),
        "no_majority": int(frame["no_majority"].sum()),
        "cases_with_error": int((frame["error_count"] > 0).sum()),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--frozen", type=Path, required=True)
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(); args.output.mkdir(parents=True, exist_ok=True)
    cohort = pd.read_csv(args.frozen / "cohort_manifest.csv", dtype=str).fillna("")
    checksum = pd.read_csv(args.frozen / "report_checksums.csv", dtype=str).set_index(["sample_id", "scanner"])
    wide, long = [], []
    for row in cohort.to_dict("records"):
        result = {k: row[k] for k in ["sample_id", "publisher", "slug", "requested_version", "scanned_version", "skill_md_source", "strict_version_comparison_eligible", "popularity_decile", "scanned_tree_sha256"]}
        labels = {}
        for scanner in SCANNERS:
            path = args.results / scanner / f"{row['sample_id']}.json"
            norm = normalize(scanner, json.loads(path.read_text()))
            labels[scanner] = norm["label"]
            for key, value in norm.items(): result[f"{scanner}_{key}"] = value
            long.append({"sample_id": row["sample_id"], "publisher": row["publisher"], "slug": row["slug"],
                         "strict_version_comparison_eligible": row["strict_version_comparison_eligible"], "scanner": scanner,
                         **norm, "report_sha256": checksum.loc[(row["sample_id"], scanner), "report_sha256"]})
        result.update(classify(labels)); wide.append(result)
    frame = pd.DataFrame(wide); long_frame = pd.DataFrame(long)
    frame.to_csv(args.output / "verdict_matrix.csv", index=False)
    long_frame.to_csv(args.output / "normalized_verdicts_long.csv", index=False)
    frame[~frame["all_agree"]].to_csv(args.output / "disagreement_cases.csv", index=False)
    frame[frame["safe_malicious_conflict"]].to_csv(args.output / "safe_malicious_conflicts.csv", index=False)
    frame[frame["single_scanner_alert"]].to_csv(args.output / "single_scanner_alerts.csv", index=False)
    strict = frame[frame["strict_version_comparison_eligible"] == "true"]
    summary = {"schema_version": "1.0", "mapping_sha256": digest(args.frozen / "label_mapping.json"),
               "all_1000": summarize(frame), "strict_version_912": summarize(strict),
               "interpretation": "Agreement is not ground truth. False-positive rates require reference labels or manual adjudication."}
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    report = ["# Formal five scanner verdict normalization", "", "The frozen mapping was applied without per-case changes.", "",
              "## All 1,000 cases", "", f"- Full agreement: {summary['all_1000']['all_agree']}",
              f"- Safe-versus-Malicious conflicts: {summary['all_1000']['safe_malicious_conflicts']}",
              f"- Single-scanner alerts: {summary['all_1000']['single_scanner_alerts']}",
              f"- Majority-minority splits: {summary['all_1000']['majority_minority_splits']}",
              f"- No majority: {summary['all_1000']['no_majority']}",
              f"- Cases with Error: {summary['all_1000']['cases_with_error']}", "", "## Strict same-version cohort", "",
              f"- Cases: {len(strict)}", f"- Full agreement: {summary['strict_version_912']['all_agree']}",
              f"- Safe-versus-Malicious conflicts: {summary['strict_version_912']['safe_malicious_conflicts']}",
              "", "Scanner agreement is a comparison signal, not a correctness label."]
    (args.output / "REPORT.md").write_text("\n".join(report) + "\n")
    files = sorted(p for p in args.output.iterdir() if p.is_file() and p.name != "MANIFEST.sha256")
    (args.output / "MANIFEST.sha256").write_text("".join(f"{digest(p)}  {p.name}\n" for p in files))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__": main()
