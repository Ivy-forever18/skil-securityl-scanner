#!/usr/bin/env python3
"""Analyze SkillTrustBench FP/FN at scanner x rule x skill granularity.

FP rows contain rules that actually fired in normal skills. Strict FN rows use
the explicit pseudo-rule ``__NO_RISK_FINDING__`` because inventing a detector
rule for a missed malicious skill would make the audit trail misleading.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from analyze_skilltrustbench_false_positives import SCANNERS, parse_findings


SEVERITY_RANK = {
    "": -1, "NONE": -1, "INFO": 0, "LOW": 1, "MEDIUM": 2,
    "WARNING": 2, "HIGH": 3, "ERROR": 3, "CRITICAL": 4,
}
RISK_NAMES = {
    "T01": "Skill Instruction Hijacking",
    "T02": "Agent Memory Poisoning",
    "T03": "Remote Payload Retrieval and Execution",
    "T04": "Embedded Malicious Code",
    "T05": "Unauthorized Access and Privilege Escalation",
    "T06": "System Persistence",
    "T07": "Tool Hijacking and Spoofing",
    "T08": "Insecure Dependencies",
    "T09": "Insecure Skill Coding Practices",
}


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def clean(value: object) -> str:
    return str(value or "").replace("\0", "\\0")


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: clean(value) if isinstance(value, str) else value for key, value in row.items()})


def skillfortify_family(title: str) -> str:
    """Turn dynamic SkillFortify messages into stable, auditable rule families."""
    value = title.strip()
    known = (
        "External URL detected", "Sensitive environment variable accessed",
        "Obfuscated code", "Inline interpreter program", "Capability violation",
        "Remote code", "Information flow concern", "Prompt injection",
        "Destructive operation", "Unrecognised capability declaration",
        "Secret-like value", "Credential exposure", "Suspicious download",
    )
    lowered = value.lower()
    for prefix in known:
        if lowered.startswith(prefix.lower()):
            return re.sub(r"[^a-z0-9]+", "_", prefix.lower()).strip("_")
    head = value.split(":", 1)[0]
    return re.sub(r"[^a-z0-9]+", "_", head.lower()).strip("_")[:100] or "unspecified"


def rule_key(scanner: str, finding: dict[str, str]) -> str:
    raw = finding["rule_id"] or "unknown"
    if scanner == "skillfortify" and raw == "pattern_match":
        return f"pattern_match::{skillfortify_family(finding['title'])}"
    return raw


def binary_outcome(judgment: str, prediction: str) -> str:
    if prediction == "Error":
        return "Error"
    positive = prediction in {"Warning", "Malicious"}
    if judgment == "normal":
        return "FP" if positive else "TN"
    if judgment == "malicious":
        return "TP" if positive else "FN"
    return "Suspicious"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--skills", type=Path, required=True)
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--predictions", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)

    cases = [json.loads(line) for line in args.sample.read_text(encoding="utf-8").splitlines() if line.strip()]
    case_by_id = {case["id"]: case for case in cases}
    predictions = list(csv.DictReader(args.predictions.open(encoding="utf-8", newline="")))
    prediction_by_key = {(row["case_id"], row["scanner"]): row for row in predictions}

    rule_skill_rows: list[dict] = []
    fn_rows: list[dict] = []
    for case in cases:
        case_id = case["id"]
        for scanner in SCANNERS:
            prediction_row = prediction_by_key[(case_id, scanner)]
            prediction = prediction_row["prediction"]
            outcome = binary_outcome(case["judgment"], prediction)
            report = json.loads((args.reports / scanner / f"{case_id}.json").read_text(encoding="utf-8"))
            findings = parse_findings(scanner, report)
            report_max_rank = max(
                (SEVERITY_RANK.get(clean(finding["severity"]).upper(), -1) for finding in findings),
                default=-1,
            )
            grouped: dict[str, list[dict[str, str]]] = defaultdict(list)
            for finding in findings:
                grouped[rule_key(scanner, finding)].append(finding)

            for key, items in grouped.items():
                severities = [clean(item["severity"]).upper() for item in items]
                max_severity = max(severities or [""], key=lambda value: SEVERITY_RANK.get(value, -1))
                is_report_max = SEVERITY_RANK.get(max_severity, -1) == report_max_rank
                rule_skill_rows.append({
                    "scanner": scanner, "rule_key": key, "raw_rule_id": items[0]["rule_id"],
                    "case_id": case_id, "ground_truth": case["judgment"], "prediction": prediction,
                    "binary_outcome": outcome, "max_rule_severity": max_severity,
                    "is_report_max_severity": is_report_max,
                    "finding_count": len(items),
                    "files": "|".join(sorted({clean(item["file_path"]) for item in items if item["file_path"]})),
                    "titles": "|".join(sorted({clean(item["title"]) for item in items if item["title"]}))[:3000],
                    "representative_evidence": clean(items[0]["evidence"])[:1500],
                    "risk_labels": "|".join(case.get("risk_labels") or []),
                    "primary_pattern": case.get("primary_pattern") or "",
                    "attack_pattern": case.get("attack_pattern") or "",
                    "base_category": case.get("base_category") or "",
                    "source": case.get("source") or "",
                })

            if outcome == "FN":
                observed = sorted(grouped)
                fn_rows.append({
                    "scanner": scanner, "rule_key": "__NO_RISK_FINDING__", "case_id": case_id,
                    "ground_truth": case["judgment"], "prediction": prediction,
                    "observed_nonrisk_rule_keys": "|".join(observed),
                    "observed_finding_count": len(findings),
                    "risk_labels": "|".join(case.get("risk_labels") or []),
                    "primary_pattern": case.get("primary_pattern") or "",
                    "attack_pattern": case.get("attack_pattern") or "",
                    "trigger_type": case.get("trigger_type") or "",
                    "encoding": case.get("encoding") or "",
                    "base_category": case.get("base_category") or "",
                    "source": case.get("source") or "",
                    "skill_path": str(args.skills / case_id),
                })

    fp_rule_skill = [row for row in rule_skill_rows if row["binary_outcome"] == "FP"]
    fp_driver_rule_skill = [row for row in fp_rule_skill if row["is_report_max_severity"]]
    write_csv(args.output / "rule_skill_outcomes.csv", rule_skill_rows,
              list(rule_skill_rows[0]) if rule_skill_rows else ["scanner"])
    write_csv(args.output / "fp_rule_skill.csv", fp_rule_skill,
              list(fp_rule_skill[0]) if fp_rule_skill else ["scanner"])
    write_csv(args.output / "fp_driver_rule_skill.csv", fp_driver_rule_skill,
              list(fp_driver_rule_skill[0]) if fp_driver_rule_skill else ["scanner"])
    write_csv(args.output / "fn_rule_skill.csv", fn_rows,
              list(fn_rows[0]) if fn_rows else ["scanner"])

    rule_groups: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for row in rule_skill_rows:
        rule_groups[(row["scanner"], row["rule_key"], row["raw_rule_id"])].append(row)
    rule_summary = []
    for (scanner, key, raw), items in rule_groups.items():
        fp_skills = {item["case_id"] for item in items if item["binary_outcome"] == "FP"}
        tp_skills = {item["case_id"] for item in items if item["binary_outcome"] == "TP"}
        fp_driver_skills = {item["case_id"] for item in items if item["binary_outcome"] == "FP" and item["is_report_max_severity"]}
        tp_driver_skills = {item["case_id"] for item in items if item["binary_outcome"] == "TP" and item["is_report_max_severity"]}
        normal_firings = {item["case_id"] for item in items if item["ground_truth"] == "normal"}
        malicious_firings = {item["case_id"] for item in items if item["ground_truth"] == "malicious"}
        rule_summary.append({
            "scanner": scanner, "rule_key": key, "raw_rule_id": raw,
            "all_skill_count": len({item["case_id"] for item in items}),
            "normal_skill_firings": len(normal_firings), "malicious_skill_firings": len(malicious_firings),
            "fp_associated_skill_count": len(fp_skills), "tp_associated_skill_count": len(tp_skills),
            "fp_driver_candidate_skill_count": len(fp_driver_skills),
            "tp_driver_candidate_skill_count": len(tp_driver_skills),
            "fp_firing_rate_on_200_normal": ratio(len(fp_skills), 200),
            "tp_association_rate_on_200_malicious": ratio(len(tp_skills), 200),
            "rule_alert_precision_proxy": ratio(len(tp_skills), len(tp_skills) + len(fp_skills)),
            "driver_precision_proxy": ratio(len(tp_driver_skills), len(tp_driver_skills) + len(fp_driver_skills)),
            "finding_count": sum(int(item["finding_count"]) for item in items),
            "representative_title": items[0]["titles"][:500],
            "example_fp_cases": "|".join(sorted(fp_skills)[:8]),
            "example_tp_cases": "|".join(sorted(tp_skills)[:8]),
        })
    rule_summary.sort(key=lambda row: (row["scanner"], -int(row["fp_driver_candidate_skill_count"]), -int(row["fp_associated_skill_count"]), row["rule_key"]))
    write_csv(args.output / "rule_outcome_summary.csv", rule_summary,
              list(rule_summary[0]) if rule_summary else ["scanner"])

    # FN coverage gaps use benchmark risk annotations as the expected behavior
    # dimension. A malicious case may contribute to multiple risk-label rows.
    gap_rows = []
    fn_keys = {(row["case_id"], row["scanner"]) for row in fn_rows}
    for scanner in SCANNERS:
        for dimension_type in ("risk_label", "primary_pattern", "attack_pattern"):
            support: Counter[str] = Counter()
            misses: Counter[str] = Counter()
            for case in cases:
                if case["judgment"] != "malicious":
                    continue
                if dimension_type == "risk_label":
                    values = set(case.get("risk_labels") or ["__UNLABELED__"])
                else:
                    values = {clean(case.get(dimension_type)) or "__UNLABELED__"}
                for value in values:
                    support[value] += 1
                    if (case["id"], scanner) in fn_keys:
                        misses[value] += 1
            for value, count in support.items():
                gap_rows.append({
                    "scanner": scanner, "dimension_type": dimension_type, "dimension_value": value,
                    "dimension_name": RISK_NAMES.get(value, value),
                    "malicious_support": count, "fn_skill_count": misses[value],
                    "fn_rate": ratio(misses[value], count),
                })
    gap_rows.sort(key=lambda row: (row["scanner"], row["dimension_type"], -float(row["fn_rate"] or 0), -int(row["malicious_support"])))
    write_csv(args.output / "fn_coverage_gap_summary.csv", gap_rows,
              list(gap_rows[0]) if gap_rows else ["scanner"])

    by_scanner = {}
    for scanner in SCANNERS:
        scanner_fp = {row["case_id"] for row in fp_rule_skill if row["scanner"] == scanner}
        scanner_fn = {row["case_id"] for row in fn_rows if row["scanner"] == scanner}
        by_scanner[scanner] = {
            "fp_skills": len(scanner_fp), "fp_rule_skill_rows": sum(row["scanner"] == scanner for row in fp_rule_skill),
            "fp_driver_rule_skill_rows": sum(row["scanner"] == scanner for row in fp_driver_rule_skill),
            "fn_skills": len(scanner_fn),
            "fn_skills_with_only_nonrisk_findings": sum(
                row["scanner"] == scanner and int(row["observed_finding_count"]) > 0 for row in fn_rows
            ),
            "distinct_rules": len({row["rule_key"] for row in rule_skill_rows if row["scanner"] == scanner}),
        }
    summary = {
        "cohort": len(cases), "normal": 200, "malicious": 200,
        "unit": "scanner x rule x skill",
        "strict_fp": "normal skill with scanner verdict Warning or Malicious",
        "strict_fn": "malicious skill with scanner verdict Safe; represented as __NO_RISK_FINDING__",
        "by_scanner": by_scanner,
        "caveat": "A fired rule is FP/TP-associated, not necessarily the sole cause of the aggregate verdict. Driver candidates are rules tied for maximum finding severity in that report.",
    }
    (args.output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# Scanner × rule × skill FP/FN analysis", "",
        "FP rows contain rules that actually fired in benchmark-normal skills. Strict FN rows use `__NO_RISK_FINDING__`; benchmark risk labels describe the missed behavior.", "",
        "| Scanner | FP skills | FP rule-skill rows | Max-severity driver rows | FN skills | Distinct fired rules |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for scanner in SCANNERS:
        item = by_scanner[scanner]
        lines.append(f"| {scanner} | {item['fp_skills']} | {item['fp_rule_skill_rows']} | {item['fp_driver_rule_skill_rows']} | {item['fn_skills']} | {item['distinct_rules']} |")
    lines += ["", "## Highest-support FP driver candidates", ""]
    for scanner in SCANNERS:
        top = [row for row in rule_summary if row["scanner"] == scanner and int(row["fp_driver_candidate_skill_count"]) > 0][:8]
        lines += [f"### {scanner}", "", "| Rule key | FP driver skills | TP driver skills | Driver precision proxy |", "|---|---:|---:|---:|"]
        for row in top:
            precision = row["driver_precision_proxy"]
            rendered = "NA" if precision is None else f"{100 * precision:.1f}%"
            lines.append(f"| {row['rule_key']} | {row['fp_driver_candidate_skill_count']} | {row['tp_driver_candidate_skill_count']} | {rendered} |")
        lines.append("")
    lines += [
        "Driver candidates are rules tied for maximum finding severity. This is closer to verdict causation than simple co-occurrence, but remains a proxy when scanner aggregation logic is more complex.",
        "", "## FN coverage gaps by benchmark risk label", "",
        "Percentages are strict FN rates within malicious skills carrying each (possibly multi-label) risk category.", "",
        "| Scanner | T01 | T02 | T03 | T04 | T05 | T06 | T07 | T08 | T09 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    gap_lookup = {
        (row["scanner"], row["dimension_value"]): row
        for row in gap_rows if row["dimension_type"] == "risk_label"
    }
    for scanner in SCANNERS:
        values = []
        for code in RISK_NAMES:
            row = gap_lookup[(scanner, code)]
            values.append(f"{100 * float(row['fn_rate']):.1f}% ({row['fn_skill_count']}/{row['malicious_support']})")
        lines.append(f"| {scanner} | " + " | ".join(values) + " |")
    lines += ["", "Risk-label key:", ""]
    lines += [f"- `{code}`: {name}" for code, name in RISK_NAMES.items()]
    lines += ["", "FN coverage should be interpreted from `fn_coverage_gap_summary.csv`, not attributed to an invented detector rule."]
    (args.output / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
