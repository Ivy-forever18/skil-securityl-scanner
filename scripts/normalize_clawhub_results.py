#!/usr/bin/env python3
"""Normalize five ClawHub scanner outputs without treating tool errors as Safe."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco", "semgrep")
LABEL_RANK = {"Safe": 0, "Warning": 1, "Malicious": 2, "Error": 3}


def severity_label(severity: str | None, findings: int) -> str:
    value = (severity or "").upper()
    if value in {"CRITICAL", "HIGH", "ERROR", "DANGER", "MALICIOUS"}:
        return "Malicious"
    if value in {"MEDIUM", "LOW", "WARNING", "WARN", "SUSPICIOUS"}:
        return "Warning"
    return "Warning" if findings else "Safe"


def parse(scanner: str, data: dict) -> tuple[str, str, int, int, list[str]]:
    if "error" in data:
        return "Error", "ERROR", 0, 1, [str(data["error"])]
    if scanner == "skillspector":
        if data.get("execution_successful") is False:
            return "Error", "ERROR", 0, 1, ["execution_unsuccessful"]
        issues = data.get("issues") or []
        severity = str((data.get("risk_assessment") or {}).get("severity") or "NONE")
        return severity_label(severity, len(issues)), severity, len(issues), 0, [str(x.get("id") or x.get("category")) for x in issues]
    if scanner == "skillfortify":
        findings = data.get("findings") or []
        severity = str(data.get("max_severity") or "NONE")
        return severity_label(severity, len(findings)), severity, len(findings), 0, [str(x.get("attack_class") or x.get("finding_type")) for x in findings]
    if scanner == "agentseal":
        items = data.get("skill_results") or []
        if not items:
            return "Error", "ERROR", 0, 1, ["no_skill_discovered"]
        rank = {"safe": 0, "warning": 1, "danger": 2}
        verdict = max((str(x.get("verdict") or "safe").lower() for x in items), key=lambda x: rank.get(x, 3))
        findings = [finding for item in items for finding in (item.get("findings") or [])]
        labels = {"safe": "Safe", "warning": "Warning", "danger": "Malicious"}
        return labels.get(verdict, "Error"), verdict.upper(), len(findings), 0 if verdict in labels else 1, [str(x.get("title") or x.get("category") or "finding") for x in findings]
    if scanner == "cisco":
        findings = data.get("findings") or []
        severity = str(data.get("max_severity") or "NONE")
        return severity_label(severity, len([x for x in findings if str(x.get("severity", "")).upper() != "INFO"])), severity, len(findings), 0, [str(x.get("rule_id") or x.get("id")) for x in findings]
    results = data.get("results") or []
    errors = data.get("errors") or []
    severities = [str((x.get("extra") or {}).get("severity") or "WARNING").upper() for x in results]
    severity = max(severities, key=lambda x: {"INFO": 0, "WARNING": 1, "ERROR": 2}.get(x, 3), default="NONE")
    label = "Error" if errors and not results else severity_label(severity, len(results))
    return label, severity, len(results), len(errors), [str(x.get("check_id") or "finding") for x in results]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("data/derived/clawhub/history_eligible/pilot_30.csv"))
    parser.add_argument("--results", type=Path, default=Path("results/clawhub_smoke"))
    args = parser.parse_args()
    with args.manifest.open(encoding="utf-8", newline="") as source:
        manifest = list(csv.DictReader(source))

    normalized: list[dict[str, str | int]] = []
    matrices: list[dict[str, str | int | bool]] = []
    for row in manifest:
        identifier = f"{row['publisher']}__{row['slug']}__v{row['version']}"
        matrix: dict[str, str | int | bool] = {key: row[key] for key in ("pilot_group", "publisher", "slug", "version")}
        labels: list[str] = []
        for scanner in SCANNERS:
            path = args.results / scanner / f"{identifier}.json"
            try:
                data = json.loads(path.read_text())
                label, severity, count, error_count, codes = parse(scanner, data)
            except (OSError, json.JSONDecodeError) as exc:
                label, severity, count, error_count, codes = "Error", "ERROR", 0, 1, [type(exc).__name__]
            normalized.append({"case_id": identifier, "pilot_group": row["pilot_group"], "publisher": row["publisher"],
                               "slug": row["slug"], "version": row["version"], "scanner": scanner,
                               "label": label, "native_severity": severity, "finding_count": count,
                               "error_count": error_count, "finding_codes_json": json.dumps(codes, ensure_ascii=False)})
            matrix[scanner] = label
            labels.append(label)
        non_errors = [label for label in labels if label != "Error"]
        matrix["distinct_labels"] = len(set(non_errors))
        matrix["all_five_agree"] = len(non_errors) == 5 and len(set(non_errors)) == 1
        matrix["has_disagreement"] = len(set(non_errors)) > 1
        matrix["safe_malicious_conflict"] = "Safe" in non_errors and "Malicious" in non_errors
        matrix["tool_error_count"] = labels.count("Error")
        matrices.append(matrix)

    args.results.mkdir(parents=True, exist_ok=True)
    long_fields = ["case_id", "pilot_group", "publisher", "slug", "version", "scanner", "label", "native_severity",
                   "finding_count", "error_count", "finding_codes_json"]
    with (args.results / "normalized_results.csv").open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=long_fields); writer.writeheader(); writer.writerows(normalized)
    matrix_fields = ["pilot_group", "publisher", "slug", "version", *SCANNERS, "distinct_labels", "all_five_agree",
                     "has_disagreement", "safe_malicious_conflict", "tool_error_count"]
    with (args.results / "case_matrix.csv").open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=matrix_fields); writer.writeheader(); writer.writerows(matrices)

    summary = {
        "samples": len(manifest), "scanner_results": len(normalized),
        "labels_by_scanner": {scanner: dict(Counter(str(r["label"]) for r in normalized if r["scanner"] == scanner)) for scanner in SCANNERS},
        "all_five_agree": sum(bool(r["all_five_agree"]) for r in matrices),
        "has_disagreement": sum(bool(r["has_disagreement"]) for r in matrices),
        "safe_malicious_conflict": sum(bool(r["safe_malicious_conflict"]) for r in matrices),
        "cases_with_tool_error": sum(int(r["tool_error_count"]) > 0 for r in matrices),
        "warning": "Safe/Warning/Malicious is a screening normalization, not ground truth; raw evidence is retained.",
    }
    (args.results / "normalized_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
