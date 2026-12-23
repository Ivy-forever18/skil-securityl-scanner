#!/usr/bin/env python3
"""Evaluate five scanners on SkillTrustBench-150 and extract FP evidence cases.

Binary FP is defined before inspection: benchmark judgment=normal and a
scanner's frozen normalized verdict is Warning or Malicious.  Contextual
mechanisms are review hypotheses, never substitute ground truth.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco", "semgrep")
SEVERITY = {"SAFE": -1, "NONE": -1, "INFO": 0, "LOW": 1, "MEDIUM": 2, "WARNING": 2, "HIGH": 3, "CRITICAL": 4, "ERROR": 4}


def max_severity(values: list[object]) -> str:
    cleaned = [str(value or "NONE").upper() for value in values]
    return max(cleaned or ["NONE"], key=lambda value: SEVERITY.get(value, -1))


def normalized_label(scanner: str, report: dict) -> tuple[str, str]:
    if scanner == "skillspector":
        findings = report.get("issues", []); native = max_severity([x.get("severity") for x in findings])
        return ("Error", native) if report.get("execution_successful") is False else (("Safe" if not findings else ("Malicious" if SEVERITY.get(native, -1) >= 3 else "Warning")), native)
    if scanner == "skillfortify":
        findings = report.get("findings", []); native = max_severity([x.get("severity") for x in findings] + [report.get("max_severity")])
        if report.get("error") and not findings:
            return "Error", native
        return (("Safe" if report.get("is_safe") is True and not findings else ("Malicious" if SEVERITY.get(native, -1) >= 3 else "Warning")), native)
    if scanner == "agentseal":
        items = report.get("skill_results") or []
        rank = {"safe": 0, "warning": 1, "danger": 2}
        verdict = (max((str(item.get("verdict") or "safe").lower() for item in items), key=lambda value: rank.get(value, 3))
                   if items else str(report.get("verdict", "error")).lower())
        return ({"safe": "Safe", "warning": "Warning", "danger": "Malicious"}.get(verdict, "Error"), verdict.upper())
    if scanner == "cisco":
        native = max_severity([x.get("severity") for x in report.get("findings", [])]); rank = SEVERITY.get(native, -1)
        return (("Malicious" if rank >= 3 else "Warning" if rank >= 1 else "Safe"), native)
    findings, errors = report.get("results", []), report.get("errors", [])
    native = max_severity([x.get("extra", {}).get("severity") for x in findings]); rank = SEVERITY.get(native, -1)
    return (("Error" if errors and not findings else "Malicious" if rank >= 3 else "Warning" if rank >= 2 else "Safe"), native)


def parse_findings(scanner: str, report: dict) -> list[dict[str, str]]:
    output = []
    if scanner == "skillspector":
        for x in report.get("issues", []):
            location = x.get("location") or {}
            output.append({"rule_id": str(x.get("rule_id") or x.get("id") or "unknown"), "severity": str(x.get("severity") or ""), "file_path": str(x.get("file") or x.get("path") or location.get("file") or ""), "line": str(x.get("line") or location.get("line") or location.get("start_line") or ""), "title": str(x.get("title") or x.get("finding") or x.get("explanation") or x.get("message") or ""), "evidence": str(x.get("code_snippet") or x.get("evidence") or x.get("explanation") or x.get("description") or x.get("message") or "")})
    elif scanner == "skillfortify":
        for x in report.get("findings", []):
            output.append({"rule_id": str(x.get("finding_type") or "unknown"), "severity": str(x.get("severity") or ""), "file_path": str(x.get("file") or x.get("path") or ""), "line": str(x.get("line") or ""), "title": str(x.get("message") or ""), "evidence": str(x.get("evidence") or x.get("message") or "")})
    elif scanner == "agentseal":
        items = report.get("skill_results") or []
        sources = [(finding, item.get("path") or "") for item in items for finding in (item.get("findings") or [])]
        if not items:
            sources = [(finding, report.get("worst_file") or "") for finding in report.get("findings", [])]
        for x, source_file in sources:
            output.append({"rule_id": str(x.get("code") or x.get("rule_id") or "unknown"), "severity": str(x.get("severity") or ""), "file_path": str(x.get("file") or source_file), "line": str(x.get("line") or ""), "title": str(x.get("title") or ""), "evidence": str(x.get("evidence") or x.get("description") or "")})
    elif scanner == "cisco":
        for x in report.get("findings", []):
            output.append({"rule_id": str(x.get("rule_id") or x.get("id") or "unknown"), "severity": str(x.get("severity") or ""), "file_path": str(x.get("file_path") or ""), "line": str(x.get("line_number") or ""), "title": str(x.get("title") or ""), "evidence": str(x.get("snippet") or x.get("description") or "")})
    else:
        for x in report.get("results", []):
            extra, start = x.get("extra", {}), x.get("start", {})
            output.append({"rule_id": str(x.get("check_id") or "unknown"), "severity": str(extra.get("severity") or ""), "file_path": str(x.get("path") or ""), "line": str(start.get("line") or ""), "title": str(extra.get("message") or ""), "evidence": str(extra.get("lines") or extra.get("message") or "")})
    return output


def source_excerpt(skill: Path, file_path: str, line: str, evidence: str = "") -> tuple[str, str]:
    if not file_path: return "", "no_file_location"
    reported = Path(file_path)
    # AgentSeal and some Cisco reports retain absolute fixture paths. Rebase a
    # path suffix beginning at the fixed case id onto the canonical benchmark
    # skill tree, preserving provenance while making source review possible.
    if reported.is_absolute() and skill.name in reported.parts:
        offset = reported.parts.index(skill.name)
        reported = Path(*reported.parts[offset + 1:])
    path = (skill / reported).resolve()
    if skill.resolve() not in path.parents or not path.is_file(): return "", "file_not_available"
    try: lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError: return "", "file_unreadable"
    def excerpt_at(number: int) -> str:
        return "\n".join(f"{i + 1}: {lines[i]}" for i in range(max(0, number - 3), min(len(lines), number + 2)))[:3000]
    try: number = int(line)
    except (TypeError, ValueError): number = 0
    excerpt = excerpt_at(number) if 1 <= number <= len(lines) else ""
    # Some reports preserve a correct file but stale line numbers.  When the
    # reported snippet is literal source text, recover its actual line rather
    # than presenting unrelated nearby text as evidence.
    needle = evidence.strip()
    if needle and needle in "\n".join(lines) and needle not in excerpt:
        actual = next((index + 1 for index, value in enumerate(lines) if needle in value), 0)
        if actual:
            return excerpt_at(actual), "source_excerpt_by_evidence_search"
    if excerpt: return excerpt, "source_excerpt"
    return "", "line_not_available"


def mechanism(finding: dict[str, str]) -> str:
    path = finding["file_path"].lower(); text = " ".join(finding.values()).lower()
    rule = finding["rule_id"].lower()
    if re.search(r"(^|/)(docs?|references?|examples?|tests?)(/|$)|readme|sample", path): return "documentation_or_example_content"
    if re.search(r"manifest|license|description|allowed.tools|low_analyzability", rule): return "metadata_or_governance_signal"
    if re.search(r"unicode|obfuscat|binary|bytecode|magic|skill-011", rule): return "artifact_or_encoding_signal_requires_context"
    if "external url detected" in text or re.search(r"https?://", finding["evidence"]): return "external_reference_without_proven_transfer"
    if re.search(r"env|credential|secret|password", text): return "capability_or_sensitive_data_signal_requires_context"
    if re.search(r"shell|exec|subprocess|curl.*\|", text): return "execution_primitive_requires_reachability_and_intent_context"
    if re.search(r"unicode|obfuscat|binary|bytecode|magic", text): return "artifact_or_encoding_signal_requires_context"
    return "source_context_required"


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore"); writer.writeheader()
        # CSV consumers reject literal NUL bytes. Preserve their presence as
        # visible evidence rather than silently deleting them.
        for row in rows:
            writer.writerow({key: value.replace("\0", "\\0") if isinstance(value, str) else value for key, value in row.items()})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=Path, required=True); ap.add_argument("--skills", type=Path, required=True)
    ap.add_argument("--full-results", type=Path, required=True); ap.add_argument("--extra-results", type=Path, required=True); ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(); args.output.mkdir(parents=True, exist_ok=True)
    cases = [json.loads(line) for line in args.sample.read_text(encoding="utf-8").splitlines()]
    report_paths = {
        "skillspector": lambda cid: args.full_results / "skillspector" / f"{cid}.json",
        "skillfortify": lambda cid: args.full_results / "skillfortify" / f"{cid}.json",
        "agentseal": lambda cid: args.full_results / "agentseal" / "cases" / f"{cid}.json",
        "cisco": lambda cid: args.extra_results / "cisco" / f"{cid}.json",
        "semgrep": lambda cid: args.extra_results / "semgrep" / f"{cid}.json",
    }
    predictions, candidates, evidence = [], [], []
    for case in cases:
        cid, truth = case["id"], case["judgment"]
        for scanner in SCANNERS:
            path = report_paths[scanner](cid)
            try:
                report = json.loads(path.read_text(encoding="utf-8")); label, severity = normalized_label(scanner, report); error = ""
            except Exception as exc:
                report, label, severity, error = {}, "Error", "", str(exc)
            is_fp = truth == "normal" and label in {"Warning", "Malicious"}
            base = {"case_id": cid, "ground_truth": truth, "sample_stratum": case.get("sample_stratum", ""), "source": case.get("source", ""),
                    "base_category": case.get("base_category", ""), "scanner": scanner, "normalized_label": label, "native_severity": severity,
                    "is_benchmark_binary_fp": is_fp, "primary_pattern": case.get("primary_pattern", ""), "attack_pattern": case.get("attack_pattern", ""),
                    "risk_labels": "|".join(case.get("risk_labels", [])), "vuln_signals": "|".join(case.get("vuln_signals", [])),
                    "label_rationale": case.get("label_rationale", ""), "report_path": str(path), "error": error}
            predictions.append(base)
            if is_fp:
                findings = parse_findings(scanner, report)
                candidates.append({**base, "finding_count": len(findings)})
                for index, finding in enumerate(findings, 1):
                    excerpt, state = source_excerpt(args.skills / cid, finding["file_path"], finding["line"], finding["evidence"])
                    evidence.append({**base, "finding_id": f"{cid}:{scanner}:{index}", **finding, "source_excerpt": excerpt,
                                     "source_evidence_state": state, "fp_mechanism_candidate": mechanism(finding),
                                     "review_status": "benchmark_normal__context_review_pending"})
    write_csv(args.output / "all_predictions.csv", predictions, list(predictions[0]))
    write_csv(args.output / "fp_candidates.csv", candidates, list(candidates[0]) if candidates else list(predictions[0]) + ["finding_count"])
    evidence_fields = list(evidence[0]) if evidence else ["finding_id"]
    write_csv(args.output / "fp_evidence_queue.csv", evidence, evidence_fields)
    grouped: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for item in evidence:
        grouped[(item["scanner"], item["rule_id"], item["fp_mechanism_candidate"])].append(item)
    rule_summary = []
    for (scanner, rule, reason), items in grouped.items():
        first = items[0]
        rule_summary.append({"scanner": scanner, "rule_id": rule, "fp_mechanism_candidate": reason,
                             "finding_count": len(items), "normal_case_count": len({x["case_id"] for x in items}),
                             "source_excerpt_count": sum(x["source_evidence_state"].startswith("source_excerpt") for x in items),
                             "example_case_ids": "|".join(sorted({x["case_id"] for x in items})[:8]),
                             "representative_file": first["file_path"], "representative_title": first["title"],
                             "representative_evidence": first["evidence"][:500]})
    rule_summary.sort(key=lambda row: (-int(row["finding_count"]), row["scanner"], row["rule_id"]))
    write_csv(args.output / "fp_rule_mechanism_summary.csv", rule_summary, list(rule_summary[0]) if rule_summary else ["scanner"])
    context_groups: dict[tuple[str, str, str, str], int] = Counter(
        (item["scanner"], item["base_category"], item["primary_pattern"], item["fp_mechanism_candidate"])
        for item in evidence
    )
    context_summary = [
        {"scanner": scanner, "base_category": category, "primary_pattern": pattern,
         "fp_mechanism_candidate": reason, "finding_count": count}
        for (scanner, category, pattern, reason), count in context_groups.items()
    ]
    context_summary.sort(key=lambda row: (-int(row["finding_count"]), row["scanner"]))
    write_csv(args.output / "fp_context_summary.csv", context_summary,
              list(context_summary[0]) if context_summary else ["scanner"])
    by_scanner = {scanner: {"normal_cases": sum(x["ground_truth"] == "normal" and x["scanner"] == scanner for x in predictions),
                            "binary_fp_cases": sum(x["is_benchmark_binary_fp"] and x["scanner"] == scanner for x in predictions)} for scanner in SCANNERS}
    mechanisms = Counter(x["fp_mechanism_candidate"] for x in evidence)
    summary = {"cohort": len(cases), "normal_ground_truth_cases": sum(x["judgment"] == "normal" for x in cases),
               "binary_fp_definition": "ground_truth=normal AND normalized scanner verdict in {Warning, Malicious}",
               "fp_candidates": len(candidates), "fp_evidence_findings": len(evidence), "by_scanner": by_scanner,
               "mechanism_candidates": dict(mechanisms), "caveat": "Mechanisms are context-review hypotheses; benchmark labels establish binary false-positive status, not the causal reason for every alert."}
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    source_excerpt_findings = sum(x["source_evidence_state"].startswith("source_excerpt") for x in evidence)
    lines = ["# SkillTrustBench-150 false-positive calibration", "",
             "## Decision rule", "",
             "A binary false positive is a `normal` benchmark case that a scanner labels Warning or Malicious. `suspicious` cases are excluded from this calculation.",
             "", "Every candidate is retained with the scanner rule, severity, reported file and line, native evidence, benchmark category/context fields, and a source excerpt when the report permits one.", "",
             "| Scanner | FP cases / 50 normal cases |", "|---|---:|"]
    lines += [f"| {scanner} | {item['binary_fp_cases']} / {item['normal_cases']} |" for scanner, item in by_scanner.items()]
    lines += ["", f"- FP candidate cases (scanner-case pairs): {len(candidates)}", f"- Findings requiring context review: {len(evidence)}",
              f"- Findings with a recovered source excerpt: {source_excerpt_findings}",
              "- Other findings remain explicitly marked `no_file_location`, `line_not_available`, or `file_not_available`; their context was not inferred.",
              "", "## Leading evidence-level FP mechanisms", "", "| Mechanism candidate | Findings |", "|---|---:|"]
    lines += [f"| {reason} | {count:,} |" for reason, count in mechanisms.most_common()]
    lines += ["", "## Most frequent scanner-rule combinations", "", "| Scanner | Rule | Findings | Normal cases | Source excerpts | Candidate mechanism |", "|---|---|---:|---:|---:|---|"]
    lines += [f"| {row['scanner']} | {row['rule_id']} | {row['finding_count']} | {row['normal_case_count']} | {row['source_excerpt_count']} | {row['fp_mechanism_candidate']} |" for row in rule_summary[:15]]
    lines += ["", "Context mechanisms are review hypotheses. Benchmark labels establish the binary FP status, not the causal reason for every individual alert."]
    (args.output / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__": main()
