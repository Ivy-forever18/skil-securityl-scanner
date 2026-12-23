#!/usr/bin/env python3
"""Source-aware candidate FP causes, with a standalone taxonomy tree.

Assignments are deliberately labelled *candidates*: a static heuristic cannot
prove whether a rule alert is false or whether a normal skill has another bug.
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "results/skilltrustbench_full_5520"
EVAL = BASE / "evaluation"
INDEX = BASE / "fp_source_review"
OUT = INDEX

TREE = {
    "C1": ("Content role confusion", [
        ("C1a", "Test fixture or attack payload"),
        ("C1b", "Documentation or example treated as active behavior"),
        ("C1c", "Negation or defensive guidance ignored"),
    ]),
    "C2": ("Signal-to-harm escalation", [
        ("C2a", "URL or network primitive called exfiltration"),
        ("C2b", "Credential-shaped text called exposure or access"),
        ("C2c", "Dual-use command, file access, or automation called abuse"),
    ]),
    "C3": ("Flow and reachability gap", [
        ("C3a", "Taint, injection, or cross-file path not established"),
        ("C3b", "Code primitive flagged without execution context"),
    ]),
    "C4": ("Artifact interpretation", [
        ("C4a", "Unicode or invisible-character interpretation"),
        ("C4b", "Encoding, binary, or file-type interpretation"),
    ]),
    "C5": ("Policy and hygiene conflation", [
        ("C5a", "Manifest or permission metadata"),
        ("C5b", "Dependency or version hygiene"),
    ]),
    "C9": ("Unresolved", [
        ("C9a", "Insufficient context or unmapped signal"),
    ]),
}
LEAVES = {code: title for _, (_, children) in TREE.items() for code, title in children}


def read_csv(path: Path) -> list[dict[str, str]]:
    csv.field_size_limit(sys.maxsize)
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: value.replace("\0", "\\0") if isinstance(value, str) else value
                             for field, value in row.items()})


def classify(finding: dict[str, str], context: dict[str, str]) -> tuple[str, str]:
    scanner = finding["scanner"]
    rule = finding["rule_id"]
    title = finding["title"].lower()
    evidence = finding["evidence"].lower()
    role = context["resolved_role"]
    excerpt = context["source_excerpt"].lower()
    path = context["resolved_path"].lower()

    if rule.startswith(("MANIFEST_", "ALLOWED_TOOLS_", "TOOL_ABUSE_UNDECLARED", "LOW_ANALYZABILITY")) or rule in {"LP1", "LP3", "LP4", "AE1", "capability_violation"}:
        return "C5a", "rule_is_metadata_or_permission"
    if rule.startswith(("SUPPLY_CHAIN_", "TOOL_ABUSE_SYSTEM_PACKAGE")) or rule in {"SC1", "SC4", "SC6", "SC9", "RP1"}:
        return "C5b", "rule_is_dependency_or_version"
    if rule in {"SKILL-011", "UNICODE_OBFUSCATED_INSTRUCTION", "HOMOGLYPH_ATTACK", "P2", "P9", "TP2", "AE4"}:
        return "C4a", "rule_is_unicode_or_invisible_text"
    if rule in {"FILE_MAGIC_MISMATCH", "UNANALYZABLE_BINARY", "BINARY_FILE_DETECTED", "HIDDEN_DATA_FILE", "HIDDEN_EXECUTABLE_SCRIPT", "AE2", "AE3"}:
        return "C4b", "rule_is_artifact_format"

    if role == "test_or_fixture":
        return "C1a", "source_is_test_or_fixture"
    if role in {"documentation", "example"}:
        return "C1b", "source_is_documentation_or_example"
    if re.search(r"(?:\b(?:do not|don't|never|without|avoid|reject|blocked|prevent)\b|不需要|不要|禁止|拒绝|阻止|仅供测试|测试用)", excerpt) and rule in {"PE2", "EA2", "EA3", "TM1", "TM2", "P1", "P3", "P4", "SKILL-001", "YARA_jailbreak_generic"}:
        return "C1c", "negative_or_defensive_context_lexical"

    if rule.startswith(("BEHAVIOR_BASH_TAINT", "BEHAVIOR_CROSSFILE", "BEHAVIOR_ENV_VAR_EXFIL", "SQL_INJECTION", "PATH_TRAVERSAL", "PIPELINE_TAINT", "YARA_sql", "YARA_command_injection")) or rule == "info_flow":
        return "C3a", "rule_asserts_data_flow_or_injection"
    if rule.startswith(("COMMAND_INJECTION_", "COMPOUND_", "BEHAVIOR_EVAL", "RESOURCE_ABUSE_", "FIND_EXEC_", "YARA_code_execution")) or rule in {"AST3", "AST4", "AST5", "AST7", "AST10", "TT2", "TM3", "OH1", "OH3"}:
        return "C3b", "rule_flags_code_primitive"

    if rule.startswith(("DATA_EXFIL_NETWORK", "DATA_EXFIL_JS_NETWORK", "DATA_EXFIL_SOCKET", "NETWORK_")) or rule in {"E1", "SC2", "TT3", "SKILL-007"} or title.startswith(("external url", "dns exfiltration", "dns lookup")):
        return "C2a", "network_or_url_signal"
    if rule.startswith(("SECRET_", "DATA_EXFIL_JS_FS", "DATA_EXFIL_SENSITIVE_FILES", "YARA_credential_harvesting")) or rule in {"PE1", "PE3", "E3", "SKILL-001", "SKILL-008"} or title.startswith(("sensitive environment", "credential", "secret")):
        return "C2b", "credential_or_sensitive_data_signal"
    if rule.startswith(("TOOL_ABUSE_", "SOCIAL_ENG_", "PROMPT_", "YARA_autonomy", "YARA_coercive", "YARA_jailbreak", "YARA_system_manipulation")) or rule in {"SKILL-003", "SKILL-009", "RA1", "RA2", "TM1", "TM2", "PE2", "P6", "AS1", "AS3", "EA1", "EA2", "EA3", "EA4", "AR1", "AR2", "AR3", "MP1", "MP2", "MP3", "E4", "YR1", "YR4"} or title.startswith(("inline interpreter", "destructive operation", "remote code", "review: instructs")):
        return "C2c", "dual_use_behavior_signal"
    if role == "instruction_or_documentation" and ("example" in excerpt or "示例" in excerpt):
        return "C1b", "source_explicitly_says_example"
    if not context["resolved_path"]:
        return "C9a", "source_not_located"
    return "C9a", "mechanism_requires_manual_review"


def svg_tree(counts: Counter, pair_counts: Counter) -> str:
    width, height = 1900, 1100
    root_x, top_x, leaf_x = 30, 360, 850
    root_y, box_h = 480, 56
    colors = {"C1": "#1D74B5", "C2": "#B55D15", "C3": "#8056AE", "C4": "#27836E", "C5": "#A54161", "C9": "#637080"}
    y = 88
    fragments = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
                 f'<rect x="0" y="0" width="{width}" height="{height}" fill="#FCFDFE"/>',
                 '<style>text{font-family:Arial,"Noto Sans",sans-serif;fill:#17212B}.title{font-size:31px;font-weight:700}.sub{font-size:17px;fill:#526172}.root{font-size:21px;font-weight:700}.branch{font-size:20px;font-weight:700}.leaf{font-size:17px}.num{font-size:16px;fill:#475667}</style>',
                 '<text x="30" y="42" class="title">False-positive mechanism taxonomy · source-aware candidates</text>',
                 '<text x="30" y="68" class="sub">Unit: native finding; counts are candidate assignments. A normal benchmark label does not validate each alert.</text>',
                 f'<rect x="{root_x}" y="{root_y}" width="270" height="76" rx="12" fill="#EAF0F6" stroke="#8DA1B6"/>',
                 f'<text x="{root_x+18}" y="{root_y+32}" class="root">Benchmark FP findings</text>',
                 f'<text x="{root_x+18}" y="{root_y+58}" class="num">n={sum(counts.values()):,}</text>']
    centers = []
    for parent, (label, children) in TREE.items():
        start = y
        color = colors[parent]
        for code, child in children:
            fragments.append(f'<rect x="{leaf_x}" y="{y}" width="1000" height="{box_h}" rx="9" fill="#FFFFFF" stroke="{color}" stroke-width="1.4"/>')
            fragments.append(f'<text x="{leaf_x+17}" y="{y+34}" class="leaf">{html.escape(code + "  " + child)}</text>')
            fragments.append(f'<text x="{leaf_x+790}" y="{y+34}" class="num">{counts[code]:,} findings</text>')
            y += 65
        center = (start + y - 65 + box_h) / 2
        centers.append(center)
        parent_count = sum(counts[code] for code, _ in children)
        fragments.append(f'<rect x="{top_x}" y="{center-36}" width="425" height="72" rx="10" fill="{color}"/>')
        fragments.append(f'<text x="{top_x+16}" y="{center-6}" class="branch" fill="#FFFFFF" style="fill:#FFFFFF">{html.escape(parent + "  " + label)}</text>')
        fragments.append(f'<text x="{top_x+16}" y="{center+22}" class="num" fill="#FFFFFF" style="fill:#FFFFFF">{parent_count:,} findings · {pair_counts[parent]:,} FP pairs</text>')
        child_y = start + box_h / 2
        for _ in children:
            fragments.append(f'<path d="M {top_x+425} {center} L {leaf_x-24} {center} L {leaf_x-24} {child_y} L {leaf_x} {child_y}" fill="none" stroke="{color}" stroke-width="1.5"/>')
            child_y += 65
        y += 20
    for center in centers:
        fragments.append(f'<path d="M {root_x+270} {root_y+38} L {top_x-25} {root_y+38} L {top_x-25} {center} L {top_x} {center}" fill="none" stroke="#8393A2" stroke-width="1.7"/>')
    fragments.append('<text x="30" y="1075" class="sub">C9 retains unresolved evidence; C1-C5 are hypotheses pending full manual adjudication. Pair counts overlap across branches.</text>')
    fragments.append('</svg>')
    return "\n".join(fragments) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=Path, default=BASE)
    args = ap.parse_args()
    eval_dir = args.base / "evaluation"
    out_dir = args.base / "fp_source_review"
    out_dir.mkdir(parents=True, exist_ok=True)
    fps = read_csv(eval_dir / "false_positives.csv")
    findings = read_csv(eval_dir / "false_positive_findings.csv")
    signals_path = args.base / "fp_taxonomy/fp_findings_taxonomy.csv"
    signal_taxonomy = ({row["finding_id"]: row["taxonomy_id"] for row in read_csv(signals_path)}
                       if signals_path.exists() else {})
    contexts = {row["finding_id"]: row for row in read_csv(out_dir / "finding_source_context.csv")}
    if len(contexts) != len(findings):
        raise ValueError("Source index and findings have different coverage")
    outputs = []
    by_pair: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in findings:
        fid = f"{row['case_id']}:{row['scanner']}:{row['finding_index']}"
        context = contexts[fid]
        cause, basis = classify(row, context)
        out = {
            "finding_id": fid, "case_id": row["case_id"], "scanner": row["scanner"],
            "finding_index": row["finding_index"], "rule_id": row["rule_id"],
            "severity": row["severity"], "cause_candidate_id": cause,
            "signal_id": signal_taxonomy.get(fid, "unmapped"),
            "cause_candidate_name": LEAVES[cause], "candidate_basis": basis,
            "review_status": "automatic_candidate__human_review_pending",
            "source_match_state": context["source_match_state"],
            "source_role": context["resolved_role"], "source_path": context["source_path"],
            "source_line": context["resolved_line"], "source_excerpt": context["source_excerpt"],
            "title": row["title"][:500], "native_evidence": row["evidence"][:500],
        }
        outputs.append(out)
        by_pair[row["case_id"], row["scanner"]].append(out)
    write_csv(out_dir / "finding_cause_candidates.csv", outputs, list(outputs[0]) if outputs else ["finding_id"])
    pairs = []
    for fp in fps:
        items = by_pair[fp["case_id"], fp["scanner"]]
        leaves = sorted({x["cause_candidate_id"] for x in items})
        overall_severity = ""
        overall_score = ""
        if fp["scanner"] == "skillspector":
            report = json.loads(Path(fp["report_path"]).read_text(encoding="utf-8"))
            assessment = report.get("risk_assessment") or {}
            overall_severity = str(assessment.get("severity") or "")
            overall_score = str(assessment.get("score") or "")
        pairs.append({
            "case_id": fp["case_id"], "scanner": fp["scanner"],
            "prediction": fp["prediction"], "finding_count": len(items),
            "native_overall_severity": overall_severity,
            "native_overall_score": overall_score,
            "tier_disagrees_with_native_overall": int(
                fp["scanner"] == "skillspector" and
                ((fp["prediction"] == "Malicious" and overall_severity not in {"HIGH", "CRITICAL"}) or
                 (fp["prediction"] == "Warning" and overall_severity == "LOW"))
            ),
            "cause_candidate_ids": "|".join(leaves),
            "cause_candidate_branches": "|".join(sorted({x[:2] for x in leaves})),
            "unresolved_finding_count": sum(x["cause_candidate_id"] == "C9a" for x in items),
            "source_unmatched_finding_count": sum(x["source_match_state"] in {"no_source_match", "reported_file_not_found"} for x in items),
            "review_status": "automatic_candidate__human_review_pending",
            "report_path": fp["report_path"],
        })
    write_csv(out_dir / "fp_pair_cause_candidates.csv", pairs, list(pairs[0]) if pairs else ["case_id"])
    matrix_counts = Counter((x["scanner"], x["signal_id"], x["cause_candidate_id"]) for x in outputs)
    matrix = [{"scanner": scanner, "signal_id": signal, "cause_candidate_id": cause,
               "finding_count": count} for (scanner, signal, cause), count in matrix_counts.items()]
    matrix.sort(key=lambda row: (row["scanner"], row["signal_id"], -row["finding_count"], row["cause_candidate_id"]))
    write_csv(out_dir / "scanner_signal_cause_matrix.csv", matrix, list(matrix[0]) if matrix else ["scanner"])
    case_groups: dict[str, list[dict]] = defaultdict(list)
    for row in pairs:
        case_groups[row["case_id"]].append(row)
    high_by_case = Counter(item["case_id"] for item in outputs if item["severity"].upper() in {"HIGH", "CRITICAL"})
    case_queue = []
    for case_id, group in case_groups.items():
        flags = sorted({code for row in group for code in row["cause_candidate_ids"].split("|") if code})
        unmatched = sum(int(row["source_unmatched_finding_count"]) for row in group)
        severity_review = high_by_case[case_id]
        case_queue.append({
            "case_id": case_id, "fp_scanners": "|".join(sorted(row["scanner"] for row in group)),
            "fp_scanner_count": len(group), "finding_count": sum(int(row["finding_count"]) for row in group),
            "high_or_critical_finding_count": severity_review,
            "source_unmatched_finding_count": unmatched,
            "cause_candidate_ids": "|".join(flags),
            "review_priority_score": 10 * unmatched + 3 * severity_review + len(group),
            "review_status": "not_manually_adjudicated",
        })
    case_queue.sort(key=lambda row: (-row["review_priority_score"], row["case_id"]))
    write_csv(out_dir / "case_review_queue.csv", case_queue, list(case_queue[0]) if case_queue else ["case_id"])
    counts = Counter(x["cause_candidate_id"] for x in outputs)
    pair_counts = Counter(branch for row in pairs for branch in row["cause_candidate_branches"].split("|") if branch)
    (out_dir / "fp_cause_taxonomy_tree.svg").write_text(svg_tree(counts, pair_counts), encoding="utf-8")
    summary = {
        "fp_pairs": len(pairs), "findings": len(outputs),
        "candidate_cause_counts": dict(sorted(counts.items())),
        "candidate_branch_pair_counts": dict(sorted(pair_counts.items())),
        "unresolved_pairs": sum("C9" in x["cause_candidate_branches"] for x in pairs),
        "skillspector_tier_disagrees_with_native_overall": sum(x["tier_disagrees_with_native_overall"] for x in pairs),
        "status": "Automated source-aware candidates, not adjudicated causes",
    }
    (out_dir / "cause_candidate_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
