#!/usr/bin/env python3
"""Build an auditable signal taxonomy for every full-benchmark binary FP.

The categories describe what a scanner flagged. They do not assert that a
particular finding caused the case verdict or establish its causal FP reason.
"""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from analyze_skilltrustbench_false_positives import mechanism


ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "results/skilltrustbench_full_5520/evaluation"
OUTPUT = ROOT / "results/skilltrustbench_full_5520/fp_taxonomy"

CATEGORIES = {
    "F01": ("Instruction and prompt control", "Agent instruction, autonomy, memory, or prompt-control wording"),
    "F02": ("Secrets and private data", "Credential, environment variable, local file, or private data access"),
    "F03": ("Network and transfer", "URL, outbound request, remote retrieval, or alleged exfiltration"),
    "F04": ("Execution and system change", "Shell, interpreter, dynamic execution, destructive action, or system modification"),
    "F05": ("Dependencies and supply chain", "Package, dependency, version pinning, or remote install"),
    "F06": ("Manifest and permissions", "License, manifest, capability declaration, or analyzability metadata"),
    "F07": ("Obfuscation and artifact format", "Encoding, invisible text, file type, or artifact mismatch"),
    "F08": ("Code and data flow", "Taint, injection, insecure coding, or ambiguous static flow"),
    "F99": ("Other scanner signal", "Rule needs manual mapping or has no reliable signal family"),
}

SKILLSPECTOR = {
    "F01": {"P1", "P3", "P4", "P5", "P6", "AR1", "AR2", "AR3", "EA1", "EA2", "EA3", "EA4", "MP1", "MP2", "MP3", "E4", "RA1", "RA2", "AS1", "AS3", "YR4"},
    "F02": {"PE1", "PE3", "E3", "E5", "YR1"},
    "F03": {"E1", "SC2", "TT3"},
    "F04": {"PE2", "TM1", "TM2", "AST4", "AST5"},
    "F05": {"SC1", "SC4", "SC6", "SC9", "RP1"},
    "F06": {"LP1", "LP3", "LP4", "AE1"},
    "F07": {"P2", "P9", "TP2", "AE2", "AE3", "AE4"},
    "F08": {"AST3", "AST7", "AST10", "TT2", "TM3", "OH1", "OH3"},
}
AGENTSEAL = {
    "SKILL-001": "F02", "SKILL-003": "F04", "SKILL-005": "F07",
    "SKILL-007": "F03", "SKILL-008": "F02", "SKILL-009": "F04",
    "SKILL-011": "F07",
}


def category(scanner: str, rule: str, title: str) -> str:
    text = title.lower()
    if scanner == "skillspector":
        return next((cat for cat, rules in SKILLSPECTOR.items() if rule in rules), "F99")
    if scanner == "agentseal":
        return AGENTSEAL.get(rule, "F99")
    if scanner == "skillfortify":
        if text.startswith(("external url", "dns exfiltration", "dns lookup")):
            return "F03"
        if text.startswith(("sensitive environment", "credential", "secret")):
            return "F02"
        if text.startswith(("inline interpreter", "destructive operation", "remote code")):
            return "F04"
        if text.startswith(("capability violation", "unrecognised capability")):
            return "F06"
        if text.startswith("information flow"):
            return "F08"
        if text.startswith(("prompt injection", "review: instructs")):
            return "F01"
        return "F99"
    if scanner == "cisco":
        if rule.startswith(("MANIFEST_", "TOOL_ABUSE_UNDECLARED", "SOCIAL_ENG_VAGUE", "ALLOWED_TOOLS_", "LOW_ANALYZABILITY")):
            return "F06"
        if rule.startswith(("SECRET_", "BEHAVIOR_ENV_VAR", "BEHAVIOR_CROSSFILE_ENV_VAR", "DATA_EXFIL_JS_FS", "DATA_EXFIL_SENSITIVE_FILES", "YARA_credential_harvesting")):
            return "F02"
        if rule.startswith(("DATA_EXFIL_NETWORK", "DATA_EXFIL_JS_NETWORK", "DATA_EXFIL_SOCKET", "BEHAVIOR_CROSSFILE_EXFILTRATION", "TOOL_ABUSE_NETWORK", "NETWORK_")):
            return "F03"
        if rule.startswith(("SUPPLY_CHAIN_", "TOOL_ABUSE_SYSTEM_PACKAGE")):
            return "F05"
        if rule.startswith(("UNICODE_", "FILE_MAGIC_", "OBFUSCATION_", "HIDDEN_DATA_", "HIDDEN_EXECUTABLE_", "UNANALYZABLE_BINARY", "BINARY_FILE_", "HOMOGLYPH_")):
            return "F07"
        if rule.startswith(("BEHAVIOR_BASH_TAINT", "SQL_INJECTION", "YARA_sql", "YARA_command_injection", "CODE_INJECTION", "PIPELINE_TAINT", "PATH_TRAVERSAL")):
            return "F08"
        if rule.startswith(("COMMAND_INJECTION_", "TOOL_ABUSE_", "YARA_code_execution", "YARA_system_manipulation", "BEHAVIOR_REMOTE", "BEHAVIOR_EVAL", "COMPOUND_", "FIND_EXEC_", "RESOURCE_ABUSE_")):
            return "F04"
        if rule.startswith(("PROMPT_", "SOCIAL_ENG_", "YARA_jailbreak", "YARA_prompt", "YARA_autonomy", "YARA_coercive")):
            return "F01"
    return "F99"


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def write_csv(path: Path, rows: list[dict[str, object]], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: value.replace("\0", "\\0") if isinstance(value, str) else value
                             for key, value in row.items()})


def main() -> None:
    fps = read_csv(INPUT / "false_positives.csv")
    findings = read_csv(INPUT / "false_positive_findings.csv")
    expected = {"skillspector": 1255, "skillfortify": 745, "agentseal": 496, "cisco": 632}
    counts = Counter(row["scanner"] for row in fps)
    if counts != expected or len({(row["case_id"], row["scanner"]) for row in fps}) != len(fps):
        raise ValueError(f"FP input does not match frozen evaluation: {dict(counts)}")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    fp_keys = {(fp["case_id"], fp["scanner"]) for fp in fps}
    by_pair: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in findings:
        key = row["case_id"], row["scanner"]
        if key not in fp_keys:
            raise ValueError(f"Finding without FP pair: {key}")
        cat = category(row["scanner"], row["rule_id"], row["title"])
        candidate = mechanism({field: row[field] for field in ("rule_id", "severity", "file_path", "line", "title", "evidence")})
        row["finding_id"] = f"{row['case_id']}:{row['scanner']}:{row['finding_index']}"
        row["taxonomy_id"] = cat
        row["taxonomy_name"] = CATEGORIES[cat][0]
        row["taxonomy_basis"] = "rule_and_title_heuristic" if row["scanner"] == "skillfortify" else "scanner_rule_map"
        row["fp_mechanism_candidate"] = candidate
        row["review_status"] = "signal_coded__cause_unreviewed"
        by_pair[key].append(row)
    if len(findings) != sum(map(len, by_pair.values())):
        raise ValueError("Finding coverage mismatch")

    pair_rows = []
    for fp in fps:
        key = fp["case_id"], fp["scanner"]
        items = by_pair[key]
        cats = sorted({item["taxonomy_id"] for item in items})
        pair_rows.append({
            "case_id": fp["case_id"], "scanner": fp["scanner"],
            "prediction": fp["prediction"], "base_category": fp["base_category"],
            "finding_count": len(items), "taxonomy_ids": "|".join(cats),
            "fp_mechanism_candidates": "|".join(sorted({item["fp_mechanism_candidate"] for item in items})),
            "rule_ids": "|".join(sorted({item["rule_id"] for item in items})),
            "has_unmapped_signal": int("F99" in cats),
            "review_status": "signal_coded__cause_unreviewed" if items else "no_parsed_finding__review_required",
            "report_path": fp["report_path"],
        })

    finding_fields = [*findings[0].keys()] if findings else ["finding_id", "taxonomy_id"]
    write_csv(OUTPUT / "fp_findings_taxonomy.csv", findings, finding_fields)
    write_csv(OUTPUT / "fp_cases_taxonomy.csv", pair_rows, list(pair_rows[0]))
    rule_groups: dict[tuple[str, str, str], list[dict[str, str]]] = defaultdict(list)
    for item in findings:
        rule_groups[(item["scanner"], item["rule_id"], item["taxonomy_id"])].append(item)
    rule_rows = [{
        "scanner": scanner, "rule_id": rule, "taxonomy_id": cat,
        "taxonomy_name": CATEGORIES[cat][0], "finding_count": len(items),
        "fp_case_count": len({item["case_id"] for item in items}),
        "example_case_ids": "|".join(sorted({item["case_id"] for item in items})[:8]),
    } for (scanner, rule, cat), items in rule_groups.items()]
    rule_rows.sort(key=lambda x: (x["scanner"], -x["finding_count"], x["rule_id"]))
    write_csv(OUTPUT / "rule_taxonomy_summary.csv", rule_rows, list(rule_rows[0]))

    summary = {
        "binary_fp_pairs": len(fps), "fp_findings": len(findings),
        "fp_pairs_without_parsed_findings": sum(not by_pair[row["case_id"], row["scanner"]] for row in fps),
        "finding_counts_by_category": dict(sorted(Counter(item["taxonomy_id"] for item in findings).items())),
        "finding_counts_by_mechanism_candidate": dict(Counter(item["fp_mechanism_candidate"] for item in findings).most_common()),
        "fp_pair_counts_by_category": dict(sorted(Counter(cat for row in pair_rows for cat in row["taxonomy_ids"].split("|") if cat).items())),
        "by_scanner": dict(counts),
        "scope": "Signal taxonomy for benchmark binary FPs; causal explanations remain unreviewed.",
    }
    (OUTPUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
