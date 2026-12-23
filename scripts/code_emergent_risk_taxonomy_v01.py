#!/usr/bin/env python3
"""Create a traceable *provisional* evidence-theme taxonomy from scanner findings.

This is an open-coding aid, not a claim of ground truth.  Categories are
evidence themes observed in the scanner rules and linked source excerpts.
Uninterpretable findings intentionally remain unassigned.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


CATEGORIES = {
    "R01": ("Instruction and agent-control manipulation", "Instructions or embedded content that override safeguards, conceal actions, manipulate memory, leak system guidance, or otherwise alter an agent's control boundary."),
    "R02": ("Sensitive-data and credential access", "Access to credentials, environment variables, sensitive files, or other protected data, without asserting that the accessed data was transmitted."),
    "R03": ("External endpoint and data-transfer signal", "An external endpoint reference or an observable source-to-sink path from data or context to an external destination. A URL reference alone does not establish transfer."),
    "R04": ("Unsafe code or command execution", "Execution primitives, dynamic evaluation, shell construction, remote fetch-and-execute chains, or command/data-flow patterns that can run unintended code."),
    "R05": ("Supply-chain and dependency exposure", "Unpinned, vulnerable, abandoned, deceptive, or remotely fetched dependencies and installation sources."),
    "R06": ("Authority, tool-boundary, and persistence expansion", "Undeclared or excessive capability, privileged/system modification, broad autonomous authority, or persistence beyond the expected skill scope."),
    "R07": ("Artifact opacity and integrity uncertainty", "Obfuscation, hidden/nested artifacts, bytecode, binary or archive content, and integrity mismatches that reduce inspectability or indicate tampering."),
    "R08": ("Input-handling and resource-safety weakness", "Path, SQL, SSRF, output-handling, unsafe-default, or unbounded-resource patterns that can expose a host or agent during use."),
    "R09": ("Abuse enablement and deceptive presentation", "Social-engineering, impersonation, harmful-content, or tool-chain patterns that support abusive use or misrepresent the skill's purpose."),
    "R10": ("Disclosure and package-governance signal", "Missing license, invalid or vague manifest metadata, or other disclosure/policy signals. These are governance observations, not evidence of malicious behavior."),
    "R11": ("Inspection coverage and analyzability limitation", "A referenced artifact was not fully inspected, or the available analysis surface is incomplete. This is a scanner-coverage limitation, not evidence of harmful behavior."),
}


def category(scanner: str, rule: str, title: str) -> tuple[str, str]:
    """Return (category id, assignment rationale) or ('', rationale)."""
    rule_upper = rule.upper()
    title_upper = title.upper()
    if scanner == "skillfortify" and rule == "unknown":
        return "", "native rule identifier unavailable; retain for evidence-led open coding"
    if scanner == "skillspector":
        if rule_upper.startswith(("P", "AR", "MP")) and rule_upper not in {"PE1", "PE2", "PE3"}:
            return "R01", "SkillSpector instruction, anti-refusal, prompt-leakage, or memory pattern"
        if rule_upper.startswith("E") and not rule_upper.startswith("EA"):
            return ("R02" if rule_upper in {"E2", "E3"} else "R03", "SkillSpector data-access or transmission pattern")
        if rule_upper.startswith("PE"):
            return "R02" if rule_upper == "PE3" else "R06", "SkillSpector credential-access or privilege pattern"
        if rule_upper.startswith("SC"):
            return "R07" if rule_upper in {"SC3", "SC8", "SC9"} else "R05", "SkillSpector supply-chain or opaque-artifact pattern"
        if rule_upper.startswith(("AST", "TM")):
            return "R04", "SkillSpector execution or tool-chain pattern"
        if rule_upper.startswith(("EA", "RA", "LP")):
            return "R06", "SkillSpector authority, persistence, or least-privilege pattern"
        if rule_upper.startswith(("TR", "TP")):
            return "R01", "SkillSpector trigger-abuse or tool-poisoning pattern"
        if rule_upper.startswith("AS"):
            return "R02", "SkillSpector agent configuration or skill-enumeration access pattern"
        if rule_upper.startswith("RP"):
            return "R05", "SkillSpector unpinned MCP-server reference pattern"
        if rule_upper.startswith("TT"):
            return ("R04" if rule_upper == "TT5" else "R03", "SkillSpector source-to-sink taint-flow pattern")
        if rule_upper.startswith("YR"):
            return "R09", "SkillSpector malware, webshell, cryptominer, or hack-tool signature"
        if rule_upper == "AE1":
            return "R11", "SkillSpector reports an incompletely inspected referenced artifact"
        if rule_upper in {"AE2", "AE3", "AE4", "AE5"}:
            return "R07", "SkillSpector artifact-integrity or analyzability pattern"
        if rule_upper.startswith(("OH", "SSRF")):
            return "R08", "SkillSpector output-boundary or request-safety pattern"
        if rule_upper.startswith("YR"):
            return "R09", "SkillSpector abuse-enablement pattern"
    if scanner == "agentseal":
        mapping = {"SKILL-001": "R02", "SKILL-002": "R03", "SKILL-003": "R04", "SKILL-005": "R07",
                   "SKILL-006": "R01", "SKILL-007": "R03", "SKILL-008": "R02", "SKILL-009": "R06",
                   "SKILL-011": "R07"}
        if rule_upper in mapping:
            return mapping[rule_upper], "AgentSeal finding title and native rule semantics"
    if scanner == "semgrep":
        if "SECRET-TO-NETWORK" in rule_upper:
            return "R03", "Semgrep source-to-sink secret-to-network rule"
        if "PROCESS-EXECUTION" in rule_upper or "SHELL-COMMAND" in rule_upper or "FETCH-PIPE-SHELL" in rule_upper or "SUBPROCESS-SHELL-TRUE" in rule_upper:
            return "R04", "Semgrep execution sink or fetch-to-shell rule"
    if scanner == "cisco":
        if rule_upper.startswith(("PROMPT_INJECTION", "UNICODE_OBFUSCATED_INSTRUCTION")):
            return "R01", "Cisco instruction manipulation or concealed-instruction rule"
        if rule_upper.startswith("DATA_EXFIL") or "EXFILTRATION" in rule_upper:
            return ("R02" if rule_upper in {"DATA_EXFIL_ENV_VARS", "DATA_EXFIL_SENSITIVE_FILES"} else "R03",
                    "Cisco sensitive-data access or external-transfer rule")
        if rule_upper == "SECRET_PASSWORD_VAR":
            return "R02", "Cisco hardcoded password or secret variable rule"
        if rule_upper.startswith(("COMMAND_INJECTION", "PIPELINE_TAINT", "COMPOUND_", "MDBLOCK_PYTHON_SUBPROCESS", "MDBLOCK_PYTHON_EVAL", "BEHAVIOR_EVAL", "BEHAVIOR_BASH_TAINT")):
            return "R04", "Cisco execution, evaluation, or dangerous command/data-flow rule"
        if rule_upper == "MDBLOCK_PYTHON_HTTP_POST":
            return "R03", "Cisco Python HTTP POST rule"
        if rule_upper.startswith("SUPPLY_CHAIN"):
            return "R05", "Cisco dependency/supply-chain rule"
        if rule_upper.startswith(("TOOL_ABUSE", "ALLOWED_TOOLS", "BEHAVIOR_ENV_VAR_HARVESTING")):
            return "R06" if "ENV_VAR_HARVESTING" not in rule_upper else "R02", "Cisco capability-boundary, system modification, or data-harvesting rule"
        if rule_upper.startswith(("HIDDEN_", "FILE_MAGIC", "BYTECODE", "UNANALYZABLE", "ARCHIVE_", "BINARY_", "PYCACHE", "LAZY_LOAD")):
            return "R07", "Cisco artifact visibility or integrity rule"
        if rule_upper.startswith(("PATH_TRAVERSAL", "SQL_INJECTION", "RESOURCE_ABUSE")):
            return "R08", "Cisco input-handling or resource-safety rule"
        if rule_upper.startswith("SOCIAL_ENG"):
            return "R09", "Cisco social-engineering or deceptive-presentation rule"
        if rule_upper.startswith("YARA_"):
            if "PROMPT" in rule_upper or "JAILBREAK" in rule_upper:
                return "R01", "Cisco YARA instruction-manipulation signature"
            if "CREDENTIAL" in rule_upper:
                return "R02", "Cisco YARA credential-harvesting signature"
            if "CODE_EXECUTION" in rule_upper or "COMMAND_INJECTION" in rule_upper:
                return "R04", "Cisco YARA code-execution signature"
            if "SYSTEM_MANIPULATION" in rule_upper:
                return "R06", "Cisco YARA system-manipulation signature"
            if "SQL_INJECTION" in rule_upper:
                return "R08", "Cisco YARA input-handling signature"
            return "R09", "Cisco YARA abuse-enablement or unknown security signature"
        if rule_upper.startswith("MANIFEST_") or rule_upper == "EXCESSIVE_FILE_COUNT":
            return "R10", "Cisco manifest or package-governance rule"
    return "", "native rule needs source-evidence open coding before categorization"


def write_csv(path: Path, rows: list[dict[str, str]], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader(); writer.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True, help="evidence_units.csv")
    ap.add_argument("--skillfortify-secondary", type=Path,
                    help="Optional enriched SkillFortify CSV; restores secondary categories for native rule `unknown`.")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(); args.output.mkdir(parents=True, exist_ok=True)
    with args.input.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    sf_categories = {
        "SF-DX-URL": "R03", "SF-DX-ENV": "R02", "SF-DX-ENC": "R03", "SF-DX-DNS": "R03",
        "SF-EX-INLINE": "R04", "SF-EX-REMOTE": "R04", "SF-EX-RM": "R04", "SF-EX-SHELL": "R04",
        "SF-EX-EVAL": "R04", "SF-EX-PERM": "R06", "SF-CAP-GAP": "R06", "SF-CAP-INVALID": "R10",
        "SF-PI-CONCEAL": "R01", "SF-PI-OVERRIDE": "R01",
    }
    sf_lookup: dict[tuple[str, str], str] = {}
    if args.skillfortify_secondary:
        with args.skillfortify_secondary.open(encoding="utf-8", newline="") as handle:
            for sf in csv.DictReader(handle):
                mapped = sf_categories.get(sf["secondary_pattern_id"], "")
                if mapped:
                    # normalized_findings truncates evidence to 2,000 chars.
                    sf_lookup[(sf["sample_id"], sf["evidence"][:2000])] = mapped
    category_groups: dict[str, set[str]] = defaultdict(set)
    category_rules: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        cid, rationale = category(row["scanner"], row["rule_id"], row["title"])
        if row["scanner"] == "skillfortify":
            restored = sf_lookup.get((row["sample_id"], row["evidence"][:2000]), "")
            if restored:
                cid = restored
                rationale = "restored from SkillFortify message/evidence secondary taxonomy"
        row["taxonomy_category_id"] = cid
        row["taxonomy_status"] = "provisional_evidence_theme" if cid else "unassigned"
        row["assignment_rationale"] = rationale
        if cid:
            category_groups[cid].add(row["evidence_group_id"])
            category_rules[cid].add(row["native_rule_key"])
    fields = list(rows[0].keys())
    write_csv(args.output / "coded_evidence_units.csv", rows, fields)
    codebook = []
    for cid, (name, definition) in CATEGORIES.items():
        codebook.append({
            "taxonomy_category_id": cid, "category_name": name, "parent_category_id": "",
            "definition": definition,
            "inclusion_criteria": "At least one linked scanner finding whose native semantics and available source evidence fit the definition.",
            "exclusion_criteria": "Do not infer malicious intent, exploitability, or a final skill verdict from category membership alone.",
            "evidence_requirements": "Preserve finding, source path/line when available, native rule, and assignment rationale.",
            "example_evidence_group_ids": "|".join(sorted(category_groups[cid])[:8]),
            "status": "provisional_evidence_theme", "created_from": "open coding of scanner findings and linked source evidence",
            "notes": f"{len(category_groups[cid])} evidence groups; {len(category_rules[cid])} native rules mapped in v0.1.",
        })
    codebook_fields = list(codebook[0])
    write_csv(args.output / "risk_taxonomy_codebook_v0_1.csv", codebook, codebook_fields)
    by_category = Counter(row["taxonomy_category_id"] or "unassigned" for row in rows)
    summary = {"taxonomy_version": "0.3-provisional" if args.skillfortify_secondary else "0.1-provisional", "evidence_units": len(rows),
               "assigned_units": sum(value for key, value in by_category.items() if key != "unassigned"),
               "unassigned_units": by_category["unassigned"], "units_by_category": dict(sorted(by_category.items())),
               "warning": "Categories are evidence themes, not ground-truth labels or final risk judgments."}
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.output / "README.md").write_text(
        "# Provisional emergent risk taxonomy v0.1\n\n"
        "This is a transparent first-pass codebook derived from observed scanner rule semantics and linked source evidence. "
        "It is not an imported taxonomy, a ground-truth label set, or a claim that every finding is harmful. `unassigned` is retained deliberately. "
        "The next coding pass should validate, split, merge, or retire these themes against representative evidence groups.\n",
        encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
