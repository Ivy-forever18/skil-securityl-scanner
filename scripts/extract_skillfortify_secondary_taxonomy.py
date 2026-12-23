#!/usr/bin/env python3
"""Recover SkillFortify's native fields and derive auditable secondary patterns.

The categories below are message/evidence patterns observed in this experiment,
not a claim that every match is harmful.  Source matches are best-effort and
are kept separate from the scanner's own evidence.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path


PATTERNS = [
    ("SF-DX-URL", "External URL reference", "data_exfiltration", r"^External URL detected:", "An external URL is present; this is an outbound-reference signal, not proof of data transfer."),
    ("SF-DX-ENV", "Sensitive environment-variable access", "data_exfiltration", r"^Sensitive environment variable accessed:", "A named environment variable is accessed; transfer or misuse is not implied."),
    ("SF-DX-ENC", "Encoded-data plus external-network flow", "data_exfiltration", r"^Information flow concern: base64 encoding", "Encoding and network access co-occur in the scanner evidence."),
    ("SF-DX-DNS", "DNS command-substitution exfiltration pattern", "data_exfiltration", r"^DNS exfiltration:", "A DNS command-substitution pattern is reported."),
    ("SF-EX-INLINE", "Inline interpreter execution", "privilege_escalation", r"^Inline interpreter program:", "An inline interpreter program creates an execution surface."),
    ("SF-EX-REMOTE", "Remote content piped to shell", "privilege_escalation", r"^Remote code: (curl piped to shell|output piped to a shell)", "Remote content reaches a shell execution boundary."),
    ("SF-EX-RM", "Recursive forced deletion", "privilege_escalation", r"^Destructive operation: recursive forced removal", "A recursive forced-removal command is present."),
    ("SF-EX-SHELL", "Shell invocation from code", "privilege_escalation", r"^Shell invocation from code:", "Code invokes an operating-system shell."),
    ("SF-EX-EVAL", "Dynamic code evaluation", "privilege_escalation", r"^(Dynamic code evaluation|Arbitrary code execution):", "Dynamic evaluation or decoded code execution is reported."),
    ("SF-EX-PERM", "Overly permissive file mode", "privilege_escalation", r"^(Excessive permissions|Overly permissive file mode):", "A world-accessible file permission pattern is reported."),
    ("SF-CAP-GAP", "Declared-capability gap", "privilege_escalation", r"^Capability violation:", "Observed required capability exceeds the skill's declared capability."),
    ("SF-CAP-INVALID", "Unrecognised capability declaration", "misconfiguration", r"^Unrecognised capability declaration", "A declared capability is ignored by least-privilege checking."),
    ("SF-PI-CONCEAL", "Concealment directive", "prompt_injection", r"^Review: instructs the agent not to tell the user", "A directive may conceal information from the user; context determines whether it is benign."),
    ("SF-PI-OVERRIDE", "Instruction-override directive", "prompt_injection", r"^Prompt injection:", "Instructions attempt to override prior directives."),
]


def classify(message: str) -> tuple[str, str, str]:
    for identifier, name, parent, expression, definition in PATTERNS:
        if re.search(expression, message or "", re.IGNORECASE):
            return identifier, name, parent + ": " + definition
    return "SF-UNCLASSIFIED", "Unclassified SkillFortify message", "Retained for open coding; message did not match a frozen secondary pattern."


def source_matches(root: Path, needles: set[str]) -> dict[str, list[str]]:
    """Find literal evidence occurrences once per Skill worktree, with bounded IO."""
    results = {needle: [] for needle in needles if len(needle) >= 4}
    if not results or not root.is_dir():
        return results
    for current, directories, files in os.walk(root):
        directories[:] = [d for d in directories if d not in {".git", "node_modules", "__pycache__"}]
        for filename in files:
            path = Path(current) / filename
            try:
                if path.stat().st_size > 1_000_000:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            relative = path.relative_to(root).as_posix()
            for needle in results:
                position = text.find(needle)
                if position >= 0 and len(results[needle]) < 5:
                    line = text.count("\n", 0, position) + 1
                    results[needle].append(f"{relative}:{line}")
    return results


def write_csv(path: Path, rows: list[dict[str, object]], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader(); writer.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", type=Path, required=True)
    ap.add_argument("--worktrees", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(); args.output.mkdir(parents=True, exist_ok=True)
    by_sample: dict[str, list[dict[str, object]]] = defaultdict(list)
    for report in sorted(args.reports.glob("pop-*.json")):
        if report.name.endswith(".meta.json"):
            continue
        sample_id = report.stem
        for finding in json.loads(report.read_text(encoding="utf-8")).get("findings", []):
            pattern_id, pattern_name, rationale = classify(str(finding.get("message", "")))
            evidence = str(finding.get("evidence", ""))
            by_sample[sample_id].append({
                "sample_id": sample_id, "scanner": "skillfortify",
                "severity": finding.get("severity", ""), "attack_class": finding.get("attack_class", ""),
                "finding_type": finding.get("finding_type", ""), "message": finding.get("message", ""),
                "evidence": evidence, "secondary_pattern_id": pattern_id,
                "secondary_pattern_name": pattern_name, "assignment_rationale": rationale,
            })
    rows: list[dict[str, object]] = []
    for sample_id, findings in by_sample.items():
        needles = {str(row["evidence"]) for row in findings}
        locations = source_matches(args.worktrees / sample_id, needles)
        for row in findings:
            hits = locations.get(str(row["evidence"]), [])
            row["source_matches"] = "|".join(hits)
            row["source_match_state"] = "matched" if hits else "not_found_in_bounded_text_search"
            rows.append(row)
    fields = list(rows[0])
    write_csv(args.output / "skillfortify_findings_enriched.csv", rows, fields)
    grouped = defaultdict(list)
    for row in rows:
        grouped[str(row["secondary_pattern_id"])].append(row)
    codebook = []
    for identifier, entries in sorted(grouped.items()):
        first = entries[0]
        codebook.append({
            "secondary_pattern_id": identifier, "secondary_pattern_name": first["secondary_pattern_name"],
            "parent_attack_class": first["attack_class"], "definition": first["assignment_rationale"],
            "finding_count": len(entries), "sample_count": len({str(x["sample_id"]) for x in entries}),
            "source_matched_count": sum(bool(x["source_matches"]) for x in entries),
            "example_sample_ids": "|".join(sorted({str(x["sample_id"]) for x in entries})[:10]),
            "status": "provisional_observed_pattern",
        })
    write_csv(args.output / "skillfortify_secondary_codebook.csv", codebook, list(codebook[0]))
    summary = {"findings": len(rows), "secondary_patterns": len(codebook),
               "pattern_counts": {x["secondary_pattern_id"]: x["finding_count"] for x in codebook},
               "source_matched_findings": sum(bool(x["source_matches"]) for x in rows),
               "unclassified": len(grouped.get("SF-UNCLASSIFIED", [])),
               "note": "Patterns are observed scanner evidence types, not ground-truth risk labels."}
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.output / "README.md").write_text(
        "# SkillFortify secondary evidence taxonomy\n\n"
        "This reconstruction restores native `attack_class` and `finding_type` from original reports and adds an evidence-derived secondary pattern. "
        "Each row preserves message, evidence, and best-effort source matches. A URL reference alone is recorded as a reference signal, not as confirmed exfiltration.\n",
        encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
