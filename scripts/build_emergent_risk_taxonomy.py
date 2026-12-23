#!/usr/bin/env python3
"""Prepare an auditable, inductive risk-taxonomy coding corpus.

This script deliberately does *not* assign predefined risk categories.  It
turns normalized scanner findings into evidence units, links them to source
snippets where possible, and creates source-level evidence groups plus a
native-rule inventory for open coding.  A researcher assigns categories only
in the generated codebook and coding queue.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path


SCANNERS = ("skillspector", "skillfortify", "agentseal", "cisco", "semgrep")
VERDICT_ORDER = {"Safe": 0, "Warning": 1, "Malicious": 2, "Error": 3}
TEXT_COLUMNS = (
    "sample_id", "scanner", "rule_id", "severity", "file_path", "line",
    "title", "evidence", "positive_scanner_count", "positive_scanners",
    "popularity_decile", "skill_md_source",
)


def clean(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").strip())


def fingerprint(value: str) -> str:
    return hashlib.sha256(clean(value).lower().encode("utf-8")).hexdigest()[:16]


def safe_int(value: str) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def source_excerpt(worktrees: Path, sample_id: str, file_path: str, line: str) -> tuple[str, str]:
    """Return a bounded source excerpt and an explicit evidence-availability state."""
    if not file_path:
        return "", "no_file_location"
    root = (worktrees / sample_id).resolve()
    candidate = (root / file_path).resolve()
    if root not in candidate.parents and candidate != root:
        return "", "unsafe_file_location"
    if not candidate.is_file():
        return "", "file_not_available"
    try:
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "", "file_unreadable"
    number = safe_int(line)
    if number is None or number < 1 or number > len(lines):
        return "", "line_not_available"
    start, end = max(0, number - 3), min(len(lines), number + 2)
    excerpt = "\n".join(f"{index + 1}: {lines[index]}" for index in range(start, end))
    return excerpt[:4000], "source_excerpt"


def verdict_patterns(path: Path) -> dict[str, str]:
    result: dict[str, dict[str, str]] = defaultdict(dict)
    with path.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            # The frozen normalized table names the common verdict `label`.
            result[row["sample_id"]][row["scanner"]] = row["label"]
    return {
        sample_id: "|".join(f"{scanner}={values.get(scanner, 'Missing')}" for scanner in SCANNERS)
        for sample_id, values in result.items()
    }


def evidence_group_key(row: dict[str, str], excerpt: str) -> tuple[str, str]:
    """Group only shared source evidence; never infer a risk category here."""
    sample = row["sample_id"]
    path = clean(row["file_path"]).lower()
    line = safe_int(row["line"])
    if path and line is not None:
        return f"location:{sample}:{path}:{line}", "exact_source_location"
    if path and excerpt:
        return f"excerpt:{sample}:{path}:{fingerprint(excerpt)}", "source_excerpt"
    evidence = clean(row["evidence"])
    if evidence:
        return f"text:{sample}:{fingerprint(evidence)}", "scanner_evidence_text"
    return f"native:{sample}:{row['scanner']}:{row['rule_id']}", "native_rule_only"


def write_csv(path: Path, rows: list[dict[str, object]], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def diverse_coding_queue(groups: list[dict[str, object]], limit: int) -> list[dict[str, object]]:
    """Select an open-coding queue without letting one scanner dominate.

    Each native rule receives one representative before any rule receives a
    second. Within a native-rule stratum, source-backed and conflict-bearing
    groups remain first. A group supporting several rules is emitted once.
    """
    by_rule: dict[str, list[dict[str, object]]] = defaultdict(list)
    for row in groups:
        for rule in str(row["native_rules"]).split("|"):
            by_rule[rule].append(row)
    for values in by_rule.values():
        values.sort(key=lambda row: (-int(row["coding_priority"]), -int(row["finding_count"]), str(row["evidence_group_id"])))

    selected: list[dict[str, object]] = []
    seen: set[str] = set()
    depth = 0
    keys = sorted(by_rule)
    while len(selected) < limit:
        added = False
        for rule in keys:
            candidates = by_rule[rule]
            if depth >= len(candidates):
                continue
            row = candidates[depth]
            group_id = str(row["evidence_group_id"])
            if group_id in seen:
                continue
            copied = dict(row)
            copied["queue_selection_round"] = depth + 1
            copied["queue_selection_stratum"] = rule
            selected.append(copied)
            seen.add(group_id)
            added = True
            if len(selected) >= limit:
                break
        if not added:
            break
        depth += 1
    return selected


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--findings", type=Path, required=True)
    parser.add_argument("--verdicts", type=Path, required=True)
    parser.add_argument("--worktrees", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--queue-size", type=int, default=600,
                        help="Maximum source-evidence groups to place in the first coding queue.")
    args = parser.parse_args()

    patterns = verdict_patterns(args.verdicts)
    units: list[dict[str, object]] = []
    native_rules: dict[tuple[str, str], list[dict[str, object]]] = defaultdict(list)
    groups: dict[str, list[dict[str, object]]] = defaultdict(list)

    with args.findings.open(encoding="utf-8", newline="") as handle:
        for index, raw in enumerate(csv.DictReader(handle), start=1):
            excerpt, source_state = source_excerpt(args.worktrees, raw["sample_id"], raw["file_path"], raw["line"])
            group_key, grouping_basis = evidence_group_key(raw, excerpt)
            unit = {column: raw.get(column, "") for column in TEXT_COLUMNS}
            unit.update({
                "evidence_unit_id": f"EU-{index:06d}",
                "evidence_group_id": "EG-" + fingerprint(group_key),
                "grouping_basis": grouping_basis,
                "source_evidence_state": source_state,
                "source_excerpt": excerpt,
                "verdict_pattern": patterns.get(raw["sample_id"], ""),
                "native_rule_key": f"{raw['scanner']}::{raw['rule_id']}",
                "taxonomy_status": "unassigned",
                "taxonomy_category_id": "",
            })
            units.append(unit)
            groups[group_key].append(unit)
            native_rules[(raw["scanner"], raw["rule_id"])].append(unit)

    args.output.mkdir(parents=True, exist_ok=True)
    unit_fields = ["evidence_unit_id", "evidence_group_id", "grouping_basis", "source_evidence_state", "source_excerpt",
                   "verdict_pattern", "native_rule_key", "taxonomy_status", "taxonomy_category_id", *TEXT_COLUMNS]
    write_csv(args.output / "evidence_units.csv", units, unit_fields)

    group_rows: list[dict[str, object]] = []
    for key, entries in groups.items():
        scanners = sorted({str(x["scanner"]) for x in entries})
        rules = sorted({str(x["native_rule_key"]) for x in entries})
        samples = sorted({str(x["sample_id"]) for x in entries})
        severity = Counter(str(x["severity"]) for x in entries).most_common(1)[0][0]
        representative = entries[0]
        # Open coding must start from inspectable source evidence.  Scanner-only
        # groups remain in the corpus but are not allowed to crowd out groups
        # with a reproducible source excerpt.
        pattern = str(representative["verdict_pattern"])
        distinct_verdicts = {part.split("=", 1)[1] for part in pattern.split("|") if "=" in part}
        conflict = int("Safe" in distinct_verdicts and "Malicious" in distinct_verdicts)
        source_priority = 1_000 if representative["source_evidence_state"] == "source_excerpt" else 0
        priority = source_priority + 100 * conflict + 10 * (len(scanners) > 1) + min(len(entries), 9)
        group_rows.append({
            "evidence_group_id": representative["evidence_group_id"],
            "grouping_basis": representative["grouping_basis"],
            "finding_count": len(entries), "scanner_count": len(scanners),
            "scanners": "|".join(scanners), "native_rules": "|".join(rules),
            "sample_count": len(samples), "sample_ids": "|".join(samples[:20]),
            "representative_sample_id": representative["sample_id"],
            "representative_file_path": representative["file_path"],
            "representative_line": representative["line"],
            "representative_title": representative["title"],
            "representative_evidence": representative["evidence"],
            "source_excerpt": representative["source_excerpt"],
            "source_evidence_state": representative["source_evidence_state"],
            "severity_mode": severity, "verdict_pattern": pattern,
            "safe_malicious_conflict": bool(conflict), "coding_priority": priority,
            "taxonomy_status": "unassigned", "taxonomy_category_id": "", "coder_notes": "",
        })
    group_rows.sort(key=lambda row: (-int(row["coding_priority"]), -int(row["finding_count"]), str(row["evidence_group_id"])))
    group_fields = list(group_rows[0]) if group_rows else []
    write_csv(args.output / "evidence_groups.csv", group_rows, group_fields)
    queue_rows = diverse_coding_queue(group_rows, args.queue_size)
    queue_fields = [*group_fields, "queue_selection_round", "queue_selection_stratum"]
    write_csv(args.output / "open_coding_queue.csv", queue_rows, queue_fields)

    rule_rows: list[dict[str, object]] = []
    for (scanner, rule), entries in native_rules.items():
        states = Counter(str(x["source_evidence_state"]) for x in entries)
        group_ids = {str(x["evidence_group_id"]) for x in entries}
        sample_ids = {str(x["sample_id"]) for x in entries}
        rule_rows.append({
            "scanner": scanner, "rule_id": rule, "finding_count": len(entries),
            "sample_count": len(sample_ids), "evidence_group_count": len(group_ids),
            "severity_distribution": json.dumps(Counter(str(x["severity"]) for x in entries), ensure_ascii=False, sort_keys=True),
            "source_evidence_availability": json.dumps(states, ensure_ascii=False, sort_keys=True),
            "representative_title": entries[0]["title"], "representative_evidence": entries[0]["evidence"],
            "taxonomy_status": "unassigned", "taxonomy_category_id": "", "rule_semantics_notes": "",
        })
    rule_rows.sort(key=lambda row: (-int(row["finding_count"]), str(row["scanner"]), str(row["rule_id"])))
    write_csv(args.output / "native_rule_inventory.csv", rule_rows, list(rule_rows[0]))

    codebook_fields = ["taxonomy_category_id", "category_name", "parent_category_id", "definition",
                       "inclusion_criteria", "exclusion_criteria", "evidence_requirements", "example_evidence_group_ids",
                       "status", "created_from", "notes"]
    write_csv(args.output / "risk_taxonomy_codebook.csv", [], codebook_fields)
    summary = {
        "method": "Inductive evidence grouping; no predefined risk categories assigned.",
        "findings": len(units), "source_evidence_groups": len(group_rows), "native_rules": len(rule_rows),
        "first_open_coding_queue_size": len(queue_rows),
        "first_open_coding_queue_native_rules": len({str(row["queue_selection_stratum"]) for row in queue_rows}),
        "source_evidence_states": dict(Counter(str(unit["source_evidence_state"]) for unit in units)),
        "grouping_bases": dict(Counter(str(unit["grouping_basis"]) for unit in units)),
        "safe_malicious_conflict_groups": sum(bool(row["safe_malicious_conflict"]) for row in group_rows),
        "taxonomy_categories_assigned": 0,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.output / "README.md").write_text(
        "# Emergent risk taxonomy: open-coding corpus\n\n"
        "These files prepare, but do not claim to be, a completed risk taxonomy. Categories must be created from "
        "source evidence and scanner findings in `open_coding_queue.csv`, then recorded in `risk_taxonomy_codebook.csv`. "
        "`native_rule_inventory.csv` is an audit aid, not a category mapping.\n\n"
        "Start with high-priority groups (Safe–Malicious conflict first), assign a provisional category only when its "
        "source evidence supports a stable inclusion rule, and retain `unassigned` for evidence that does not fit.\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
