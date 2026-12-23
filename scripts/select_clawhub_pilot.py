#!/usr/bin/env python3
"""Create a deterministic, evidence-stratified ClawHub pilot manifest.

Existing audit fields are sampling signals, not ground truth.  This script reads
CSV metadata only and never opens, imports, or executes Skill files.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path


def value(row: dict[str, str], *keys: str) -> str:
    for key in keys:
        if row.get(key) not in (None, ""):
            return str(row[key]).strip()
    return ""


def level(text: str) -> str:
    text = text.lower()
    if any(term in text for term in ("malicious", "danger", "critical", "high", "block", "unsafe")):
        return "Malicious"
    if any(term in text for term in ("warning", "warn", "medium", "low", "suspicious", "review", "issue")):
        return "Warning"
    return "Safe"


def audit_levels(row: dict[str, str]) -> tuple[str, str, str]:
    return (
        level(value(row, "vt_status", "virustotal_status")),
        level(value(row, "sp_severity", "sp_status", "sp_recommendation")),
        level(value(row, "llm_verdict", "llm_status")),
    )


def history_path(publisher: str, slug: str, version: str) -> str:
    bucket = (slug[:1].lower() if slug else "_")
    bucket = bucket if bucket.isalnum() else "_"
    return f"history/skill_files/{bucket}/{publisher}__{slug}/v{version}/"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, default=Path("data/raw/clawhub_20260824/metadata"))
    parser.add_argument("--output", type=Path, default=Path("data/derived/clawhub"))
    parser.add_argument("--history-index", type=Path, help="CSV from index_clawhub_history.py; restricts selection to complete history packages")
    parser.add_argument("--per-group", type=int, default=10)
    parser.add_argument("--seed", type=int, default=20260902)
    args = parser.parse_args()
    # `files_json` and `security_json` may contain an entire per-version manifest.
    # The stdlib default (128 KiB) is too small for some legitimate rows.
    csv.field_size_limit(sys.maxsize)
    complete_history: set[str] | None = None
    if args.history_index:
        with args.history_index.open(encoding="utf-8", newline="") as source:
            complete_history = {row["history_path"] for row in csv.DictReader(source)}

    versions_by_skill: Counter[tuple[str, str]] = Counter()
    with (args.metadata / "versions.csv").open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source):
            versions_by_skill[(value(row, "publisher"), value(row, "slug"))] += 1

    newest_by_skill: dict[tuple[str, str], dict[str, str]] = {}
    with (args.metadata / "audit.csv").open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source):
            key = (value(row, "publisher"), value(row, "slug"))
            if not all(key):
                continue
            timestamp = value(row, "updated_at", "published_at", "created_at", "timestamp")
            if key not in newest_by_skill or timestamp >= value(newest_by_skill[key], "updated_at", "published_at", "created_at", "timestamp"):
                newest_by_skill[key] = row

    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    for (publisher, slug), row in newest_by_skill.items():
        vt, static, llm = audit_levels(row)
        labels = {vt, static, llm}
        version = value(row, "version")
        item = {
            "publisher": publisher, "slug": slug, "version": version,
            "history_path": history_path(publisher, slug, version),
            "metadata_version_count": str(versions_by_skill[(publisher, slug)]),
            "old_vt_level": vt, "old_static_level": static, "old_llm_level": llm,
            "n_files": value(row, "n_files"), "total_size_bytes": value(row, "total_size_bytes"),
            "selection_note": "Historical audit fields are sampling signals only, not ground truth.",
        }
        if complete_history is not None and item["history_path"] not in complete_history:
            continue
        if len(labels) >= 2 and "Safe" in labels and "Malicious" in labels:
            groups["strong_signal_disagreement"].append(item)
        elif "Malicious" in labels or "Warning" in labels:
            groups["risk_signal"].append(item)
        else:
            groups["low_signal_control"].append(item)

    rng = random.Random(args.seed)
    selected: list[dict[str, str]] = []
    for group in ("strong_signal_disagreement", "risk_signal", "low_signal_control"):
        candidates = groups[group]
        rng.shuffle(candidates)
        if group == "low_signal_control":
            candidates.sort(key=lambda row: int(row["metadata_version_count"]), reverse=True)
        for item in candidates:
            item["pilot_group"] = group
        for item in candidates[:args.per_group]:
            selected.append(item)

    target_size = args.per_group * 3
    if len(selected) < target_size:
        selected_keys = {(row["publisher"], row["slug"], row["version"]) for row in selected}
        fill_pool = [row for group in ("strong_signal_disagreement", "risk_signal") for row in groups[group]
                     if (row["publisher"], row["slug"], row["version"]) not in selected_keys]
        rng.shuffle(fill_pool)
        for item in fill_pool[:target_size - len(selected)]:
            selected.append(item)

    args.output.mkdir(parents=True, exist_ok=True)
    fields = ["pilot_group", "publisher", "slug", "version", "history_path", "metadata_version_count",
              "old_vt_level", "old_static_level", "old_llm_level", "n_files", "total_size_bytes", "selection_note"]
    manifest = args.output / f"pilot_{len(selected)}.csv"
    with manifest.open("w", encoding="utf-8", newline="") as sink:
        writer = csv.DictWriter(sink, fieldnames=fields)
        writer.writeheader()
        writer.writerows(selected)
    summary = {"seed": args.seed, "per_group_requested": args.per_group, "selected": len(selected),
               "available_by_group": {name: len(rows) for name, rows in sorted(groups.items())},
               "selected_by_group": dict(Counter(row["pilot_group"] for row in selected)),
               "restricted_to_complete_history": complete_history is not None,
               "limitations": ["Audit values are historical silver signals, not labels.", "The manifest must be checked against the remote history tree and .complete markers before downloading content."],
               "safety": "metadata-only selection; no Skill content read or executed"}
    (args.output / "pilot_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
