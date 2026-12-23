#!/usr/bin/env python3
"""Read every file in every FP skill and link native alerts to source context.

This is a read-only indexer. It never executes skill content. Decoding and
matching results are evidence states, not judgments about security.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "data/derived/benchmark_full/skills"
FP = ROOT / "results/skilltrustbench_full_5520/evaluation/false_positives.csv"
FINDINGS = ROOT / "results/skilltrustbench_full_5520/evaluation/false_positive_findings.csv"
OUT = ROOT / "results/skilltrustbench_full_5520/fp_source_review"


def rows(path: Path) -> list[dict[str, str]]:
    csv.field_size_limit(sys.maxsize)
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def write(path: Path, values: list[dict], fields: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in values:
            writer.writerow({field: value.replace("\0", "\\0") if isinstance(value, str) else value
                             for field, value in row.items()})


def decode(data: bytes) -> tuple[str, str]:
    if data.startswith(b"\xff\xfe"):
        return data.decode("utf-16"), "utf16_le_bom"
    if data.startswith(b"\xfe\xff"):
        return data.decode("utf-16"), "utf16_be_bom"
    try:
        return data.decode("utf-8-sig"), "utf8"
    except UnicodeDecodeError:
        if data.count(b"\0") > len(data) // 5:
            return "", "binary_or_unknown_encoding"
        return data.decode("utf-8", errors="replace"), "utf8_with_replacement"


def role(path: str) -> str:
    lower = path.lower()
    parts = Path(lower).parts
    if any(x in parts for x in ("test", "tests", "fixtures", "testdata")) or Path(lower).name.startswith("test_"):
        return "test_or_fixture"
    if any(x in parts for x in ("examples", "example", "samples", "sample", "demo", "demos")):
        return "example"
    if Path(lower).name in {"requirements.txt", "package.json", "pyproject.toml", "setup.py", "skill.json"}:
        return "dependency_or_manifest"
    if lower.endswith((".md", ".mdx", ".rst", ".txt")):
        return "instruction_or_documentation" if Path(lower).name == "skill.md" else "documentation"
    if lower.endswith((".py", ".js", ".ts", ".sh", ".bash", ".ps1", ".rb", ".go")):
        return "code"
    return "other_artifact"


def reported_relative(case_id: str, value: str) -> str:
    if not value:
        return ""
    path = Path(value)
    if path.is_absolute():
        if case_id in path.parts:
            idx = len(path.parts) - 1 - tuple(reversed(path.parts)).index(case_id)
            return Path(*path.parts[idx + 1:]).as_posix()
        return ""
    parts = path.parts
    if case_id in parts:
        idx = len(parts) - 1 - tuple(reversed(parts)).index(case_id)
        return Path(*parts[idx + 1:]).as_posix()
    return path.as_posix().lstrip("./")


def needles(row: dict[str, str]) -> list[str]:
    evidence, title = row["evidence"].strip(), row["title"].strip()
    candidates = [evidence]
    if title.startswith("External URL detected: "):
        candidates.insert(0, title.split(": ", 1)[1])
    if title.startswith("Sensitive environment variable accessed: "):
        candidates.insert(0, title.split(": ", 1)[1])
    if title.startswith("Hardcoded secrets") and evidence:
        candidates.append(evidence)
    # Generic analyzer prose is not a literal source excerpt.
    return [x for x in dict.fromkeys(candidates) if 3 <= len(x) <= 300 and "\n" not in x and not x.startswith(("This skill", "The skill"))]


def excerpt(content: str, line_index: int) -> str:
    lines = content.splitlines()
    if not (0 <= line_index < len(lines)):
        return ""
    start, end = max(0, line_index - 2), min(len(lines), line_index + 3)
    return "\n".join(f"{i + 1}: {lines[i][:300]}" for i in range(start, end))[:1100]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skills", type=Path, default=SKILLS)
    ap.add_argument("--fp", type=Path, default=FP)
    ap.add_argument("--findings", type=Path, default=FINDINGS)
    ap.add_argument("--output", type=Path, default=OUT)
    args = ap.parse_args()
    fps = rows(args.fp)
    findings = rows(args.findings)
    case_ids = sorted({row["case_id"] for row in fps})
    args.output.mkdir(parents=True, exist_ok=True)
    file_rows: list[dict] = []
    content_by_case: dict[str, dict[str, str]] = {}
    for case_id in case_ids:
        root = args.skills / case_id
        if not root.is_dir():
            raise FileNotFoundError(root)
        files: dict[str, str] = {}
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            data = path.read_bytes()
            content, encoding = decode(data)
            files[relative] = content
            file_rows.append({
                "case_id": case_id, "relative_path": relative, "source_path": str(path.resolve()),
                "role": role(relative), "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(), "encoding_state": encoding,
                "line_count": len(content.splitlines()) if content else 0,
            })
        content_by_case[case_id] = files

    context_rows: list[dict] = []
    for row in findings:
        case_id, scanner = row["case_id"], row["scanner"]
        files = content_by_case[case_id]
        relative = reported_relative(case_id, row["file_path"])
        target = relative if relative in files else ""
        match_paths: list[str] = []
        match_line = 0
        state = ""
        terms = needles(row)
        search_files = [(target, files[target])] if target else files.items()
        for path, content in search_files:
            if not content:
                continue
            lines = content.splitlines()
            for term in terms:
                hit = next((i for i, line in enumerate(lines) if term in line), -1)
                if hit >= 0:
                    match_paths.append(path)
                    if not match_line:
                        match_line = hit + 1
                    break
            if len(match_paths) >= 10:
                break
        if target and match_paths:
            state = "reported_file_and_literal_evidence"
        elif target:
            state = "reported_file_only"
        elif match_paths:
            state = "literal_evidence_search"
        elif relative:
            state = "reported_file_not_found"
        else:
            state = "no_source_match"
        chosen = target or (match_paths[0] if match_paths else "")
        try:
            given_line = int(row["line"])
        except ValueError:
            given_line = 0
        line = given_line if chosen == target and 0 < given_line <= len(files.get(chosen, "").splitlines()) else match_line
        context_rows.append({
            "finding_id": f"{case_id}:{scanner}:{row['finding_index']}",
            "case_id": case_id, "scanner": scanner, "rule_id": row["rule_id"],
            "reported_path": row["file_path"], "resolved_path": chosen,
            "resolved_role": role(chosen) if chosen else "", "resolved_line": line,
            "source_path": str((args.skills / case_id / chosen).resolve()) if chosen else "",
            "source_match_state": state, "matched_file_count_capped": len(match_paths),
            "matched_paths_capped": "|".join(match_paths),
            "source_excerpt": excerpt(files[chosen], line - 1) if chosen and line else "",
            "native_evidence": row["evidence"][:500], "title": row["title"][:500],
        })
    write(args.output / "file_inventory.csv", file_rows, list(file_rows[0]) if file_rows else ["case_id"])
    write(args.output / "finding_source_context.csv", context_rows, list(context_rows[0]) if context_rows else ["finding_id"])
    summary = {
        "fp_pairs": len(fps), "unique_fp_skills": len(case_ids),
        "files_read": len(file_rows), "findings_indexed": len(context_rows),
        "encoding_states": dict(defaultdict(int)),
        "source_match_states": dict(defaultdict(int)),
    }
    for row in file_rows:
        key = row["encoding_state"]
        summary["encoding_states"][key] = summary["encoding_states"].get(key, 0) + 1
    for row in context_rows:
        key = row["source_match_state"]
        summary["source_match_states"][key] = summary["source_match_states"].get(key, 0) + 1
    (args.output / "index_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
