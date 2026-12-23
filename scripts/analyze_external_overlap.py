#!/usr/bin/env python3
"""Measure exact package and SKILL.md overlap with SkillTrustBench."""
import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.digest()


def package_hash(folder):
    h = hashlib.sha256()
    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        h.update(path.relative_to(folder).as_posix().encode())
        h.update(b"\0")
        h.update(digest(path))
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--worktrees", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    benchmark = ROOT / "data/derived/benchmark_full/skills"
    bench_md, bench_package = {}, {}
    for folder in sorted(benchmark.iterdir()):
        if folder.is_dir() and (folder / "SKILL.md").is_file():
            bench_md[digest(folder / "SKILL.md").hex()] = folder.name
            bench_package[package_hash(folder)] = folder.name
    items = json.loads((args.worktrees / "manifest.json").read_text())
    rows = []
    for item in items:
        folder = args.worktrees / item["sample_id"]
        md = digest(folder / "SKILL.md").hex()
        package = package_hash(folder)
        rows.append({"case_id": item["sample_id"], "label": item["label"],
                     "skill_md_sha256": md, "package_sha256": package,
                     "skilltrustbench_md_match": bench_md.get(md, ""),
                     "skilltrustbench_package_match": bench_package.get(package, "")})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(json.dumps({"cases": len(rows),
                      "exact_skill_md_overlap": dict(Counter(x["label"] for x in rows if x["skilltrustbench_md_match"])),
                      "exact_package_overlap": dict(Counter(x["label"] for x in rows if x["skilltrustbench_package_match"]))}, indent=2))


if __name__ == "__main__": main()
