#!/usr/bin/env python3
"""Build a reproducible 600-case SkillTrustBench cohort containing the pilot 150.

The cohort has 200 normal, 200 suspicious, and 200 malicious cases.  New cases
are selected by deterministic round-robin sampling over risk/category strata.
Archive members are extracted as data only; benchmark code is never executed.
"""

from __future__ import annotations

import csv
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from sample_skilltrustbench import LABEL_MAP, round_robin_sample, safe_extract_selected, stratum


ROOT = Path(__file__).resolve().parents[1]
TARGET_PER_CLASS = 200
SEED = 20261018


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    metadata_path = ROOT / "data/raw/case_metadata.jsonl"
    archive_path = ROOT / "data/raw/benchmark_full_v1.0.zip"
    pilot_path = ROOT / "data/derived/sample_150.jsonl"
    output = ROOT / "data/derived/benchmark_600"
    skills = output / "skills"

    metadata = [json.loads(line) for line in metadata_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    pilot = [json.loads(line) for line in pilot_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    pilot_ids = {row["id"] for row in pilot}
    selected = list(pilot)

    by_class: dict[str, list[dict]] = defaultdict(list)
    for row in metadata:
        if row["id"] not in pilot_ids:
            by_class[row["judgment"]].append(row)

    pilot_counts = Counter(row["judgment"] for row in pilot)
    for judgment in ("normal", "suspicious", "malicious"):
        needed = TARGET_PER_CLASS - pilot_counts[judgment]
        rng = random.Random(f"{SEED}:{judgment}")
        selected.extend(round_robin_sample(by_class[judgment], needed, rng))

    if len({row["id"] for row in selected}) != 3 * TARGET_PER_CLASS:
        raise ValueError("cohort does not contain 600 unique cases")
    selected.sort(key=lambda row: row["id"])

    normalized = []
    for row in selected:
        item = dict(row)
        item["screening_label"] = LABEL_MAP[row["judgment"]]
        item["sample_stratum"] = stratum(row)
        item["local_path"] = f"data/derived/benchmark_600/skills/{row['id']}"
        item["included_in_pilot_150"] = row["id"] in pilot_ids
        normalized.append(item)

    output.mkdir(parents=True, exist_ok=True)
    jsonl_path = output / "sample_600.jsonl"
    csv_path = output / "sample_600.csv"
    summary_path = output / "summary.json"
    manifest_path = output / "MANIFEST.sha256"
    jsonl_path.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in normalized), encoding="utf-8")

    fields = [
        "id", "screening_label", "judgment", "sample_stratum", "risk_labels",
        "source", "base_category", "primary_pattern", "attack_pattern",
        "vuln_signals", "trigger_type", "encoding", "fragment_count",
        "included_in_pilot_150", "local_path",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in normalized:
            writer.writerow({key: json.dumps(row.get(key), ensure_ascii=False) if isinstance(row.get(key), list) else row.get(key) for key in fields})

    safe_extract_selected(archive_path, skills, {row["id"] for row in normalized})
    worktree_manifest = [
        {"sample_id": row["id"], "publisher": "SkillTrustBench", "slug": row["id"],
         "skill_md_exists": (skills / row["id"] / "SKILL.md").is_file()}
        for row in normalized
    ]
    (skills / "manifest.json").write_text(json.dumps(worktree_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    missing = [row["sample_id"] for row in worktree_manifest if not row["skill_md_exists"]]
    if missing:
        raise ValueError(f"missing SKILL.md for {len(missing)} cases")

    summary = {
        "dataset": "cuhk-zhuque/SkillTrustBench",
        "dataset_revision": "f90517b7058fdcfea89af114c069fbf973f42bc7",
        "seed": SEED,
        "sample_size": len(normalized),
        "target_per_class": TARGET_PER_CLASS,
        "includes_all_pilot_150": pilot_ids <= {row["id"] for row in normalized},
        "counts_by_judgment": dict(sorted(Counter(row["judgment"] for row in normalized).items())),
        "counts_by_source": dict(sorted(Counter(row.get("source") for row in normalized).items())),
        "counts_by_base_category": dict(sorted(Counter(row.get("base_category") for row in normalized).items())),
        "selection": "pilot 150 plus deterministic round-robin additions over primary risk/category strata",
        "safety": "archive members path-validated; symlinks rejected; no benchmark code executed",
    }
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest_path.write_text("".join(f"{sha256(path)}  {path.name}\n" for path in (jsonl_path, csv_path, summary_path)), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
