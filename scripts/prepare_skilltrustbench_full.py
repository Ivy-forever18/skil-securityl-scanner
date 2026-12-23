#!/usr/bin/env python3
"""Extract the complete SkillTrustBench archive as inert files for scanner runs."""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "data/raw/benchmark_full_v1.0.zip"
METADATA = ROOT / "data/raw/case_metadata.jsonl"
DESTINATION = ROOT / "data/derived/benchmark_full/skills"
ARCHIVE_ROOT = "benchmark_full_v1.0"


def main() -> None:
    if (DESTINATION / "manifest.json").exists():
        raise SystemExit(f"Refusing to replace prepared dataset: {DESTINATION}")

    rows = [json.loads(line) for line in METADATA.read_text(encoding="utf-8").splitlines() if line.strip()]
    ids = {row["id"] for row in rows}
    if len(ids) != len(rows):
        raise ValueError("Duplicate case IDs in metadata")

    DESTINATION.mkdir(parents=True, exist_ok=True)
    extracted = 0
    with zipfile.ZipFile(ARCHIVE) as archive:
        for member in archive.infolist():
            if member.filename == f"{ARCHIVE_ROOT}/ground_truth.json":
                continue
            parts = PurePosixPath(member.filename).parts
            if (
                len(parts) < 3
                or parts[0] != ARCHIVE_ROOT
                or parts[1] not in ids
                or PurePosixPath(member.filename).is_absolute()
                or ".." in parts
            ):
                raise ValueError(f"Unexpected archive member: {member.filename}")
            if (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"Refusing symlink: {member.filename}")

            target = DESTINATION.joinpath(*parts[1:])
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, target.open("wb") as sink:
                    shutil.copyfileobj(source, sink)
                extracted += 1

    manifest = [
        {
            "sample_id": case_id,
            "publisher": "SkillTrustBench",
            "slug": case_id,
            "skill_md_exists": (DESTINATION / case_id / "SKILL.md").is_file(),
        }
        for case_id in sorted(ids)
    ]
    missing = [item["sample_id"] for item in manifest if not item["skill_md_exists"]]
    if missing:
        raise ValueError(f"Missing SKILL.md for {len(missing)} cases: {missing[:10]}")
    (DESTINATION / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"cases": len(manifest), "files": extracted, "destination": str(DESTINATION)}))


if __name__ == "__main__":
    main()
