#!/usr/bin/env python3
"""Restore sampled ClawHub skill worktrees from parquet archive shards."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path, PurePosixPath

import pandas as pd
import pyarrow.dataset as ds
import pyarrow.parquet as pq


def safe_target(root: Path, relative: str) -> Path:
    posix = PurePosixPath(relative)
    if posix.is_absolute() or ".." in posix.parts:
        raise ValueError(f"unsafe archive path: {relative!r}")
    target = root.joinpath(*posix.parts)
    target.resolve().relative_to(root.resolve())
    return target


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=Path, required=True)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    sample = pd.read_csv(args.sample, dtype=str)
    skills = pq.read_table(
        args.dataset / "metadata/skills.parquet",
        columns=["publisher", "slug", "version_clean"],
    ).to_pandas()
    versions = pq.read_table(
        args.dataset / "metadata/versions.parquet",
        columns=["publisher", "slug", "version", "version_created_at_ms"],
    ).to_pandas()
    keymap = pq.read_table(args.dataset / "content/archive_key_map.parquet").to_pandas()

    selected = sample[["sample_id", "publisher", "slug"]].merge(
        skills, on=["publisher", "slug"], how="left"
    ).merge(keymap, on=["publisher", "slug"], how="left")
    exact = selected[selected["version"] == selected["version_clean"]].copy()
    done = set(zip(exact["publisher"], exact["slug"]))
    missing = sample[
        ~sample.apply(lambda r: (r["publisher"], r["slug"]) in done, axis=1)
    ][["sample_id", "publisher", "slug"]]
    if not missing.empty:
        fallback = missing.merge(keymap, on=["publisher", "slug"], how="left").merge(
            versions, on=["publisher", "slug", "version"], how="left"
        )
        fallback = fallback.sort_values(
            ["publisher", "slug", "version_created_at_ms"], ascending=[True, True, False]
        ).drop_duplicates(["publisher", "slug"])
        fallback["version_clean"] = fallback["version"]
        exact = pd.concat([exact, fallback[exact.columns]], ignore_index=True)

    exact = exact.drop_duplicates(["publisher", "slug"])
    if len(exact) != len(sample):
        raise SystemExit(f"resolved {len(exact)} of {len(sample)} sampled skills")
    wanted = set(zip(exact["skill_dir"], exact["version_dir"]))
    by_key = {
        (r.skill_dir, r.version_dir): r
        for r in exact.itertuples(index=False)
    }
    restored = {key: 0 for key in wanted}
    total_bytes = 0
    shards = sorted((args.dataset / "content").glob("version_archive_v2.part*.parquet"))
    for shard in shards:
        table = ds.dataset(shard, format="parquet").to_table(
            columns=["skill_dir", "version", "path", "size", "is_binary", "raw"]
        )
        frame = table.to_pandas()
        frame = frame[frame.apply(lambda r: (r["skill_dir"], r["version"]) in wanted, axis=1)]
        for row in frame.itertuples(index=False):
            # These are crawler bookkeeping artifacts, not files distributed
            # as part of the skill. Including them creates systematic FPs.
            if row.path in {".complete", "version.json"}:
                continue
            key = (row.skill_dir, row.version)
            meta = by_key[key]
            root = args.output / meta.sample_id
            target = safe_target(root, row.path)
            target.parent.mkdir(parents=True, exist_ok=True)
            data = base64.b64decode(row.raw) if row.is_binary else row.raw.encode("utf-8")
            target.write_bytes(data)
            restored[key] += 1
            total_bytes += len(data)

    # Some archived versions contain only crawler control files even though the
    # dataset's latest-snapshot layer has a valid SKILL.md. Fill only that
    # missing file from the canonical latest-text shards and record the fallback.
    missing_names = {
        f"{r.publisher}__{r.slug}.md": r
        for r in exact.itertuples(index=False)
        if not (args.output / r.sample_id / "SKILL.md").is_file()
    }
    snapshot_fallbacks: set[str] = set()
    if missing_names:
        for shard in sorted((args.dataset / "content").glob("skill_md.part*.parquet")):
            frame = pq.read_table(shard, columns=["name", "text"]).to_pandas()
            for row in frame[frame["name"].isin(missing_names)].itertuples(index=False):
                meta = missing_names[row.name]
                target = args.output / meta.sample_id / "SKILL.md"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(row.text, encoding="utf-8")
                snapshot_fallbacks.add(meta.sample_id)
                total_bytes += len(row.text.encode("utf-8"))

    manifest = []
    for row in exact.sort_values("sample_id").itertuples(index=False):
        key = (row.skill_dir, row.version_dir)
        root = args.output / row.sample_id
        manifest.append({
            "sample_id": row.sample_id,
            "publisher": row.publisher,
            "slug": row.slug,
            "version": row.version,
            "skill_dir": row.skill_dir,
            "version_dir": row.version_dir,
            "files_restored": restored[key],
            "skill_md": str(root / "SKILL.md"),
            "skill_md_exists": (root / "SKILL.md").is_file(),
            "skill_md_source": "latest_snapshot_fallback" if row.sample_id in snapshot_fallbacks else "version_archive",
        })
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({
        "samples": len(manifest),
        "with_skill_md": sum(x["skill_md_exists"] for x in manifest),
        "files_restored": sum(x["files_restored"] for x in manifest),
        "snapshot_fallbacks": len(snapshot_fallbacks),
        "bytes_restored": total_bytes,
    }, indent=2))


if __name__ == "__main__":
    main()
