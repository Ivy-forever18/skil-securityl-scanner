#!/usr/bin/env python3
"""Build a deterministic popularity ranking and decile-stratified sample."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq


METRICS = ["downloads", "stars", "installs_all_time", "installs_current"]


def stable_key(publisher: str, slug: str, seed: str) -> str:
    return hashlib.sha256(f"{seed}\0{publisher}\0{slug}".encode()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--sample-size", type=int, default=1000)
    parser.add_argument("--seed", default="20260919")
    args = parser.parse_args()
    if args.sample_size % 10:
        raise SystemExit("sample-size must be divisible by 10")

    columns = [
        "publisher", "slug", "display_name", "version", "source_ref",
        "downloads", "stars", "installs_all_time", "installs_current",
        "comments", "versions_count_actual", "categories_norm",
        "summary", "md_file_resolved", "md_file_exists", "download_status",
        "is_suspicious", "is_malware_blocked", "moderation_verdict",
    ]
    df = pq.read_table(args.input, columns=columns).to_pandas()
    for metric in METRICS + ["comments", "versions_count_actual"]:
        df[metric] = df[metric].fillna(0).astype("int64")

    df = df.sort_values(
        ["downloads", "stars", "installs_all_time", "installs_current", "publisher", "slug"],
        ascending=[False, False, False, False, True, True],
        kind="mergesort",
    ).reset_index(drop=True)
    df.insert(0, "popularity_rank", range(1, len(df) + 1))
    df["downloads_rank"] = df["downloads"].rank(method="min", ascending=False).astype("int64")
    df["stars_rank"] = df["stars"].rank(method="min", ascending=False).astype("int64")
    df["installs_all_time_rank"] = df["installs_all_time"].rank(method="min", ascending=False).astype("int64")
    df["sample_eligible"] = df["md_file_exists"].fillna(False).astype(bool)

    eligible = df[df["sample_eligible"]].copy().reset_index(drop=True)
    eligible["popularity_decile"] = pd.qcut(
        eligible.index, 10, labels=range(1, 11)
    ).astype("int64")
    eligible["popularity_tier"] = eligible["popularity_decile"].map(
        lambda d: f"D{d} ({(d-1)*10}-{d*10}% by popularity)"
    )
    eligible["sampling_key"] = [
        stable_key(p, s, args.seed) for p, s in zip(eligible["publisher"], eligible["slug"])
    ]
    per_decile = args.sample_size // 10
    sample = (
        eligible.sort_values(["popularity_decile", "sampling_key"])
        .groupby("popularity_decile", group_keys=False)
        .head(per_decile)
        .sort_values("popularity_rank")
        .reset_index(drop=True)
    )
    sample.insert(0, "sample_id", [f"pop-{i:03d}" for i in range(1, len(sample) + 1)])

    args.output_dir.mkdir(parents=True, exist_ok=True)
    rank_cols = [
        "popularity_rank", "publisher", "slug", "display_name", "version",
        "downloads", "stars", "installs_all_time", "installs_current", "comments",
        "downloads_rank", "stars_rank", "installs_all_time_rank", "versions_count_actual",
        "categories_norm", "sample_eligible", "download_status", "is_suspicious",
        "is_malware_blocked", "moderation_verdict", "source_ref", "md_file_resolved", "summary",
    ]
    sample_cols = [
        "sample_id", "popularity_decile", "popularity_tier", *rank_cols,
    ]
    df[rank_cols].to_csv(args.output_dir / "skill_popularity_ranking.csv", index=False)
    sample[sample_cols].to_csv(args.output_dir / f"skill_popularity_sample_{args.sample_size}.csv", index=False)
    print(f"ranked={len(df)} eligible={len(eligible)} sampled={len(sample)}")
    print(sample.groupby("popularity_decile").size().to_dict())


if __name__ == "__main__":
    main()
