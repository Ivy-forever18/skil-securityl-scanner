#!/usr/bin/env python3
"""Create a deterministic, label-balanced SkillTrustBench pilot sample.

The script reads metadata only.  It never imports or executes benchmark files.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import shutil
import zipfile
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath


LABEL_MAP = {"normal": "Safe", "suspicious": "Warning", "malicious": "Malicious"}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, default=Path("data/raw/case_metadata.jsonl"))
    parser.add_argument("--archive", type=Path, default=Path("data/raw/benchmark_full_v1.0.zip"))
    parser.add_argument("--output", type=Path, default=Path("data/derived"))
    parser.add_argument("--seed", type=int, default=20260822)
    parser.add_argument("--per-class", type=int, default=50)
    return parser.parse_args()


def stratum(row: dict) -> str:
    judgment = row["judgment"]
    if judgment == "normal":
        return row.get("base_category") or "unknown"
    risks = row.get("risk_labels") or []
    if risks:
        return risks[0]
    signals = row.get("vuln_signals") or []
    if signals:
        return signals[0]
    return row.get("primary_pattern") or row.get("source") or "other"


def round_robin_sample(rows: list[dict], count: int, rng: random.Random) -> list[dict]:
    """Sample evenly across the primary stratum, then fill from remaining rows."""
    buckets: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        buckets[stratum(row)].append(row)
    for bucket in buckets.values():
        rng.shuffle(bucket)

    selected: list[dict] = []
    keys = sorted(buckets)
    while len(selected) < count and any(buckets.values()):
        progressed = False
        for key in keys:
            if buckets[key] and len(selected) < count:
                selected.append(buckets[key].pop())
                progressed = True
        if not progressed:
            break
    return selected


def safe_extract_selected(archive: Path, destination: Path, case_ids: set[str]) -> None:
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    root = destination.resolve()
    prefixes = {f"benchmark_full_v1.0/{case_id}/" for case_id in case_ids}
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            name = PurePosixPath(info.filename)
            if name.is_absolute() or ".." in name.parts:
                raise ValueError(f"unsafe archive member: {info.filename}")
            if not any(info.filename.startswith(prefix) for prefix in prefixes):
                continue
            # Refuse Unix symlinks.  Benchmark members should be regular files/dirs.
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"refusing symlink: {info.filename}")
            target = (destination / Path(*name.parts[1:])).resolve()
            if root not in target.parents and target != root:
                raise ValueError(f"archive member escapes destination: {info.filename}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as source, target.open("wb") as sink:
                    shutil.copyfileobj(source, sink)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    args = parse_args()
    rows = [json.loads(line) for line in args.metadata.read_text().splitlines() if line.strip()]
    by_class: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_class[row["judgment"]].append(row)

    rng = random.Random(args.seed)
    selected: list[dict] = []
    for upstream_label in ("normal", "suspicious", "malicious"):
        selected.extend(round_robin_sample(by_class[upstream_label], args.per_class, rng))
    selected.sort(key=lambda row: row["id"])

    args.output.mkdir(parents=True, exist_ok=True)
    jsonl_path = args.output / "sample_150.jsonl"
    csv_path = args.output / "sample_150.csv"
    summary_path = args.output / "sample_summary.json"
    manifest_path = args.output / "MANIFEST.sha256"

    normalized = []
    for row in selected:
        item = dict(row)
        item["screening_label"] = LABEL_MAP[row["judgment"]]
        item["sample_stratum"] = stratum(row)
        item["local_path"] = f"data/derived/skills/{row['id']}"
        normalized.append(item)
    jsonl_path.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in normalized))

    fields = [
        "id", "screening_label", "judgment", "sample_stratum", "risk_labels",
        "source", "base_category", "primary_pattern", "attack_pattern",
        "vuln_signals", "trigger_type", "encoding", "fragment_count", "local_path",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in normalized:
            writer.writerow({key: json.dumps(row.get(key), ensure_ascii=False) if isinstance(row.get(key), list) else row.get(key) for key in fields})

    safe_extract_selected(args.archive, args.output / "skills", {row["id"] for row in selected})

    summary = {
        "dataset": "cuhk-zhuque/SkillTrustBench",
        "dataset_revision": "f90517b7058fdcfea89af114c069fbf973f42bc7",
        "seed": args.seed,
        "sample_size": len(normalized),
        "label_mapping": LABEL_MAP,
        "counts_by_screening_label": dict(sorted(Counter(r["screening_label"] for r in normalized).items())),
        "counts_by_risk_label": dict(sorted(Counter(label for r in normalized for label in r.get("risk_labels", [])).items())),
        "counts_by_base_category": dict(sorted(Counter(r.get("base_category") for r in normalized).items())),
        "counts_by_source": dict(sorted(Counter(r.get("source") for r in normalized).items())),
        "selection": "equal class allocation; deterministic round-robin over primary risk/category strata",
        "safety": "archive members path-validated; symlinks rejected; no sample code executed",
    }
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    outputs = [jsonl_path, csv_path, summary_path]
    manifest_path.write_text("".join(f"{sha256(path)}  {path.name}\n" for path in outputs))
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
