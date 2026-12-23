#!/usr/bin/env python3
"""Materialize frozen, inert skill packages for the two external benchmarks.

Requires pyarrow only for SkillsBench-1650. Never executes benchmark content.
"""
import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]
SB_REV = "68c0d4bf857f48e5fa4f3baa4613f0c0980a7fb2"
MB_REV = "3548e2837adf58b96497f2c688f96beff26485da"


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_rel(name):
    p = PurePosixPath(name)
    if p.is_absolute() or not p.parts or any(x in ("", ".", "..") for x in p.parts):
        return None
    return p


def write_manifest(out, items, source):
    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_text(json.dumps(items, ensure_ascii=False, indent=2) + "\n")
    (out / "source.json").write_text(json.dumps(source, indent=2) + "\n")


def skillsbench(raw, out):
    import pyarrow.parquet as pq
    items = []
    split_re = re.compile(r"(?m)^--- ([^\r\n]+) ---\r?\n")
    for label in ("benign", "malicious"):
        table = pq.read_table(raw / (label + ".parquet"))
        for n, row in enumerate(table.to_pylist(), 1):
            if row["label"] != label:
                raise ValueError(f"Unexpected label at {label}:{n}: {row['label']}")
            sid = f"{label}_{n:04d}"
            target = out / sid
            target.mkdir(parents=True, exist_ok=True)
            (target / "SKILL.md").write_text(row["content"] or "", encoding="utf-8")
            names = json.loads(row["script_files"] or "[]")
            blob = row["script_content"] or ""
            sections = list(split_re.finditer(blob))
            restored = []
            errors = []
            if names and not sections:
                errors.append("script content lacks filename separators")
            for i, match in enumerate(sections):
                name = match.group(1)
                rel = safe_rel(name)
                if rel is None or name == "SKILL.md":
                    errors.append(f"unsafe script path: {name}")
                    continue
                content = blob[match.end():sections[i + 1].start() if i + 1 < len(sections) else len(blob)]
                path = target.joinpath(*rel.parts)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                restored.append(name)
            if set(names) != set(restored):
                errors.append(f"listed/restored mismatch: {len(names)}/{len(restored)}")
            items.append({"sample_id": sid, "publisher": "SkillsBench-1650", "slug": sid,
                          "skill_md_exists": True, "label": label, "content_hash": row["content_hash"],
                          "repo": row["repo"], "original_path": row["path"],
                          "attack_type": row["attack_type"], "difficulty": row["difficulty"],
                          "script_files": names, "restored_scripts": restored, "materialization_errors": errors})
    write_manifest(out, items, {"dataset": "zenith6888/SkillsBench-1650", "revision": SB_REV,
                                "files": {p.name: sha(p) for p in raw.glob("*.parquet")}})
    print(f"SkillsBench-1650: {len(items)} packages, {sum(bool(x['materialization_errors']) for x in items)} with restoration issues")


def malskillbench(archive, out):
    items = []
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        roots = {}
        for name in names:
            parts = PurePosixPath(name).parts
            if len(parts) < 6 or parts[1:3] != ("Dataset", "Skills") or parts[3] not in ("benign", "malware"):
                continue
            roots.setdefault((parts[3], parts[4]), []).append(name)
        for label, original in sorted(roots):
            sid = f"{'benign' if label == 'benign' else 'malicious'}_{len(items)+1:05d}"
            target = out / sid
            target.mkdir(parents=True, exist_ok=True)
            files = []
            for name in roots[(label, original)]:
                parts = PurePosixPath(name).parts
                rel = safe_rel("/".join(parts[5:]))
                if rel is None or name.endswith("/") or rel.name.startswith("_meta"):
                    continue
                path = target.joinpath(*rel.parts)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(z.read(name))
                files.append(str(rel))
            items.append({"sample_id": sid, "publisher": "MalSkillBench", "slug": original,
                          "skill_md_exists": (target / "SKILL.md").is_file(),
                          "label": "benign" if label == "benign" else "malicious",
                          "original_skill": original, "files": files})
    write_manifest(out, items, {"dataset": "lxyeternal/MalSkillBench", "revision": MB_REV,
                                "archive_sha256": sha(archive), "excluded_metadata": "_meta*"})
    print(f"MalSkillBench: {len(items)} packages, {sum(not x['skill_md_exists'] for x in items)} missing SKILL.md")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", choices=("skillsbench", "malskillbench"))
    args = ap.parse_args()
    if args.dataset == "skillsbench":
        skillsbench(ROOT / "data/raw/SkillsBench-1650", ROOT / "data/derived/skillsbench_1650/skills")
    else:
        malskillbench(ROOT / "data/raw/MalSkillBench.zip", ROOT / "data/derived/malskillbench/skills")
