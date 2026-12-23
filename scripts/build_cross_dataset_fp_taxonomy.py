#!/usr/bin/env python3
"""Render one shared FP taxonomy with counts from three benchmarks."""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from build_source_aware_fp_taxonomy import TREE

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/cross_dataset_fp_taxonomy"
DATASETS = (
    ("SkillTrustBench", ROOT / "results/skilltrustbench_full_5520/fp_source_review/cause_candidate_summary.json"),
    ("SkillsBench-1650", ROOT / "results/skillsbench_1650/fp_source_review/cause_candidate_summary.json"),
    ("MalSkillBench", ROOT / "results/malskillbench/fp_source_review/cause_candidate_summary.json"),
)
GROUPS = (
    ("G1", "Evidence and context", ("C1", "C4")),
    ("G2", "Behavior and flow", ("C2", "C3")),
    ("G3", "Risk and policy", ("C5",)),
    ("G9", "Unresolved", ("C9",)),
)


def txt(x: int, y: int, value: str, cls: str = "") -> str:
    return f'<text x="{x}" y="{y}" class="{cls}">{html.escape(value)}</text>'


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    summaries = {name: json.loads(path.read_text(encoding="utf-8")) for name, path in DATASETS}
    total = sum(s["findings"] for s in summaries.values())
    width, height = 2600, 1200
    group_x, branch_x, leaf_x = 295, 665, 1090
    colors = {"C1": "#1D74B5", "C2": "#B55D15", "C3": "#8056AE", "C4": "#27836E", "C5": "#A54161", "C9": "#637080"}
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        f'<rect width="{width}" height="{height}" fill="#FCFDFE"/>',
        '<style>text{font-family:Arial,"Noto Sans",sans-serif;fill:#17212B}.title{font-size:32px;font-weight:700}.sub{font-size:18px;fill:#526172}.root{font-size:21px;font-weight:700}.branch{font-size:20px;font-weight:700}.leaf{font-size:18px}.num{font-size:17px;fill:#475667}.head{font-size:17px;font-weight:700}</style>',
        txt(30, 43, "Cross-dataset FP mechanism taxonomy", "title"),
        txt(30, 73, "One shared candidate tree; unit: native finding. Counts are automated assignments, not adjudicated false positives.", "sub"),
        txt(30, 110, f"All benchmark-relative FP findings: {total:,}", "root"),
    ]
    col_x = [1970, 2120, 2290, 2450]
    for x, label in zip(col_x, ["STB", "SB-1650", "MSB", "Total"]):
        parts.append(txt(x, 148, label, "head"))
    parts.append('<rect x="30" y="552" width="230" height="84" rx="12" fill="#EAF0F6" stroke="#8DA1B6"/>')
    parts.append(txt(48, 585, "Benchmark FP findings", "root"))
    parts.append(txt(48, 614, f"n={total:,}", "num"))
    y = 170
    branch_centers = {}
    for group_id, group_label, branches in GROUPS:
      for branch in branches:
        label, children = TREE[branch]
        start = y
        color = colors[branch]
        for code, leaf in children:
            vals = [summaries[name]["candidate_cause_counts"].get(code, 0) for name, _ in DATASETS]
            parts.append(f'<rect x="{leaf_x}" y="{y}" width="1480" height="53" rx="9" fill="#FFFFFF" stroke="{color}" stroke-width="1.3"/>')
            parts.append(txt(leaf_x + 15, y + 33, f"{code}  {leaf}", "leaf"))
            for x, value in zip(col_x, vals + [sum(vals)]):
                parts.append(txt(x, y + 33, f"{value:,}", "num"))
            y += 65
        center = (start + y - 65 + 53) / 2
        branch_centers[branch] = center
        branch_total = sum(summaries[name]["candidate_cause_counts"].get(code, 0) for name, _ in DATASETS for code, _ in children)
        parts.append(f'<rect x="{branch_x}" y="{center-38}" width="385" height="76" rx="10" fill="{color}"/>')
        parts.append(f'<text x="{branch_x+15}" y="{center-7}" class="branch" style="fill:#FFFFFF">{html.escape(branch + "  " + label)}</text>')
        parts.append(f'<text x="{branch_x+15}" y="{center+23}" class="num" style="fill:#FFFFFF">{branch_total:,} findings</text>')
        child_y = start + 27
        for _ in children:
            parts.append(f'<path d="M {branch_x+385} {center} L {leaf_x-22} {center} L {leaf_x-22} {child_y} L {leaf_x} {child_y}" fill="none" stroke="{color}" stroke-width="1.5"/>')
            child_y += 65
        y += 20
    for group_id, group_label, branches in GROUPS:
        centers = [branch_centers[b] for b in branches]
        center = (min(centers) + max(centers)) / 2
        group_total = sum(summaries[name]["candidate_cause_counts"].get(code, 0)
                          for name, _ in DATASETS for branch in branches for code, _ in TREE[branch][1])
        parts.append(f'<rect x="{group_x}" y="{center-39}" width="320" height="78" rx="11" fill="#EAF0F6" stroke="#8DA1B6"/>')
        parts.append(txt(group_x + 14, center - 8, f"{group_id}  {group_label}", "branch"))
        parts.append(txt(group_x + 14, center + 22, f"{group_total:,} findings", "num"))
        parts.append(f'<path d="M 260 594 L 277 594 L 277 {center} L {group_x} {center}" fill="none" stroke="#8393A2" stroke-width="1.6"/>')
        for branch in branches:
            bcenter = branch_centers[branch]
            parts.append(f'<path d="M {group_x+320} {center} L {branch_x-23} {center} L {branch_x-23} {bcenter} L {branch_x} {bcenter}" fill="none" stroke="#8393A2" stroke-width="1.6"/>')
    parts.append(txt(30, 1165, "STB = SkillTrustBench; SB-1650 = SkillsBench-1650; MSB = MalSkillBench. C9 = unresolved candidate.", "sub"))
    parts.append('</svg>')
    (OUT / "fp_cause_taxonomy_cross_dataset.svg").write_text("\n".join(parts) + "\n", encoding="utf-8")
    merged = {
        "unit": "native finding",
        "total_findings": total,
        "datasets": {name: s["findings"] for name, s in summaries.items()},
        "broad_groups": {
            group_id: {
                "name": label,
                "branches": list(branches),
                "finding_count": sum(summaries[name]["candidate_cause_counts"].get(code, 0)
                                     for name, _ in DATASETS for branch in branches for code, _ in TREE[branch][1]),
            }
            for group_id, label, branches in GROUPS
        },
        "candidate_cause_counts": dict(sorted(sum((Counter(s["candidate_cause_counts"]) for s in summaries.values()), Counter()).items())),
        "status": "One shared taxonomy, automatically assigned candidates; not human-adjudicated causes",
    }
    (OUT / "summary.json").write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
