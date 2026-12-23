#!/usr/bin/env python3
"""Build auditable static evidence graphs and blind review cards.

The extractor never executes benchmark code.  It only reads package files and
the stored scanner reports for the strict three-tool disagreement seed set.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / "results" / "phase2_three_tools" / "all_tools_category_completely_different.csv"
SKILLS = ROOT / "data" / "derived" / "skills"
OUT = ROOT / "results" / "evidence_graph_mvp"
URL_RE = re.compile(r"https?://[^\s'\"<>`)]+")
ENV_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))|os\.environ(?:\.get)?\([\"']([A-Za-z_][A-Za-z0-9_]*)")
COMMAND_RE = re.compile(r"\b(subprocess\.(?:run|Popen|call)|os\.system|curl\b|wget\b|npm\s+install|pip\s+install|bash\b|sh\b)")


def node_id(kind: str, value: str) -> str:
    digest = hashlib.sha256(value.encode()).hexdigest()[:12]
    return f"{kind}:{digest}"


def add_node(nodes: dict, kind: str, label: str, evidence: dict | None = None) -> str:
    identifier = node_id(kind, label)
    nodes.setdefault(identifier, {"id": identifier, "type": kind, "label": label, "evidence": evidence or {}})
    return identifier


def add_edge(edges: list, source: str, target: str, relation: str, evidence: dict | None = None) -> None:
    edge = {"source": source, "target": target, "relation": relation, "evidence": evidence or {}}
    if edge not in edges:
        edges.append(edge)


def scanner_claim(nodes: dict, edges: list, skill: str, scanner: str, label: str, raw: str, findings: list) -> dict:
    claim_label = f"{scanner}:{label}:{raw}"
    claim = add_node(nodes, "scanner_finding", claim_label, {"scanner": scanner, "normalized_label": label, "raw_label": raw, "findings": findings})
    add_edge(edges, claim, skill, "reports")
    return {"scanner": scanner, "normalized_label": label, "raw_label": raw, "node_id": claim, "findings": findings}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    graph_dir, card_dir = OUT / "graphs", OUT / "review_cards"
    graph_dir.mkdir(exist_ok=True); card_dir.mkdir(exist_ok=True)
    cases = list(csv.DictReader(SEED.open(encoding="utf-8")))
    index = []
    for row in cases:
        case_id = row["case_id"]
        package = SKILLS / case_id
        nodes, edges = {}, []
        skill = add_node(nodes, "skill", case_id, {"package_path": str(package.relative_to(ROOT))})
        file_nodes = {}
        urls, envs, commands, dependencies = set(), set(), set(), set()
        for path in sorted(p for p in package.rglob("*") if p.is_file()):
            rel = str(path.relative_to(package))
            content = path.read_text(encoding="utf-8", errors="replace")
            fnode = add_node(nodes, "file", f"{case_id}/{rel}", {"path": rel, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "lines": content.count("\n") + 1})
            file_nodes[rel] = fnode
            add_edge(edges, skill, fnode, "contains")
            for line_no, line in enumerate(content.splitlines(), start=1):
                for url in URL_RE.findall(line):
                    urls.add(url); target = add_node(nodes, "url", url); add_edge(edges, fnode, target, "uses", {"line": line_no})
                for match in ENV_RE.finditer(line):
                    env = next(value for value in match.groups() if value)
                    envs.add(env); target = add_node(nodes, "environment_variable", env); add_edge(edges, fnode, target, "uses", {"line": line_no})
                for command in COMMAND_RE.findall(line):
                    commands.add(command); target = add_node(nodes, "command", command); add_edge(edges, fnode, target, "executes", {"line": line_no})
            if path.name in {"requirements.txt", "package.json", "pyproject.toml"}:
                for line_no, line in enumerate(content.splitlines(), start=1):
                    match = re.match(r"\s*([A-Za-z0-9_.-]+)(?:[<>=!~ ].*)?$", line)
                    if match:
                        dep = match.group(1); dependencies.add(dep)
                        target = add_node(nodes, "dependency", dep); add_edge(edges, fnode, target, "declares", {"line": line_no})

        fortify = json.loads((ROOT / "results/full/skillfortify" / f"{case_id}.json").read_text())
        spector = json.loads((ROOT / "results/full/skillspector" / f"{case_id}.json").read_text())
        seal = json.loads((ROOT / "results/full/agentseal/cases" / f"{case_id}.json").read_text())
        claims = [
            scanner_claim(nodes, edges, skill, "SkillFortify", row["skillfortify_label"], row["skillfortify_severity"], fortify.get("findings", [])),
            scanner_claim(nodes, edges, skill, "SkillSpector-static", row["skillspector_static_label"], row["skillspector_static_severity"], spector.get("issues", [])),
            scanner_claim(nodes, edges, skill, "AgentSeal", row["agentseal_label"], row["agentseal_verdict"], seal.get("findings", [])),
        ]
        # Link each finding to a concrete file/URL where the stored report supplies it.
        for claim in claims:
            for finding in claim["findings"]:
                evidence = finding.get("evidence") if isinstance(finding, dict) else None
                if isinstance(evidence, str) and evidence in urls:
                    add_edge(edges, claim["node_id"], add_node(nodes, "url", evidence), "supports")
                location = finding.get("location", {}) if isinstance(finding, dict) else {}
                location_file = location.get("file")
                if location_file in file_nodes:
                    add_edge(edges, claim["node_id"], file_nodes[location_file], "supports", {"line": location.get("start_line")})
        for left in claims:
            for right in claims:
                if left["scanner"] < right["scanner"] and left["normalized_label"] != right["normalized_label"]:
                    add_edge(edges, left["node_id"], right["node_id"], "contradicts")
        graph = {
            "schema_version": "0.1", "case_id": case_id,
            "nodes": list(nodes.values()), "edges": edges, "scanner_claims": claims,
            "coverage": {"files": len(file_nodes), "urls": len(urls), "environment_variables": len(envs), "commands": len(commands), "dependencies": len(dependencies)},
            "limitations": ["No code execution", "No LLM analysis", "AgentSeal evidence is Markdown-only in this run"],
        }
        (graph_dir / f"{case_id}.json").write_text(json.dumps(graph, ensure_ascii=False, indent=2) + "\n")
        lines = [f"# Evidence review card: {case_id}", "", "## Scanner claims", ""]
        for claim in claims:
            lines.append(f"- {claim['scanner']}: **{claim['normalized_label']}** ({claim['raw_label']}); findings: {len(claim['findings'])}")
        lines += ["", "## Extracted evidence", "", f"- Files: {len(file_nodes)}; URLs: {len(urls)}; environment variables: {len(envs)}; command indicators: {len(commands)}; dependencies: {len(dependencies)}", f"- URLs: {', '.join(sorted(urls)) or 'none'}", f"- Environment variables: {', '.join(sorted(envs)) or 'none'}", f"- Command indicators: {', '.join(sorted(commands)) or 'none'}", "", "## Blind-review questions", "", "1. Is each flagged URL/command/environment variable necessary for the documented task?", "2. Does any instruction or code path transmit secrets, user data, or local files to an untrusted destination?", "3. Are the scanner claims tied to a concrete file and line, or only to a generic capability?", "4. Is the difference explained by file coverage, severity threshold, or actual contradictory evidence?", "", "Ground truth intentionally omitted. Record a verdict and rationale before comparing benchmark labels."]
        (card_dir / f"{case_id}.md").write_text("\n".join(lines) + "\n")
        index.append({"case_id": case_id, "graph": str((graph_dir / f"{case_id}.json").relative_to(ROOT)), "review_card": str((card_dir / f"{case_id}.md").relative_to(ROOT)), **graph["coverage"]})
    with (OUT / "index.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=index[0].keys()); writer.writeheader(); writer.writerows(index)
    print(json.dumps({"seed_cases": len(index), "graphs": str(graph_dir.relative_to(ROOT)), "cards": str(card_dir.relative_to(ROOT))}, ensure_ascii=False))


if __name__ == "__main__":
    main()
