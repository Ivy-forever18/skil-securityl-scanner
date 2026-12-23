# Cross-dataset static scan protocol

## Frozen inputs

- **MalSkillBench:** `lxyeternal/MalSkillBench` at Git commit `3548e2837adf58b96497f2c688f96beff26485da`. The released `Dataset/Skills/benign` and `Dataset/Skills/malware` directories are materialized as separate packages. `_meta*` files are excluded from scanner input because they contain benchmark metadata rather than skill content. Original skill names and labels remain in the manifest.
- **SkillsBench-1650:** `zenith6888/SkillsBench-1650` at Hugging Face revision `68c0d4bf857f48e5fa4f3baa4613f0c0980a7fb2`. The 1,500 benign and 150 malicious rows are materialized into packages with `content` as `SKILL.md`; `script_content` is split using the provided filename separators and checked against `script_files`. The dataset does not provide a byte-for-byte directory archive for all original source files, so this is a reconstruction from the published fields.

Per-dataset `source.json` and `manifest.json` record revisions, file hashes, original IDs, labels, and reconstruction issues. Raw inputs are under `data/raw/`; restored scan inputs are under `data/derived/`.

## Scan configuration

The same four scanners and command options used in the full SkillTrustBench experiment are run on each package: SkillSpector (`--no-llm`), SkillFortify (`verify`), AgentSeal (`--no-semantic --no-diff --no-registry`), and Cisco (`--lenient --use-behavioral`). Targets and their dependencies are never executed. Each scanner/case task retains its native JSON report, stdout, stderr, command, timing, exit code, and status. Runs resume completed JSON reports and retry unfinished cases.

The normalized verdict mapping is reused from `scripts/analyze_skilltrustbench_false_positives.py`. On benign cases, `Warning` and `Malicious` count as benchmark-relative FP, `Safe` as TN. On malicious cases, `Safe` counts as FN, `Warning` and `Malicious` as TP. `Error` is outside metric denominators. FPR = FP/(FP+TN); FNR = FN/(FN+TP). Native verdicts remain available in raw reports.

## FP root-cause analysis

For each benchmark-relative FP, `index_full_fp_sources.py` indexes all files and maps native findings to source context. `build_source_aware_fp_taxonomy.py` assigns **candidate** C1–C5/C9 causes and generates a tree SVG and review queue. These automatic labels are hypotheses, not human adjudication. A published benign label does not prove that every finding is invalid; real vulnerabilities or label scope mismatches require separate review.

Dataset-specific limitations should be retained in any paper comparison: MalSkillBench's benign cohort consists of popular skills; SkillsBench-1650's malicious cohort is synthetically injected, and its benign cohort may contain incidental security issues. These two benchmarks therefore test transfer across different collection methods, but they do not provide independent human validation of every FP finding.
