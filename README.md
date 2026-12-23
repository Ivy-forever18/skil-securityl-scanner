# AI Agent Skill Security Scanner Research

Research snapshot for the disagreement-guided study of AI agent skill security scanners. The current main experiment covers 15,114 dataset-case records and 60,456 scanner tasks across SkillTrustBench, SkillsBench-1650, and MalSkillBench.

Start with the [research handoff](docs/research_handoff_2026-12-23.md) for the full chronology, measurement rules, completed work, limitations, and next experiments. The [disagreement report](results/disagreement_guided_v1/REPORT.md) summarizes the first four-scanner pair index. The [cross-dataset candidate taxonomy](results/cross_dataset_fp_taxonomy/fp_cause_taxonomy_cross_dataset.svg) and [summary](results/cross_dataset_fp_taxonomy/summary.json) capture the earlier benchmark-relative FP exploration.

This public snapshot includes protocols, analysis scripts, compact evaluation summaries, taxonomy figures, and a 15,114-row scanner-outcome matrix. It excludes downloaded skill packages, scanner repositories, full native reports, raw source excerpts, large per-finding and per-pair tables, logs, and local historical attachments. Some scripts therefore require source datasets and native scan outputs to reproduce the derived files from scratch. Paths to omitted artifacts in the reports describe the local research workspace; their absence here does not mean those experiments were not run.

The FP taxonomy counts are automated candidate labels, not independently adjudicated finding-level ground truth. A scanner disagreement records different binary outputs; it does not establish which scanner is correct.
