# SkillTrustBench full 5,520: false positives and true negatives

For ground_truth=normal: Warning/Malicious=FP, Safe=TN, Error=unclassified; suspicious and malicious cases excluded.

| Scanner | FP | TN | Normal errors | FPR (valid normal) |
|---|---:|---:|---:|---:|
| skillspector | 1255 | 385 | 3 | 76.5% |
| skillfortify | 745 | 897 | 1 | 45.4% |
| agentseal | 496 | 1147 | 0 | 30.2% |
| cisco | 632 | 1010 | 1 | 38.5% |

Normal cases flagged by at least one scanner: 1495 / 1643.
Normal cases marked Safe by all four: 147 / 1643.

Complete case-level lists: `false_positives.csv`, `true_negatives.csv`, `normal_case_matrix.csv`.
All native findings underlying FP calls: `false_positive_findings.csv`; grouped rules: `false_positive_rules.csv`.
