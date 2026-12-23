# Five-scanner false-positive review

- Samples: 1,000
- Raw findings: 15,131
- Findings marked for review as possible false positives: 3,873
- Important: candidates are not confirmed false positives; human adjudication is required.

## Scanner positive samples

- skillspector: 621 / 1,000
- skillfortify: 568 / 1,000
- agentseal: 411 / 1,000
- cisco: 931 / 1,000
- semgrep: 49 / 1,000

## Cross-scanner agreement

- Two or more scanners positive: 791
- All five positive: 29
- Exactly one scanner positive: 195

Review `false_positive_candidates.csv` before treating any finding as a scanner false positive.
