# Frozen experiment popularity 1000 five scanner static v1

This directory freezes the inputs, configurations, mappings, and result hashes for the 1,000-skill five-scanner experiment. Raw reports remain in `output/popularity_scan_1000/results` and are referenced by checksum rather than duplicated.

## Cohorts

- Total sampled skills: 1000
- Strict version-comparable skills: 912
- Latest-snapshot SKILL.md fallbacks: 88
- Scanner runs: 5000 completed; no Error status is mapped to Safe.

The fallback cohort must not be used for strict same-version accuracy comparisons unless content equivalence is independently verified. It may be used for exploratory finding analysis when clearly marked.

## Files

- `run_manifest.json`: dataset, versions, commands, run interval, safety mode, and source hashes.
- `label_mapping.json`: frozen native-to-common label mapping.
- `cohort_manifest.csv`: exact scanned content hashes and cohort eligibility.
- `snapshot_fallback_exclusions.csv`: the 88 non-strict cases.
- `report_checksums.csv`: all 5,000 report and metadata hashes.
- `MANIFEST.sha256`: hashes for the files in this frozen directory.
