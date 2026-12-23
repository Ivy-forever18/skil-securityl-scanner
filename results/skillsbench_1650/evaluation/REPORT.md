# skillsbench_1650 scanner evaluation

benign+Warning/Malicious=benchmark FP; malicious+Safe=FN; Error excluded from denominators

| Scanner | FP | TN | benign Error | FPR | FN | TP | malicious Error | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| skillspector | 587 | 912 | 1 | 39.2% | 9 | 141 | 0 | 6.0% |
| skillfortify | 621 | 879 | 0 | 41.4% | 51 | 99 | 0 | 34.0% |
| agentseal | 296 | 1204 | 0 | 19.7% | 108 | 42 | 0 | 72.0% |
| cisco | 178 | 1322 | 0 | 11.9% | 32 | 118 | 0 | 21.3% |

Benign skills flagged by at least one scanner: 960.
Malicious skills missed by at least one scanner: 117.

Counts are benchmark-relative. A benign label does not prove that every reported vulnerability is invalid.
