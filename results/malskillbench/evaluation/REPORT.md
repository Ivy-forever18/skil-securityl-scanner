# malskillbench scanner evaluation

benign+Warning/Malicious=benchmark FP; malicious+Safe=FN; Error excluded from denominators

| Scanner | FP | TN | benign Error | FPR | FN | TP | malicious Error | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| skillspector | 2206 | 1793 | 1 | 55.2% | 884 | 3059 | 1 | 22.4% |
| skillfortify | 2636 | 1360 | 4 | 66.0% | 1127 | 2817 | 0 | 28.6% |
| agentseal | 1531 | 2469 | 0 | 38.3% | 2336 | 1606 | 2 | 59.3% |
| cisco | 1046 | 2950 | 4 | 26.2% | 1564 | 2379 | 1 | 39.7% |

Benign skills flagged by at least one scanner: 3350.
Malicious skills missed by at least one scanner: 2909.

Counts are benchmark-relative. A benign label does not prove that every reported vulnerability is invalid.
