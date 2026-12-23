# SkillTrustBench-600 five-scanner confusion matrices

Strict binary FP/FN metrics use only `normal` and `malicious`; `suspicious` and `Error` are reported separately.

| Scanner | Evaluated | Error | FP / normal | FPR | FN / malicious | FNR | Malicious Error | FN+Error rate | Risk precision | Risk recall | Malicious-only recall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| skillspector | 600 | 0 | 151 / 200 | 75.5% | 6 / 200 | 3.0% | 0 | 3.0% | 56.2% | 97.0% | 85.0% |
| skillfortify | 600 | 0 | 80 / 200 | 40.0% | 93 / 200 | 46.5% | 0 | 46.5% | 57.2% | 53.5% | 52.5% |
| agentseal | 600 | 0 | 64 / 200 | 32.0% | 128 / 200 | 64.0% | 0 | 64.0% | 52.9% | 36.0% | 18.0% |
| cisco | 600 | 0 | 73 / 200 | 36.5% | 20 / 200 | 10.0% | 0 | 10.0% | 71.1% | 90.0% | 77.5% |
| semgrep | 598 | 2 | 3 / 200 | 1.5% | 186 / 198 | 93.9% | 2 | 94.0% | 80.0% | 6.1% | 5.1% |

## Three-class confusion matrices

### skillspector

| Truth \ Prediction | Safe | Warning | Malicious |
|---|---:|---:|---:|
| Safe | 49 | 102 | 49 |
| Warning | 10 | 65 | 125 |
| Malicious | 6 | 24 | 170 |

### skillfortify

| Truth \ Prediction | Safe | Warning | Malicious |
|---|---:|---:|---:|
| Safe | 120 | 1 | 79 |
| Warning | 112 | 2 | 86 |
| Malicious | 93 | 2 | 105 |

### agentseal

| Truth \ Prediction | Safe | Warning | Malicious |
|---|---:|---:|---:|
| Safe | 136 | 56 | 8 |
| Warning | 157 | 37 | 6 |
| Malicious | 128 | 36 | 36 |

### cisco

| Truth \ Prediction | Safe | Warning | Malicious |
|---|---:|---:|---:|
| Safe | 127 | 43 | 30 |
| Warning | 42 | 23 | 135 |
| Malicious | 20 | 25 | 155 |

### semgrep

| Truth \ Prediction | Safe | Warning | Malicious |
|---|---:|---:|---:|
| Safe | 197 | 3 | 0 |
| Warning | 179 | 14 | 7 |
| Malicious | 186 | 2 | 10 |
