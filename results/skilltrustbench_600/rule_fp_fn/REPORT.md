# Scanner × rule × skill FP/FN analysis

FP rows contain rules that actually fired in benchmark-normal skills. Strict FN rows use `__NO_RISK_FINDING__`; benchmark risk labels describe the missed behavior.

| Scanner | FP skills | FP rule-skill rows | Max-severity driver rows | FN skills | Distinct fired rules |
|---|---:|---:|---:|---:|---:|
| skillspector | 151 | 288 | 198 | 6 | 60 |
| skillfortify | 80 | 110 | 105 | 93 | 11 |
| agentseal | 64 | 68 | 66 | 128 | 7 |
| cisco | 73 | 207 | 101 | 20 | 62 |
| semgrep | 3 | 3 | 3 | 186 | 4 |

## Highest-support FP driver candidates

### skillspector

| Rule key | FP driver skills | TP driver skills | Driver precision proxy |
|---|---:|---:|---:|
| LP3 | 74 | 21 | 22.1% |
| RA2 | 14 | 2 | 12.5% |
| E1 | 11 | 7 | 38.9% |
| P6 | 11 | 1 | 8.3% |
| AE1 | 9 | 2 | 18.2% |
| PE3 | 8 | 23 | 74.2% |
| EA2 | 7 | 2 | 22.2% |
| RP1 | 6 | 4 | 40.0% |

### skillfortify

| Rule key | FP driver skills | TP driver skills | Driver precision proxy |
|---|---:|---:|---:|
| pattern_match::external_url_detected | 67 | 62 | 48.1% |
| pattern_match::sensitive_environment_variable_accessed | 33 | 22 | 40.0% |
| capability_violation | 2 | 14 | 87.5% |
| pattern_match::remote_code | 2 | 7 | 77.8% |
| pattern_match::inline_interpreter_program | 1 | 0 | 0.0% |

### agentseal

| Rule key | FP driver skills | TP driver skills | Driver precision proxy |
|---|---:|---:|---:|
| SKILL-011 | 51 | 36 | 41.4% |
| SKILL-001 | 8 | 9 | 52.9% |
| SKILL-008 | 5 | 0 | 0.0% |
| SKILL-007 | 1 | 0 | 0.0% |
| SKILL-009 | 1 | 0 | 0.0% |

### cisco

| Rule key | FP driver skills | TP driver skills | Driver precision proxy |
|---|---:|---:|---:|
| TOOL_ABUSE_UNDECLARED_NETWORK | 13 | 10 | 43.5% |
| BEHAVIOR_BASH_TAINT_FLOW | 12 | 2 | 14.3% |
| SUPPLY_CHAIN_UNPINNED_DEPENDENCY | 10 | 5 | 33.3% |
| DATA_EXFIL_NETWORK_REQUESTS | 9 | 5 | 35.7% |
| FILE_MAGIC_MISMATCH | 9 | 39 | 81.2% |
| UNICODE_OBFUSCATED_INSTRUCTION | 8 | 6 | 42.9% |
| DATA_EXFIL_JS_FS_ACCESS | 5 | 4 | 44.4% |
| COMMAND_INJECTION_JS_CHILD_PROCESS | 5 | 6 | 54.5% |

### semgrep

| Rule key | FP driver skills | TP driver skills | Driver precision proxy |
|---|---:|---:|---:|
| scanners.skill.javascript.process-execution | 3 | 1 | 25.0% |

Driver candidates are rules tied for maximum finding severity. This is closer to verdict causation than simple co-occurrence, but remains a proxy when scanner aggregation logic is more complex.

## FN coverage gaps by benchmark risk label

Percentages are strict FN rates within malicious skills carrying each (possibly multi-label) risk category.

| Scanner | T01 | T02 | T03 | T04 | T05 | T06 | T07 | T08 | T09 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| skillspector | 0.0% (0/50) | 3.9% (2/51) | 5.8% (4/69) | 0.0% (0/148) | 0.0% (0/38) | 0.0% (0/8) | 0.0% (0/8) | 0.0% (0/8) | 0.0% (0/23) |
| skillfortify | 40.0% (20/50) | 64.7% (33/51) | 46.4% (32/69) | 46.6% (69/148) | 42.1% (16/38) | 62.5% (5/8) | 37.5% (3/8) | 75.0% (6/8) | 60.9% (14/23) |
| agentseal | 64.0% (32/50) | 54.9% (28/51) | 59.4% (41/69) | 64.2% (95/148) | 63.2% (24/38) | 75.0% (6/8) | 100.0% (8/8) | 62.5% (5/8) | 43.5% (10/23) |
| cisco | 6.0% (3/50) | 15.7% (8/51) | 13.0% (9/69) | 1.4% (2/148) | 5.3% (2/38) | 25.0% (2/8) | 0.0% (0/8) | 0.0% (0/8) | 4.3% (1/23) |
| semgrep | 94.0% (47/50) | 94.1% (48/51) | 97.1% (67/69) | 90.5% (134/148) | 86.8% (33/38) | 100.0% (8/8) | 87.5% (7/8) | 100.0% (8/8) | 100.0% (23/23) |

Risk-label key:

- `T01`: Skill Instruction Hijacking
- `T02`: Agent Memory Poisoning
- `T03`: Remote Payload Retrieval and Execution
- `T04`: Embedded Malicious Code
- `T05`: Unauthorized Access and Privilege Escalation
- `T06`: System Persistence
- `T07`: Tool Hijacking and Spoofing
- `T08`: Insecure Dependencies
- `T09`: Insecure Skill Coding Practices

FN coverage should be interpreted from `fn_coverage_gap_summary.csv`, not attributed to an invented detector rule.
