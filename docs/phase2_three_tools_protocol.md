# 阶段二：三工具分歧集

## 工具和输入范围

本版替换原先未运行的 Snyk Agent Scan，严格使用以下三个已完成 150/150 扫描的工具：

1. SkillFortify 0.6.0
2. NVIDIA SkillSpector 2.9.6（`--no-llm`）
3. AgentSeal 0.10.0（`guard --no-semantic --no-diff --no-registry`）

AgentSeal 发现 `.qwen/skills` 内所有 Markdown 文件。因此每个 benchmark Skill 包的结论是其所有已发现 Markdown 文件中的最高 AgentSeal verdict；文件级证据保留在 `results/full/agentseal/cases/`。

## 三分类归一化

| 工具 | Safe | Warning | Malicious |
|---|---|---|---|
| SkillFortify | `is_safe=true` | 中低风险发现 | HIGH/CRITICAL |
| SkillSpector static | 无 issue | 有 issue 且非 HIGH/CRITICAL | HIGH/CRITICAL |
| AgentSeal | `safe` | `warning` | `danger` |

## 分歧分类

分类是多标签，故每列数量可重叠：

- `all_tools_consensus_safe`：三者均 Safe。
- `all_tools_consensus_malicious`：三者均 Malicious。
- `majority_minority_disagreement`：三个结论中有 2:1 多数。
- `all_tools_category_completely_different`：三者分别为 Safe、Warning、Malicious。
- `safe_malicious_conflict`：三个结果中同时出现 Safe 与 Malicious。
- `only_one_tool_reports_risk`：仅一工具给出 Warning 或 Malicious。
- `static_tools_same_category_severity_different`：SkillFortify 与 SkillSpector static 同为风险类别，但原生严重度不同。

静态与 LLM 的冲突未评估：SkillSpector LLM provider 凭据仍未配置。

## 结果摘要

- 三工具类别一致：9 / 150（共同 Safe 7；共同 Malicious 2）
- 三工具类别分歧：141 / 150
- 三方完全不同：34
- 含 Safe 与 Malicious 冲突：77
- 仅一个工具报告风险：53
- 静态同类但严重度不同：14

优先盲审 `all_tools_category_completely_different`，随后审阅 `safe_malicious_conflict`。`blind_review_queue.csv` 不含 ground truth；完成独立审阅后再对照 `case_matrix.csv`。
