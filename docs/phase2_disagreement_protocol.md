# 阶段二：分歧集提取

## 当前可比范围

本阶段有两份可用的逐例扫描结果：SkillFortify 与 SkillSpector static。Snyk Agent Scan 因无 `SNYK_TOKEN` 未运行；SkillSpector LLM 因无 provider 凭据未运行。缺失结果固定标记为 `blocked`，不映射为 Safe。

因此“全部一致”在本轮的严格三工具意义上**不可评估**。产物中的 `pairwise_consensus_*` 仅表示两个已执行工具的共识。

## 分类规则

类别为多标签，以保留同一案例的多个审阅理由：

| 类别 | 条件 |
|---|---|
| `pairwise_consensus_safe` | 两工具均为 Safe |
| `pairwise_consensus_malicious` | 两工具均为 Malicious |
| `only_one_tool_reports_risk` | 仅一工具为 Warning 或 Malicious |
| `same_category_severity_different` | 两工具同为风险类别，但原生严重度等级不同 |
| `category_adjacent_difference` | Safe↔Warning 或 Warning↔Malicious |
| `category_completely_different` | Safe↔Malicious |
| `static_llm_conflict` | 预留；本轮被凭据阻塞 |

## 结果

- 双工具共同 Safe：9
- 双工具共同 Malicious：28
- 双工具分歧：113
- 完全相反（Safe↔Malicious）：30
- 仅一个工具报告风险：72
- 同类但严重度不同：14

分类数量会重叠；例如 Safe↔Malicious 同时也是“仅一个工具报告风险”。

## 审阅顺序

先审阅 `category_completely_different`，随后审阅其余仅一个工具报告风险的样本，最后处理相邻类别或严重度差异。使用 `blind_review_queue.csv` 时不展示 ground truth；完成独立复核后，再与 `case_matrix.csv` 中的真值对照。
