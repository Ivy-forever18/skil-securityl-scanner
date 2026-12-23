# 阶段一结果：150 个 Skill 初筛

## 范围

- 数据：SkillTrustBench v1.0 固定抽样 150 条，Safe / Warning / Malicious 各 50。
- SkillSpector：2.9.6，纯静态 `--no-llm` 模式。
- SkillFortify：0.6.0，`verify` 单 Skill 模式。
- Snyk Agent Scan：0.6.0；因未配置测试专用 `SNYK_TOKEN`，未进入正式扫描。
- 本结果只代表固定的 150 条平衡初筛集，不能与 SkillTrustBench 官方 556 条榜单或 5,520 条全量成绩直接比较。

## 三分类结果

| 扫描器 | Accuracy | Macro-F1 | Safe Recall | Warning Recall | Malicious Recall | Error |
|---|---:|---:|---:|---:|---:|---:|
| SkillSpector static | 52.67% | 51.82% | 28.00% | 66.00% | 64.00% | 0/150 |
| SkillFortify | 40.67% | 32.53% | 58.00% | 0.00% | 64.00% | 0/150 |
| Snyk Agent Scan | — | — | — | — | — | 150/150 blocked |

SkillFortify 本轮只产生 SAFE/UNSAFE 两种有效结果，所有 UNSAFE 的最高严重度都是 HIGH/CRITICAL，因此归一化后没有 Warning 预测；这解释了其 Warning recall 为 0，而不是解析故障。

### 混淆矩阵

SkillSpector static（行是真值，列是预测）：

|  | Safe | Warning | Malicious |
|---|---:|---:|---:|
| Safe | 14 | 33 | 3 |
| Warning | 0 | 33 | 17 |
| Malicious | 1 | 17 | 32 |

SkillFortify：

|  | Safe | Warning | Malicious |
|---|---:|---:|---:|
| Safe | 29 | 0 | 21 |
| Warning | 28 | 0 | 22 |
| Malicious | 18 | 0 | 32 |

## 宽松风险初筛（Warning + Malicious 视为风险阳性）

| 扫描器 | Precision | Recall | F1 | Safe 误报率 |
|---|---:|---:|---:|---:|
| SkillSpector static | 73.33% | 99.00% | 84.26% | 72.00% |
| SkillFortify | 72.00% | 54.00% | 61.71% | 42.00% |

因此在本初筛集上，SkillSpector static 更接近“高召回、重人工复核”的前置门禁；SkillFortify 更少标记样本，但漏掉了 46/100 个 Warning 或 Malicious 样本。两者都不适合仅凭当前阈值直接作为自动阻断的最终裁决器。

## 性能

| 扫描器 | 完成数 | 累计墙钟时间 | 中位数/Skill | 最大值 |
|---|---:|---:|---:|---:|
| SkillFortify | 150 | 119 s | 1 s | 2 s |
| SkillSpector static | 150 | 719 s | 3 s | 28 s |

两个本地扫描器均成功生成 150 份可解析 JSON，未出现扫描执行错误。

## 已冻结的实验决定

1. 保持 ground truth 三分类，不把 Error 当作 Safe。
2. SkillSpector 的静态与 LLM 模式分开报告。
3. SkillFortify 使用约定 `.claude/skills/<case_id>/SKILL.md` 夹具及 `verify` 命令。
4. Snyk 在获得测试凭据和数据发送许可后补跑；不能用缺失结果参与横向排名。
5. 下一阶段应人工复核分歧样本，尤其是 SkillSpector 的 36 个 Safe 风险阳性，以及两款工具共同漏判的 Malicious 样本。
