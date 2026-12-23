# AI Agent Skill 安全扫描器研究交接文档

**核对日期：2026 年 12 月 23 日**

**公开快照：** 本仓库保留方法、脚本与小型汇总；原始 skill 包和逐 finding 报告仅在本地工作区。
**项目题目：** *A Disagreement-Guided Security Scanner for AI Agent Skills*

## 1. 接手时先读这一节

本项目要解释：为什么不同安全扫描器对同一个 AI Agent skill 给出不同告警，以及这些差异能否启发一个更有效、证据更可追溯的扫描器。当前最明确的研究路线是 **disagreement-guided**：先按统一的最高 finding 严重度口径找四工具的二值分歧，再回到**告警方在该 skill 上的最高严重度判断所对应的原文或代码**，解释规则命中了什么、为什么升级成风险结论，以及原文实际支持什么。判 Safe 的工具只用于确定该 pair 存在分歧；当前阶段不要求重建它为何未告警。更不应因为另一工具判 Safe 就认定告警方误报。

前期的 benchmark 相对 FP 分析仍是重要的探索阶段：它提出了 C1–C5 候选机制，但**正式分歧集必须独立地由四工具输出选出**。目前尚未完成大规模源码级分歧归因、独立人工复核或新扫描器实现与评估。不要把自动候选 taxonomy 数量写成“已人工确认的误报原因”。

## 2. 项目目标与研究问题

最初的本地附件 *Project Plan* 设想在版本一致的 ClawHub skill 上比较五个扫描器，解释分歧并设计有上下文检查和证据说明的新扫描器。第一阶段本地附件 *Interim Report I* 把主实验收敛为四个非 LLM 静态扫描器，提出 C1–C5 候选根因，并指出最高 finding 严重度与工具整体判断可能不同。**这两个附件是历史计划和阶段报告，不是当前研究口径的最终来源；以下面的最新实验决定为准。**

当前可以组织为三个研究问题：

1. **RQ1 分歧规模与结构：** 四扫描器在相同 skill 上有哪些正负组合？各数据集和 scanner pair 的分歧如何分布？
2. **RQ2 告警侧证据机制：** 对存在分歧的 skill，告警方的最高严重度判断由什么 skill 内容触发？观察到的信号与风险推断之间有什么可复现的关系？现有 C1–C5 能解释多少，是否需要新类？
3. **RQ3 设计启示与效果：** 从重复出现且有源码证据的机制提出具体检查；若开发原型，在独立样本上同时测量良性告警、恶意检出、弃判、解释质量和成本。

RQ1 不要求安全真值。RQ2 要求报告和源码证据，但不必给全部 skill 一个最终安全标签。若要宣称“某条告警确实是 FP”或“新扫描器准确率提高”，则需更强的 finding 级裁决或独立参考标签。ClawHub 相关论文也主要统计扫描器阳性组合、Jaccard 和 κ，并将人工裁决列为后续方向；本项目拟进一步深入到告警侧的具体 skill 内容。参考：[Koc et al., *ClawHub Security Signals*](https://arxiv.org/html/2606.01494)。

## 3. 已完成工作的时间线与边界

| 阶段 | 主要工作 | 状态和用途 |
|---|---|---|
| 最初 150 例 | SkillTrustBench 三类各 50；SkillSpector 与 SkillFortify 静态初筛；Snyk 因凭据未运行 | 早期可行性与映射试验；不是全量成绩。见 [阶段一结果](phase1_results.md)。 |
| 150 例三工具 | 加入 AgentSeal，生成三工具分歧集和证据图 MVP | 早期分歧审阅方法。见 [三工具协议](phase2_three_tools_protocol.md)、[证据图说明](evidence_graph_mvp.md)。 |
| 600 例五工具 | SkillTrustBench 平衡样本，每类 200；加入 Cisco 和 Semgrep，做混淆矩阵、规则级 FP/FN | 规则和最高严重度驱动因子的探索。见 [600 例评估](../results/skilltrustbench_600/evaluation/REPORT.md)、[规则分析](../results/skilltrustbench_600/rule_fp_fn/REPORT.md)。 |
| ClawHub 1,000 例 | 按热度十等分、每档抽 100；五工具 5,000 个扫描任务；冻结版本与输入 | 无独立真值，适合生态样本与分歧探索，不可直接估计准确率。严格同版本子集 912，另 88 为快照回退。见 [冻结说明](../output/popularity_scan_1000/frozen_v1/README.md)。 |
| 三个 benchmark 全量 | SkillTrustBench 5,520、SkillsBench-1650 1,650、MalSkillBench 7,944；四工具共 60,456 个扫描任务记录 | 当前主实验。三数据集均已扫描、评估，并生成 FP 源码索引和候选 taxonomy。 |
| 四工具分歧第一版 | 按 finding 口径生成 15,114 行 case 矩阵、六组 pair 清单和最高严重度 finding 索引 | 完成分歧定位；系统的源码级机制解释尚未完成。见 [分歧报告](../results/disagreement_guided_v1/REPORT.md)。 |

ClawHub 1,000 例的五工具结果与三个 benchmark 的四工具结果**不是同一批样本，也不是同一套可直接合并的准确率实验**。前者的 [统一判决报告](../output/popularity_scan_1000/normalized_v1/REPORT.md)记录全一致 145、Safe–Malicious 冲突 670；这些是 ClawHub 探索数字，不应与后述 benchmark 总数相加。

ClawHub 数据更早从元数据与 30 个 pilot 候选起步；元数据中的现成审计信号只用于分层抽样，不能充当本项目扫描结果或人工真值。[元数据与 pilot 协议](clawhub_metadata_pilot.md)说明历史版本完整性检查、静态下载和 smoke test。ClawHub 1,000 例还形成另一套从 scanner 原生证据开放编码的 **R01–R11 风险主题**；它描述“发现了什么信号”，与本项目 C1–C5 的“告警解释候选机制”是两条不同分类轴。[开放编码说明](../output/popularity_scan_1000/emergent_taxonomy_v0/README.md)、[按类别的分歧报告](../output/popularity_scan_1000/emergent_taxonomy_v0/taxonomy_disagreement_v0_1/REPORT.md)可供后续查证。

## 4. 主实验数据、扫描器与口径

四个主扫描器是 **NVIDIA SkillSpector、SkillFortify、AgentSeal、Cisco Skill Scanner**。批量实验采用非 LLM、离线静态配置：SkillSpector `--no-llm`；SkillFortify `verify`；AgentSeal `--no-semantic --no-diff --no-registry`；Cisco `--lenient --use-behavioral`。不运行 skill 中的脚本或安装其依赖。命令、输入构造、报告和任务状态见 [跨数据集实验协议](external_benchmark_protocol.md) 与各批量运行记录。早期 Snyk 因无测试凭据被阻塞，Semgrep 属五工具探索与 600 例实验，**不在当前四工具主实验中**。

跨数据集输入已固定来源：SkillsBench-1650 使用 Hugging Face revision `68c0d4bf857f48e5fa4f3baa4613f0c0980a7fb2`；MalSkillBench 使用 Git commit `3548e2837adf58b96497f2c688f96beff26485da`。SkillsBench 的 skill 包由公开字段重建，MalSkillBench 则从发布的目录恢复。具体 manifest、文件哈希及还原限制见 [跨数据集实验协议](external_benchmark_protocol.md)；早期工具版本清单见 [scanner 版本记录](../scanners/versions.json)，正式对比应以相应运行 manifest 为准。

| 数据集 | 全部 skill | 标签结构 | 至少被一个扫描器告警的良性 skill | FP scanner–skill 对应项 | FP 原生 finding |
|---|---:|---|---:|---:|---:|
| SkillTrustBench | 5,520 | normal 1,643；suspicious 1,324；malicious 2,553 | 1,495 | 3,128 | 10,967 |
| SkillsBench-1650 | 1,650 | benign 1,500；malicious 150 | 960 | 1,682 | 6,633 |
| MalSkillBench | 7,944 | benign 4,000；malicious 3,944 | 3,350 | 7,419 | 43,021 |
| **按数据集记录合计** | **15,114** |  |  | **12,229** | **60,621** |

主实验将 `Safe` 视为不告警，将 `Warning/Malicious` 视为告警；`Error` 单独计数。良性样本的告警是 **benchmark 相对 FP**，恶意样本的 `Safe` 是 **benchmark 相对 FN**。SkillTrustBench 的 `suspicious` 不进入严格二值 FP/FN。以上不是“所有具体告警都不存在真实风险”的证明。分数据集的扫描器 FP/FN 数字分别见 [SkillTrustBench](../results/skilltrustbench_full_5520/evaluation/REPORT.md)、[SkillsBench-1650](../results/skillsbench_1650/evaluation/REPORT.md)、[MalSkillBench](../results/malskillbench/evaluation/REPORT.md)。MalSkillBench 的 Cisco 扫描报错为 5 个（良性 4、恶意 1）；所有工具及标签合计的错误案例数与此不是同一口径。

**重要测量约定：** 当前研究映射依据 finding 的最高严重度，不把工具原生整体决策作为这条研究线的比较对象。因此本研究中的 FPR 不能直接与按工具原生策略报告的官方 FPR 比较。旧源码报告记录了 SkillSpector 最高 issue 与整体等级的明显差异；它是口径限制，不应在当前主线里冒充源码误判。[映射实现](../scripts/analyze_skilltrustbench_false_positives.py)。

## 5. 前期 FP 探索与共用候选 taxonomy

三数据集使用一棵共用候选树。其层次是 **benchmark 相对 FP finding → 概括大类 → C 分支 → 具体机制**，并在叶节点并列展示三个数据集数量。合并后的 [SVG](../results/cross_dataset_fp_taxonomy/fp_cause_taxonomy_cross_dataset.svg) 和 [汇总 JSON](../results/cross_dataset_fp_taxonomy/summary.json)可直接检查。G1–G3 是后来为研究叙事增加的候选上位分组；C1–C5/C9 是源码索引上的自动候选编码。

| 概括大类 | 分支与具体机制 |
|---|---|
| **G1 证据与上下文理解** | **C1 内容角色混淆：** C1a 测试夹具/攻击测试字符串；C1b 文档或示例被当作实际行为；C1c 否定或防御语境被忽略。**C4 制品解释：** C4a Unicode/不可见字符；C4b 编码、二进制或文件类型。 |
| **G2 行为与数据流推断** | **C2 从信号跳到危害：** C2a URL/网络原语被推断为外传；C2b 凭据形状文本被推断为访问/泄露；C2c 双用途操作被推断为滥用。**C3 数据流与可达性缺口：** C3a 污点/注入/跨文件路径未证实；C3b 代码原语缺乏执行上下文。 |
| **G3 风险与策略判断** | **C5 策略与卫生项混同：** C5a manifest/权限元数据；C5b 依赖与版本卫生。 |
| **G9 未解决** | **C9a** 上下文不足或未映射。 |

60,621 条 finding 是**自动候选归类数**，不是人工确认的误报根因数。同一个 scanner–skill 对应项可以包含多条 finding 和多个候选原因。原始分类脚本见 [源码感知 taxonomy](../scripts/build_source_aware_fp_taxonomy.py)，SkillTrustBench 的具体边界案例与证据限制见 [taxonomy 报告](../results/skilltrustbench_full_5520/fp_source_review/TAXONOMY_REPORT.md)。

前期较有启发的候选现象是扫描器能够识别网络、凭据或命令信号，却可能在未展示充分路径的情况下升级为 `data exfiltration`、`credential access` 或高严重度。需区分**“报告未提供可核查的数据流证据”**和**“已核查完整调用链并确认不存在该路径”**。`case_00000` 的行情 API GET、`case_03944` 的 mock 凭据与实际外部模型调用、`case_00005` 的钱包明文保存，都说明“某条告警理由失准”和“整个 skill 安全”是不同命题。

## 6. Disagreement-guided 主实验：已完成的定位

本实验独立于 FP 标签选样。对每个 skill 的四个扫描结果，定义 `Safe=0`、`Warning/Malicious=1`，含 `Error` 的 pair 不比较。六个无序 scanner pair 分别列出两端 0/1 不同的 skill。0/1 表示**不告警/告警**，不表示“判断对/错”。同一 skill 可以出现在多个 pair 清单，pair 总数不能当作独立 skill 数。

| 数据集 | 至少一个有效 pair 分歧的 skill | 四工具均有效且有分歧 | 分歧 pair 记录 |
|---|---:|---:|---:|
| SkillTrustBench | 4,536 | 4,527 | 15,393 |
| SkillsBench-1650 | 1,025 | 1,024 | 3,414 |
| MalSkillBench | 5,471 | 5,469 | 18,356 |
| **合计** | **11,032** | **11,020** | **37,163** |

第一版的 [逐 skill 矩阵](../results/disagreement_guided_v1/case_matrix.csv)、[汇总 JSON](../results/disagreement_guided_v1/summary.json)和 [重建脚本](../scripts/build_disagreement_pairs.py)已公开；所有 pair 明细 `disagreement_pairs.csv` 与六份 `pair_*.csv` 保留在本地工作区。六组分别为 SkillSpector–SkillFortify、SkillSpector–AgentSeal、SkillSpector–Cisco、SkillFortify–AgentSeal、SkillFortify–Cisco、AgentSeal–Cisco。主论文统计建议优先使用四工具均有效的 11,020 个分歧案例；其余有 Error 但部分 pair 可比的 12 个案例单列。

最高严重度证据索引已将 37,163 条 pair 的告警方去重为 **23,311 个 dataset–skill–scanner 最高级告警判断**；对应 **64,336 条同级 finding 证据记录**，并非 64,336 项独立审阅工作。证据表 `top_findings.csv` 与 pair 关联表 `pair_top_finding_links.csv` 保留在本地工作区；[索引脚本](../scripts/index_disagreement_top_findings.py)已公开，可在具备原始报告的环境中重建。按原报告路径，29,587 条证据记录定位到源码行，2,384 条只定位到文件，32,365 条尚未直接定位；“源码行”也可能是 `SKILL.md`、测试或文档，而非可执行代码。

**用户已明确的分析单位：** 对 A 告警、B 判 Safe 的 pair，只解释 **A 在该 skill 上最高严重度判断所对应的内容**：原文是什么、规则为何命中、扫描器由此推断了什么。若最高等级有多条 finding，将它们视为一个判断的证据集合；不机械地生成多份解释。同一 A 告警结果被多个 Safe 方引用时，解释复用。B 的 Safe 只证明二值输出不同，不自动证明 B 检查了 A 命中的相同代码，也不需要为 B 写一份不告警原因。具体写法见 [试分析 `case_00000`](../results/disagreement_guided_v1/pilot_case_00000.md)。

## 7. 证据等级、尚未完成事项与论文边界

| 已经能主张 | 还不能主张 |
|---|---|
| 三数据集四工具的扫描、benchmark 相对指标、二值分歧组合和 pair 计数可由现有数据复现。 | 37,163 条 pair 均已完成源码级解释；C1–C5 数量均为人工确认的根因；Safe 方对同一代码作了相反判断。 |
| FP 源码索引及自动候选 taxonomy 可用于提出假设、分层抽样。 | 良性标签证明每条具体 finding 无风险；任意同意或多数票构成真实安全标签。 |
| 有少量定向源码案例、15 例 LLM 辅助初审以及证据图 MVP。 | 已完成独立双人专家复核；已开发并独立验证比四工具更好的新扫描器。 |

现有 [人工核验协议](manual_adjudication_protocol.md)要求核查声明用途、入口与调用链、敏感 source 到危险 sink 的路径，并记录不确定性。协议提及一轮 15 例 **LLM-assisted first-pass annotation**；本次文件盘点未找到它所称的 `reviewer_a_adjudication_15.*` 产物，接手人应先核实位置，且无论如何不可称其为独立人工真值。研究分歧存在本身不需要人工真值；若定量声称具体 FP 根因或新扫描器准确率提升，需要针对性复核与独立评估。

数据集外推也需谨慎：SkillsBench-1650 的恶意样本为合成注入，部分原始文件由发布字段重建；MalSkillBench 良性集由热门 skill 构成。与 SkillTrustBench 的完全相同 package 重叠分别为 **1** 和 **616**，且存在标签冲突。[SkillsBench 重叠记录](../results/skillsbench_1650/overlap_summary.json)、[MalSkillBench 重叠记录](../results/malskillbench/overlap_summary.json)已存；跨集测试需按内容隔离，不能把重叠 package 同时用于方法开发与独立验证。

原始研究工作树含大量未跟踪数据和已有修改；交接人应先查看 `git status`，不要清理或覆盖原始扫描报告。此公开仓库是筛选后的研究快照，不含全部原始数据。

## 8. 接下来的具体工作顺序

1. **冻结测量表：** 基于 [现有分歧矩阵](../results/disagreement_guided_v1/case_matrix.csv)，补四工具 16 种 0/1 组合在三个数据集中的计数；单独列 Error。再计算各 pair 的交集、并集、Jaccard 和方向性告警率。保持最高 finding 严重度口径，不混入另一套整体判决。
2. **建立可复查抽样：** 从四工具完整有效的分歧集按数据集、标签、pair、告警方、1:3/2:2/3:1 形态和最高严重度分层；保留随机样本和定向高影响样本，记录抽样种子与所有入选条件。以唯一的告警方判断为审阅单位，避免同一案例因多个 pair 重复审阅。
3. **补证据定位：** 对未定位的最高级 finding，先用报告原始证据、路径重定位和字面搜索回查 skill 内容；找不到则标为 `unlocated`。记录原始路径、实际文件、行号、内容角色和定位方法。
4. **写告警侧分析卡：** 固定字段为数据集/case/scanner/最高严重度/关联 pair、规则与原始主张、对应 skill 内容、触发解释、观察事实与危害推断、候选 taxonomy、尚缺的证据、定位置信度。允许“未知”和新类。仅在确有证据时才把“报告未展示数据流”提升成“路径不存在”。
5. **修订 taxonomy：** 比较分歧样本中的机制与前期 FP 候选树；随机样本用于观察遗漏，定向样本用于理解稀有模式。将扫描器覆盖缺口、内容解释、行为推断和策略判断清楚分层。对一部分编码做独立复核，报告一致性与未解释比例。
6. **若进入扫描器原型：** 只实现反复出现且可操作的机制；用与开发集无重叠的良性和恶意样本评估告警减少是否牺牲恶意检出，并做组件消融。此步骤尚未开始。

完整分阶段提交安排见 [disagreement-guided 阶段计划](disagreement_guided_staged_plan.md)。第一项可立即执行的增量是**16 种四工具组合统计**，它与先前 ClawHub 论文的 overlap 分析对应，也能给后续源码审阅提供清晰分层。

## 9. 复现入口与资料索引

```bash
cd /path/to/skil-securityl-scanner
python scripts/build_disagreement_pairs.py
python scripts/index_disagreement_top_findings.py
python scripts/build_cross_dataset_fp_taxonomy.py
```

上述命令**重建派生索引与图**，不重新运行 60,456 个扫描任务。运行前先确认对应 `evaluation/all_predictions.csv`、原生 JSON 报告和 `data/derived/` skill 包齐全。扫描流水线、数据下载及复原细节应以 [跨数据集协议](external_benchmark_protocol.md)、[扫描协议](scanner_protocol.md)、各数据集 manifest 与运行脚本为准。旧的 [ClawHub 1,000 例冻结目录](../output/popularity_scan_1000/frozen_v1/README.md)另有输入哈希和报告校验和，不应改写其冻结文件。
