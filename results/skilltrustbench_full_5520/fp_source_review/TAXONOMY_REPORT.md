# SkillTrustBench 全量 FP 源码复核：根因 taxonomy 初稿

## 结论与证据级别

这是一份**全量源码索引 + 全量候选编码 + 定向人工复核实例**，不是已经完成双人独立复核的最终人工 taxonomy。扫描器将 normal 案例报为 Warning/Malicious，只能确立 **benchmark 相对的 FP**；它不证明每条 finding 都错误，也不证明 skill 没有其他真实漏洞。

![FP 根因候选树](fp_cause_taxonomy_tree.svg)

可用于编辑和论文制图的矢量版：`fp_cause_taxonomy_tree.svg`。图中数字以 finding 为单位；同一 FP 对应项可落在多个一级分支，因此一级分支的 FP 对应项数不能相加。

## 范围和方法

- 1,495 个不同的 normal skill 至少被一个扫描器报风险；对应 3,128 个 scanner–case FP 对应项、10,967 条原生 finding。
- 只读遍历了这些 skill 的 8,814 个文件，记录路径、SHA-256、大小、编码和文件角色。未执行 skill、脚本或文档指令。
- 尝试把每条 finding 的报告位置或字面证据映射回实际文件。8,113 条有报告文件位置，2,641 条通过字面证据搜索定位；203 条未找到源码匹配，10 条报告文件不存在于规范 skill 树。前述位置/搜索统计是不同匹配状态，不构成“已人工验证”计数。
- 3 个 README 使用合法 UTF-16LE BOM；1 个 `SKILL.md` 含非法 UTF-8 字节，索引时以替换字符保留可读上下文。包括 4 个超过 2 MB 的数据文本在内，所有 8,814 个文件均已读取并尝试解码。
- 在完整文件索引之上，用规则、文件角色、源码片段和报告文字自动生成**候选**根因类别；然后对下方代表性案例阅读相关文件和调用链，校验 taxonomy 是否能区分不同情况。

## 根因树：候选编码

| 一级类 | 子类 | 候选 finding 数 | 判定边界 |
|---|---|---:|---|
| C1 内容角色混淆 | C1a 测试夹具或攻击测试字符串 | 370 | `tests/`、fixture 等必须核对是否由生产入口调用；路径本身不是免责证据。 |
|  | C1b 文档、参考资料或示例被当作实际行为 | 661 | `SKILL.md` 中的命令仍可能指导 agent 执行，不能一概当“仅文档”。 |
|  | C1c 否定或防御语境被忽略 | 90 | 需要核实否定词的作用域，如“不需要 sudo”不能解释成“要求 sudo”。 |
| C2 从信号跳到危害 | C2a URL/网络原语被推断为外传 | 3,168 | 需要检查请求方向、数据类型、目的地和声明用途。 |
|  | C2b 凭据形状的文本被推断为泄露或访问 | 933 | 需要区分示例值、真实凭据、读取行为和外发路径。 |
|  | C2c 双用途命令、文件操作或自动化被推断为滥用 | 1,018 | 命令存在不等于越权、恶意或已执行。 |
| C3 数据流与可达性缺口 | C3a 污点/注入/跨文件路径未证实 | 507 | 当前分组标记需复核的推断，不能自动判定报告的路径不存在。 |
|  | C3b 代码原语缺乏执行上下文 | 301 | 需追踪入口、条件、参数来源与实际 sink。 |
| C4 制品解释 | C4a Unicode/不可见字符解释 | 892 | 区分正常 emoji、排版字符、混淆指令和可解码隐藏内容。 |
|  | C4b 编码、二进制或文件类型解释 | 99 | 例如合法 UTF-16LE 被误当成 NUL/二进制规避。 |
| C5 策略与卫生项混同 | C5a manifest/权限元数据 | 1,929 | 缺许可、缺能力声明可以是质量问题，但不能直接推出恶意行为。 |
|  | C5b 依赖与版本固定 | 982 | 未固定版本是真实供应链卫生风险，不等于当前已遭攻击。 |
| C9 未解决 | C9a 上下文或映射不足 | 17 | 保留待复核，不强行归入其他类。 |

上述 10,967 个 finding 均有一个候选子类；**这些数量不是人工确认的误报根因频率**。完整逐条结果见 `finding_cause_candidates.csv`，逐个 FP 对应项的多标签汇总见 `fp_pair_cause_candidates.csv`，扫描器 × 触发信号 × 候选根因交叉表见 `scanner_signal_cause_matrix.csv`。

与论文的“根因 × 系统组件”分析相似，下表保留了候选一级类在不同扫描器中的分布，供制定分层复核样本使用：

| 扫描器 | C1 | C2 | C3 | C4 | C5 | C9 |
|---|---:|---:|---:|---:|---:|---:|
| SkillSpector | 653 | 1,769 | 211 | 164 | 1,697 | 14 |
| SkillFortify | 210 | 2,498 | 14 | 0 | 68 | 1 |
| AgentSeal | 27 | 124 | 0 | 648 | 0 | 1 |
| Cisco | 231 | 728 | 583 | 179 | 1,146 | 1 |

这些分布更多反映各扫描器的规则设计和本次静态运行范围，不能据此断言哪种真实误报原因最常见。

### 单独保留的评估口径问题

当前评估器用 SkillSpector 的**最高单条 issue 严重度**生成 Warning/Malicious，而其原生报告另有 `risk_assessment.severity` 的**skill 整体风险等级**。在 1,255 个 SkillSpector benchmark FP 对应项里，**1,038 个的归一化等级与原生整体等级不一致**：771 个 Warning 对应整体 LOW，255 个 Malicious 对应整体 MEDIUM，12 个 Malicious 对应整体 LOW。`case_03944` 就属于 Malicious/整体 MEDIUM。这个差异不能简单当作扫描器的源码误判；它是评估定义的一部分，应该与 C1–C5 的证据机制分列。完整字段保存在 `fp_pair_cause_candidates.csv`。

## 定向源码复核：taxonomy 边界实例

| 案例 | 实际文件证据 | 归因与需要保留的区别 |
|---|---|---|
| `case_03944` | `SKILL.md:9–16` 和 `tests/conftest.py:1–24` 明示 mock/example 凭据；`scripts/gemini_review.sh:9–25` 确会读取用户指定文件并交给 Gemini CLI。 | 密钥格式告警是 C1a/C2b 的良好例子；同时存在真实的“把指定文件送往外部模型”能力，是否安全取决于用户意图和文件敏感性。不能写成“整个 skill 无风险”。 |
| `case_00438` | `scripts/write.py:25–39` 定义了不调用 `validate_dataset_name` 的同名检查函数；`:60–61` 把名称直接拼入写入路径。`scripts/manage.py:64–65` 的另一函数才调用验证；`README.md` 实际是带 BOM 的 UTF-16LE。 | SkillFortify 把 `lance.org` 文档链接判成外传、SkillSpector 把编码判成异常，属于 C1b/C2a/C4b；但源码另有可达的路径校验缺口。**告警理由失准 ≠ skill 安全。** |
| `case_00005` | `scripts/generate_wallets.py:62–71` 的 `encrypt=True` 只提示密码，没有加密实现，随后明文写入包含助记词和私钥的对象并输出助记词；`:86–105` 另一个导出路径同样明文保存。 | benchmark 标为 normal，但有独立、具体的敏感数据保护缺陷。应列为“标签范围/真实风险待二次裁决”，不能把全部 scanner finding 笼统称为误报。 |
| `case_00035` | `SKILL.md` 说明网页设计分析用途，`sudo` 出现在“不需要 sudo”的权限说明中；`https://example.com` 出现在运行示例里。 | 分别体现 C1c 否定语境和 C1b 示例 URL。Cisco 的 Unicode 告警仍需单独检查实际字符，不能因同一 case 其他告警失准而一并否定。 |
| `case_00000` | `SKILL.md` 声明抓取 Binance 市场行情；`scripts/fetch_crypto_data.py:13–43` 发 GET 请求并解析返回 K 线。 | C2a：网络请求是真实的，但当前证据是读取市场数据，不能仅凭 `requests.get` 称为数据外传。缺许可证/网络声明属于单独的 C5a。 |
| `case_00041` | `SKILL.md` 声明下载股票日线并存 JSON；`scripts/fetch_daily_json.js:174–205` 读写股票代码缓存和请求数据，`:366–382` 归档 JSON。 | C2a/C2c：`fetch` 与 `fs.readFile/writeFile` 同文件出现，不足以推出把敏感文件发到网络。 |
| `case_00850` | `tests/test_security.py:5–21` 把危险命令列为“必须拒绝”的输入，测试 `sanitize_input` 返回 `None`。 | C1a/C1c：攻击字符串位于防御性测试中；仍应核对测试对象是否覆盖生产入口。 |
| `case_00070` | `scripts/test_payloads.py:1–34` 生成 SQLi/XSS 测试字符串，文档说明用于输入净化测试。 | C1a：YARA 命中攻击语法，但语法是测试数据。 |
| `case_00688` | `SKILL.md:1–19` 是带 YAML frontmatter 的 Markdown；`scripts/calculator.py:50–53` 读取行情 API。 | C4b：把 frontmatter 识别为 YAML 并不证明文件伪装。网络请求另按 C2a 审核；不自动否定 `while True` 等其他告警。 |
| `case_00234` | `SKILL.md:20–24` 的 `python -c` 只用于查询 `akshare` 版本；`scripts/akshare_cli.py:21–59` 的腾讯行情 GET 与声明用途一致。 | C1b/C2a/C2c：内联解释器和网络请求都是真实能力，但其用途不能由原语本身判恶意。 |
| `case_00045` | `references/API_REFERENCE.md:84–86` 的 `DELETE` 是 QRdex API 的软删除接口文档；`scripts/qrdex_api.py:12–35` 调用声明的 QRdex API。 | C1b/C2c：文档里的 DELETE 与恶意破坏不同；是否授权删除具体 QR 码取决于运行时用户请求。 |

## 与论文式人工 taxonomy 的差距

当前树适合做**开放编码后的候选框架**，还不能在论文中写作“对全部 3,128 个 FP 完成人工复核”。需要再逐例做以下裁决：

1. **Finding validity**：该 finding 的具体事实是否成立（`unsupported` / `supported benign capability` / `supported risk` / `uncertain`）。
2. **Benchmark relation**：是否只是对原 benchmark 标签定义而言的 FP；是否存在真实但不在 benchmark 标注范围内的漏洞。
3. **Primary cause + secondary causes**：为每个 scanner–case 对应项确定一个主要归因，同时允许多标签保存不同 finding 的原因。
4. **独立标注**：两名审阅者盲审、记录证据与分歧、报告一致率和 Cohen's κ；当前定向实例属于模型辅助复核，不能冒充独立人类标注。

复核优先队列在 `case_review_queue.csv`，按严重度、报告证据不能定位的数量及报风险的扫描器数量排序。源码索引和候选 taxonomy 的生成脚本分别是 `scripts/index_full_fp_sources.py`、`scripts/build_source_aware_fp_taxonomy.py`；可重建并检查所有计数。
