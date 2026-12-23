# ClawHub 真实生态数据：元数据与 Pilot 样本

本阶段把 ClawHub 作为真实市场样本池，而非带 ground truth 的 benchmark。现有 `audit.csv` 中的 VirusTotal、SkillSpector 静态结果和 LLM review 只能用于分层抽样；最终结论必须来自本项目固定版本的重新扫描与人工核验。

## 0. 访问与存储

该 Hugging Face 数据集是 gated repository。先在数据集页面接受访问条款，再创建 **read token**。不要把 token 写入代码或提交到 Git。

```bash
export HF_TOKEN='hf_...'
python3 scripts/download_clawhub_metadata.py
```

这只下载 README、summary 和三个 CSV，不下载 `current/` 或 `history/` 的 Skill 内容。2.4GB 是完整数据的磁盘占用，不是运行脚本所需的内存；CSV 按行读取，不会将其整体载入 RAM。

## 1. 创建 30 个 pilot 候选

```bash
python3 scripts/select_clawhub_pilot.py
```

产物为 `data/derived/clawhub/pilot_30.csv`。它均衡选择三类 Skill：强信号冲突、存在风险信号、低风险对照（优先多版本）。固定随机种子确保清单可复现。

若要扫描完整的代码包，先建立历史包路径索引，再限制抽样范围。这个步骤只获取远程文件路径，不下载 Skill 内容：

```bash
python3 scripts/index_clawhub_history.py
python3 scripts/select_clawhub_pilot.py \
  --history-index data/derived/clawhub/history_complete_index.csv \
  --output data/derived/clawhub/history_eligible
```

之后使用 `history_eligible/pilot_30.csv` 作为下载和扫描 manifest，而不是原始随机清单。

## 2. 下载前必做核验

`history/` 只覆盖一部分 Skill。对清单的每一个版本，先确认其远程目录存在且包含 `.complete`；只有这样才下载该版本目录。不要以 `versions.csv` 的行存在作为完整文件包存在的证明。

```bash
# 只查询远程目录并输出 availability report；不会下载 Skill 内容
python3 scripts/fetch_clawhub_history_pilot.py

# 审阅 history_availability.csv 后，才下载通过核验且不超过 5 MB 的包
python3 scripts/fetch_clawhub_history_pilot.py --download
```

完整历史包可能含不可信脚本或 MCP 配置：下载后只允许静态读取；不得安装依赖、导入模块或启动服务。任何会执行目标程序的扫描器都应放在无密钥、无宿主挂载的容器中。

## 3. 两个样本的扫描器 Smoke Test

确认完整包已按需下载后，运行五款离线/静态扫描器：SkillSpector、SkillFortify、AgentSeal、Cisco Skill Scanner 和 Semgrep。

```bash
python3 scripts/run_clawhub_smoke.py --limit 2
```

原始输出和运行记录保存在 `results/clawhub_smoke/`。SkillFortify 的退出码 1 可以表示发现风险，并不自动等于工具运行失败；最终应根据 JSON 输出归一化。

## 4. 何时扩展

先只下载并扫描 30 个已核验完整包，记录扫描器可运行率、输出字段和成本；Pilot 成功后再扩展到 100--200 个。扫描原始 JSON/SARIF 和最终 manifest 都应保存，而 Skill 文件缓存可随时删除后按 manifest 重取。
