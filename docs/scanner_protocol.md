# 三扫描器运行协议（草案）

## 安全边界

1. 所有扫描在一次性容器/虚拟机中执行，容器内不挂载主机凭据、SSH agent、云配置或用户主目录。
2. 样本目录只读挂载；默认禁网。需要云端分析的扫描器单独记录网络端点、发送字段和版本。
3. 不运行 Skill 自带脚本，不安装其依赖，不启动其 MCP server。
4. 每个扫描器固定版本或 commit，记录命令、退出码、耗时、stdout/stderr 与原始 JSON/SARIF。

## 统一标签

- `Safe`：扫描器无风险发现，或仅产生明确的信息性结果。
- `Warning`：存在需人工复核的中低置信风险、权限/依赖/供应链信号，但不足以直接阻断。
- `Malicious`：扫描器给出恶意/严重/高置信阻断结论。
- `Error`：超时、崩溃、鉴权失败或不支持。`Error` 不得映射为 Safe。

每个扫描器的原生严重度到三分类的映射，在首轮 10 个样本试跑后冻结；不得依据 ground truth 逐例修改。

### 烟雾测试后冻结的映射

- SkillFortify：`is_safe=true → Safe`；否则 `HIGH/CRITICAL → Malicious`；其余发现 → Warning。
- SkillSpector static：无 issue → Safe；有 issue 且总风险 `HIGH/CRITICAL → Malicious`；其他有 issue 情况 → Warning。
- 解析失败、执行失败、空输出和认证失败统一为 `Error`。

SkillFortify 的单包扫描必须使用 `verify`，并把包置于临时 `.claude/skills/<case_id>/SKILL.md` 结构中；直接对 benchmark 裸目录使用 `scan` 无法发现 Skill。

## 输出最小字段

`case_id, scanner, scanner_version, started_at, duration_ms, exit_code, raw_label, normalized_label, score, finding_codes, report_path, error`

## 执行顺序

1. 对每个扫描器先跑 10 条烟雾集（各标签至少 3 条），验证输入发现和输出解析。
2. 冻结版本、命令和归一化映射。
3. 扫描完整 150 条，顺序随机化，单样本超时一致。
4. 保存原始报告后再计算混淆矩阵、macro-F1、每类 precision/recall、Warning 邻接误差与 Error 率。
