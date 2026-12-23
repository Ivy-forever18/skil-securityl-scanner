# 跨表示证据图 MVP

该 MVP 以三工具完全不同的 34 条 Skill 为种子，为每个 Skill 包生成一张静态、可审计证据图。

图中包括：Skill 包、文件、URL、环境变量、命令指示器、依赖、扫描器 finding 与扫描器结论；边表达包含、使用、声明、执行、报告、支持和矛盾。每个节点或边都保留来源文件、行号或原始 finding。

当前边界：不执行代码；不调用 LLM；AgentSeal 本轮只覆盖 Markdown。该限制本身会被写入图的 `limitations`，用于解释而非掩盖扫描器覆盖差异。

人工应从 review card 开始进行盲审，先判断证据链是否支持风险结论，再揭示 benchmark ground truth。图 Schema 位于 `schemas/evidence_graph.schema.json`。
