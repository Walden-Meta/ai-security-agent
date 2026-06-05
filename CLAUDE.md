# AI 安全告警智能研判 Agent

> 挑战杯 XH-202614 · 深信服 AI 安全平台
> 创建: 2026-06-04 | 交流: 6/14 | 提交截止: 9/5

## 项目背景

**竞赛**: 挑战杯"揭榜挂帅"XH-202614 — AI+安全大模型平台的智能体研究
**发榜单位**: 深信服科技股份有限公司
**平台**: 深信服 AI 安全平台（DeepSeek / Qwen / 深信服安全 GPT）
**赛道**: 学生赛道

### 评分结构
| 任务 | 分值 | 说明 |
|------|------|------|
| 基础任务：场景化安全智能体 | 70分 | 解决单一安全痛点的 Agent |
| 进阶任务：领域知识增强 | 20分 | RAG + 知识库 |
| 挑战任务：超级智能体 | 10分 | CoT + 多Agent协同 + 自主闭环 |

### 关键日期
- **6/14** — 校内成果交流（非正式，展示 Demo）
- **6/30** — 挑战杯官网报名截止
- **9/5** — 最终作品提交截止
- **9/30** — 初审
- **11月** — 终审决赛（现场擂台赛）

## 选题：安全告警智能研判 Agent

### 痛点
SOC 分析师每天面对海量告警，90%+ 误报，导致"告警疲劳"，真正攻击被漏掉。
研判本质 = 阅读多源文本 → 逻辑推理 → 给出判断，正是 LLM 最擅长的能力。

### 六步研判链路
① 威胁情报分析 → ② 历史行为回溯 → ③ 资产上下文评估 → ④ 攻击载荷分析 → ⑤ 综合研判 → ⑥ 处置建议

### Demo 策略（缩减版）
> 核心原则：不求完整 Agent，只求核心链路跑通且扎实。

**做**：
- 固定一条告警（SQL 注入）+ 全部 mock 数据
- CoT 思维链推理 → 结构化 JSON 输出
- "一步一步推理"比直接跳结论印象深刻得多

**不做（Demo 阶段）**：
- 真实 API 接入、多数据源集成
- RAG 知识库（Phase 2）
- 多 Agent 协同（Phase 3）

### 技术栈
- **编排**: LangChain（轻量，不拖进度）
- **模型**: DeepSeek v4-pro（通过 API 直连）
- **输出约束**: Structured Output / JSON Schema
- **数据**: 全部 mock（JSON 硬编码）

## 当前代码状态

`main.py` (243行) — Demo 原型
- Mock 数据：1条 SQL 注入告警 + 威胁情报 + SIEM历史 + 资产信息
- CoT 六步推理 System Prompt
- DeepSeek API 调用 (OpenAI SDK)
- 结构化 JSON 解析（处理 markdown 包裹）
- 格式化报告输出 `print_report()`

## 参考资源

| 仓库 | Stars | 用途 |
|------|-------|------|
| [Hello-Agents](https://github.com/datawhalechina/Hello-Agents) | 53K | Agent 构建骨架 ⭐最有价值 |
| [All-in-RAG](https://github.com/datawhalechina/all-in-rag) | 5.3K | Phase 2 RAG 操作手册 |
| [AgentGuide](https://github.com/adongwanai/AgentGuide) | 5K | LangGraph 进阶 |
| [LLM-Universe](https://github.com/datawhalechina/llm-universe) | 13K | Streamlit 快速界面 |
| [500-AI-Agents-Projects](https://github.com/ashishpatel26/500-AI-Agents-Projects) | — | 参考项目合集 |
| Awesome-GPT-Agents (mohwahyudi) | — | SOC Copilot 参考 |
| Awesome-LLM4Security (liu673) | — | LLM+安全资源大全 |

## 项目独立性

本目录与 `claude-assistant/`（加藤惠 WebUI）完全独立，互不影响。
