# 安全告警智能研判 Agent

挑战杯 XH-202614 · 深信服 AI 安全平台 · 2026

## 一句话说清

WAF、IDS、SIEM 是传感器，Agent 是坐在中控室里的分析师——不做检测，做的是对传感器输出的筛选、关联与降噪。

## 为什么需要这个

SOC 分析师每天面对海量告警，90% 以上是噪音。每一条告警都在消耗注意力，真正的攻击容易被淹没。

"已拦截"不等于"没有威胁"——攻击者在探测，这次被拦了，下次呢？换了 payload 呢？凌晨两点，没有人在看。

Agent 的价值不是发现更多威胁，而是让真正的威胁不被噪音淹没。

## 核心思路

安全告警研判本质上是一个信息融合任务：

```
告警数据 + 威胁情报 + 历史行为 + 资产上下文 + 载荷分析 = 研判结论
```

这些信息散落在不同的系统里（SIEM、威胁情报 API、CMDB），没有人把它们拼成一张完整的图。Agent 做的事：自动收集多源信息，逐步推理，给出可审计的判断链路。

## 技术架构

```
收到告警
  -> Agent 自主决定调用哪些工具
  -> threat_intel_lookup(源IP) -> 获取威胁情报
  -> siem_query(源IP)          -> 获取历史行为
  -> cmdb_lookup(目标IP)       -> 获取资产上下文
  -> CoT 六步推理
  -> 结构化 JSON 研判报告
```

Agent 特性体现在三个层面：

- **工具调用**：LLM 主动决定何时调用哪个工具，不是人类把所有数据灌进 prompt
- **自主决策**：基于工具返回结果，自主决定下一步推理方向
- **结构化输出**：JSON Schema 约束，字段完整、格式稳定、可机器执行

## 快速开始

```bash
pip install openai streamlit
python main.py              # 命令行运行
streamlit run app.py        # Web 界面
```

环境变量：
- `ANTHROPIC_AUTH_TOKEN` — DeepSeek API Key
- 模型：`deepseek-v4-pro`（通过 OpenAI SDK，base_url 指向 DeepSeek）

## 项目结构

```
ai-security-agent/
  main.py          — Agent 核心（Agent Loop + 工具定义 + 推理链）
  app.py           — Streamlit 可视化界面
  README.md        — 本文件
  CLAUDE.md        — 项目上下文（供 Claude Code 读取）
  requirements.txt — Python 依赖
```

## 当前阶段（Demo · 6/14 校内交流）

- 一条 SQL 注入告警（固定）
- 三个工具函数（threat_intel_lookup / siem_query / cmdb_lookup）
- 数据全部 Mock，但函数签名与真实 API 一致
- 六步 CoT 推理链完整展示
- 结构化 JSON 输出（威胁等级 / 真实度 / 紧急度 / 置信度 / 处置建议）

## Mock 数据的诚实声明

Demo 阶段使用硬编码的 Mock 数据，原因：

- 威胁情报 API、SIEM 查询、CMDB 在学校环境无法获取真实数据
- 但工具函数的签名、调用逻辑、结果注入流程与真实 API 完全一致
- 一旦接入真实数据源，只需替换函数体内的 return 语句，Agent 逻辑不变

## 后续方向

- Phase 2：RAG 接入 CVE / ATT&CK 安全知识库
- Phase 3：多 Agent 协同（SuperAgent）
- 真实数据源接入（威胁情报 API / SIEM / CMDB）
