# AI 安全告警智能研判 Agent

挑战杯项目 XH-202614 · Demo 原型

## 项目结构

```
ai-security-agent/
├── main.py          # Demo 主程序（告警研判）
├── requirements.txt # Python 依赖
└── README.md        # 本文件
```

## 快速开始

```bash
pip install -r requirements.txt
python main.py
```

## 当前阶段（Demo · 6/14）

- 一条 SQL 注入告警
- 全部 mock 数据
- CoT 六步推理链路
- 结构化 JSON 输出

## 后续计划

- Phase 2：RAG 接入 CVE/ATT&CK 知识库
- Phase 3：多 Agent 协同（SuperAgent）

## 独立项目

本目录与 `claude-assistant/`（加藤惠 WebUI）完全独立，互不影响。
