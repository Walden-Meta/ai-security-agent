"""
安全告警智能研判 Agent — Demo
================================
独立项目，与 Claude Assistant 主系统无关。
Demo 版本：mock 数据 + DeepSeek API + CoT 推理 + 结构化输出。
"""

import json
import os
import sys
from openai import OpenAI

# ── Config ──
DEEPSEEK_BASE = os.environ.get("ANTHROPIC_BASE_URL", "https://api.deepseek.com/anthropic")
DEEPSEEK_KEY = os.environ.get("ANTHROPIC_AUTH_TOKEN", "")
MODEL = "deepseek-v4-pro"  # DeepSeek 标准模型名

# ── Mock 数据 ──
# 模拟 SIEM / 威胁情报 / CMDB 各系统返回的数据
MOCK_DATA = {
    "alert": {
        "id": "ALERT-2026-0604-020315",
        "timestamp": "2026-06-04 02:03:15",
        "source_ip": "185.220.101.34",
        "target_ip": "10.0.1.50",
        "target_hostname": "OA-SERVER-01",
        "attack_type": "SQL Injection",
        "payload": "' OR 1=1 --",
        "source_device": "WAF-01",
        "severity": "高",
        "waf_action": "已拦截",
    },
    "threat_intel": {
        "ip": "185.220.101.34",
        "reputation": "恶意",
        "is_tor_exit": True,
        "recent_activity": ["端口扫描（2026-06-03）", "SQL注入探测（2026-06-03）", "暴力破解尝试（2026-06-02）"],
        "associated_groups": ["自动扫描工具（疑似 sqlmap）"],
        "geo_location": "Tor 出口节点 — 无法确定真实位置",
    },
    "siem_history": {
        "same_source_1h": 47,
        "targets_scanned": ["10.0.1.50", "10.0.1.23", "10.0.1.87"],
        "attack_types_used": ["SQL Injection", "Directory Traversal"],
        "pattern": "批量探测 — 疑似自动化扫描器",
    },
    "asset_info": {
        "ip": "10.0.1.50",
        "hostname": "OA-SERVER-01",
        "role": "内部办公自动化服务器",
        "sensitivity": "中等",
        "services": ["HTTP/8080", "MySQL/3306（内网）"],
        "has_external_exposure": True,
        "last_vulnerability_scan": "2026-05-15",
        "known_vulnerabilities": ["CVE-2025-XXXX（低危，已打补丁）"],
    },
}

# ── CoT Prompt ──
SYSTEM_PROMPT = """你是一名资深安全运营中心（SOC）分析师 AI 助手。你的任务是对安全告警进行逐步研判。

## 研判流程

你必须按以下六步逐一推理，每步以相应的标签开头：

【第一步：威胁情报分析】
- 查询源 IP 的威胁情报
- 判断：是否已知恶意 IP？是否 Tor/代理节点？近期有无恶意活动记录？

【第二步：历史行为回溯】
- 查询 SIEM 中该源 IP 的历史日志
- 判断：是一次性探测还是批量扫描？攻击模式是否在升级？

【第三步：资产上下文评估】
- 查询目标资产信息
- 判断：目标是什么服务器？业务重要性？是否暴露在公网？已知漏洞？

【第四步：攻击载荷分析】
- 分析攻击 Payload
- 判断：攻击手法复杂度？是否针对已知漏洞？WAF 是否已防护？

【第五步：综合研判】
基于以上四步，综合判断：
- 威胁等级：高 / 中 / 低
- 真实度：0-100%（是否误报）
- 紧急度：高 / 中 / 低（是否需要立即响应）

【第六步：处置建议】
- 立即措施
- 短期措施（24小时内）
- 长期加固建议

## 输出格式

最终输出必须是一个严格的 JSON 对象，不要包含任何其他内容：

{
  "threat_level": "高/中/低",
  "authenticity": 0-100,
  "urgency": "高/中/低",
  "summary": "一句话总结",
  "reasoning_chain": {
    "threat_intel": "第一步判断",
    "behavior_analysis": "第二步判断",
    "asset_context": "第三步判断",
    "payload_analysis": "第四步判断",
    "comprehensive_judgment": "第五步综合判断"
  },
  "recommendations": {
    "immediate": ["立即措施"],
    "short_term": ["24小时内措施"],
    "long_term": ["长期加固"]
  },
  "confidence": "高/中/低"
}
"""


def build_prompt(mock: dict) -> str:
    """用 mock 数据构建用户消息。"""
    alert = mock["alert"]
    intel = mock["threat_intel"]
    siem = mock["siem_history"]
    asset = mock["asset_info"]

    return f"""请对以下安全告警进行研判。所有需要的外部数据已提供，请直接使用。

## 告警信息
- 告警 ID：{alert['id']}
- 时间：{alert['timestamp']}
- 源 IP：{alert['source_ip']}
- 目标：{alert['target_ip']}（{alert['target_hostname']}）
- 攻击类型：{alert['attack_type']}
- Payload：{alert['payload']}
- 来源设备：{alert['source_device']}
- WAF 动作：{alert['waf_action']}

## 威胁情报（模拟）
{json.dumps(intel, ensure_ascii=False, indent=2)}

## SIEM 历史日志（模拟）
{json.dumps(siem, ensure_ascii=False, indent=2)}

## 目标资产信息（模拟）
{json.dumps(asset, ensure_ascii=False, indent=2)}

请按六步流程进行研判，最后输出 JSON 报告。"""


def run_triage(api_key: str | None = None) -> dict:
    """运行告警研判，返回结构化报告。"""
    key = api_key or DEEPSEEK_KEY
    if not key:
        return {"error": "未设置 API Key。请设置 ANTHROPIC_AUTH_TOKEN 环境变量。"}

    client = OpenAI(api_key=key, base_url="https://api.deepseek.com")

    response = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_prompt(MOCK_DATA)},
        ],
        temperature=0.1,  # 低温度 → 输出更稳定
        max_tokens=2048,
    )

    raw = response.choices[0].message.content.strip()

    # 尝试解析 JSON（处理可能的 markdown 包裹）
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[1]
        if raw.endswith("```"):
            raw = raw[:-3]
        raw = raw.strip()
    if raw.startswith("```json"):
        raw = raw[7:].strip()

    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"error": "JSON 解析失败", "raw_output": raw}


def print_report(report: dict) -> None:
    """格式化打印研判报告。"""
    if "error" in report:
        print(f"\n❌ 错误：{report['error']}")
        if "raw_output" in report:
            print(f"\n原始输出：\n{report['raw_output'][:500]}")
        return

    print("\n" + "=" * 60)
    print("  🔍 安全告警研判报告")
    print("=" * 60)

    print(f"\n  📊 威胁等级：{report.get('threat_level', 'N/A')}")
    print(f"  🎯 真实度　：{report.get('authenticity', 'N/A')}%")
    print(f"  ⚡ 紧急度　：{report.get('urgency', 'N/A')}")
    print(f"  🏷️  置信度　：{report.get('confidence', 'N/A')}")
    print(f"\n  📝 {report.get('summary', 'N/A')}")

    if "reasoning_chain" in report:
        print("\n  ── 研判推理链 ──")
        rc = report["reasoning_chain"]
        labels = {
            "threat_intel": "威胁情报",
            "behavior_analysis": "历史行为",
            "asset_context": "资产上下文",
            "payload_analysis": "载荷分析",
            "comprehensive_judgment": "综合研判",
        }
        for key, label in labels.items():
            if key in rc:
                print(f"\n  【{label}】")
                print(f"  {rc[key]}")

    if "recommendations" in report:
        print("\n  ── 处置建议 ──")
        recs = report["recommendations"]
        if recs.get("immediate"):
            print("\n  🚨 立即：")
            for r in recs["immediate"]:
                print(f"    • {r}")
        if recs.get("short_term"):
            print("\n  ⏰ 24小时内：")
            for r in recs["short_term"]:
                print(f"    • {r}")
        if recs.get("long_term"):
            print("\n  🔒 长期加固：")
            for r in recs["long_term"]:
                print(f"    • {r}")

    print("\n" + "=" * 60 + "\n")


# ── 入口 ──
if __name__ == "__main__":
    print("正在运行安全告警智能研判 Agent (Demo)...")
    print(f"模型: {MODEL} | 数据: Mock")
    report = run_triage()
    print_report(report)
