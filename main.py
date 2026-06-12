"""
安全告警智能研判 Agent  真 Agent 版
========================================
LLM 自主调用工具（威胁情报 / SIEM / CMDB），不再人工灌数据。
数据仍为 mock，但「谁在查」从人类变成了 LLM这就是 Agent 与 Prompt 工程的分界线。
"""

import json
import os
from openai import OpenAI

DEEPSEEK_KEY = os.environ.get("ANTHROPIC_AUTH_TOKEN", "")
DEEPSEEK_BASE = "https://api.deepseek.com"
MODEL = "deepseek-v4-pro"

client = OpenAI(api_key=DEEPSEEK_KEY, base_url=DEEPSEEK_BASE)

# 
# 工具层  Mock 实现，签名与真实 API 一致
# 

MOCK_THREAT_INTEL = {
    "185.220.101.34": {
        "ip": "185.220.101.34",
        "reputation": "恶意",
        "is_tor_exit": True,
        "recent_activity": ["端口扫描（06-03）", "SQL注入探测（06-03）", "暴力破解尝试（06-02）"],
        "associated_groups": ["疑似 sqlmap 自动扫描工具"],
        "geo_location": "Tor 出口节点  无法确定真实位置",
        "first_seen": "2026-06-02",
        "confidence": "高（三个情报源一致）",
    },
}

MOCK_SIEM = {
    "185.220.101.34": {
        "source_ip": "185.220.101.34",
        "time_window": "过去 1 小时",
        "total_events": 47,
        "targets_scanned": ["10.0.1.50", "10.0.1.23", "10.0.1.87"],
        "attack_types_used": ["SQL Injection (32次)", "Directory Traversal (15次)"],
        "pattern": "批量探测  间隔均匀（~75s），符合自动化扫描器特征",
        "payloads_sample": ["' OR 1=1 --", "' UNION SELECT NULL--", "../../../etc/passwd"],
        "escalation_observed": False,
    },
}

MOCK_CMDB = {
    "10.0.1.50": {
        "ip": "10.0.1.50",
        "hostname": "OA-SERVER-01",
        "role": "内部办公自动化服务器",
        "department": "行政与人力资源",
        "sensitivity": "中等",
        "services": ["Nginx/8080（公网）", "MySQL/3306（仅内网）"],
        "has_external_exposure": True,
        "last_vulnerability_scan": "2026-05-15",
        "known_vulnerabilities": ["CVE-2025-XXXX（低危，已打补丁）"],
        "data_classification": "内部",
        "impact_if_compromised": "中等OA服务中断影响内部流程，但无核心财务/客户数据",
    },
}


def threat_intel_lookup(ip: str) -> dict:
    """查询 IP 的威胁情报。返回信誉、近期活动、关联组织等。"""
    if ip in MOCK_THREAT_INTEL:
        return MOCK_THREAT_INTEL[ip]
    return {"ip": ip, "reputation": "未知", "note": "未找到威胁情报记录"}


def siem_query(source_ip: str) -> dict:
    """查询 SIEM 中指定源 IP 的历史安全事件。"""
    if source_ip in MOCK_SIEM:
        return MOCK_SIEM[source_ip]
    return {"source_ip": source_ip, "total_events": 0, "note": "该 IP 无历史安全事件"}


def cmdb_lookup(target_ip: str) -> dict:
    """查询 CMDB 中目标资产的属性、敏感度、已知漏洞。"""
    if target_ip in MOCK_CMDB:
        return MOCK_CMDB[target_ip]
    return {"ip": target_ip, "hostname": "未知", "note": "CMDB 中无此资产记录"}


#  工具注册（OpenAI Function Calling 格式） 
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "threat_intel_lookup",
            "description": "查询 IP 威胁情报：信誉、是否 Tor 出口节点、近期恶意活动、关联组织。调用时机：拿到告警源 IP 后第一步就查。",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string", "description": "要查询的 IP 地址"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "siem_query",
            "description": "查询 SIEM 中指定源 IP 的历史安全事件，包括攻击次数、目标列表、攻击类型分布、是否升级。调用时机：知道源 IP 后查询其近期行为。",
            "parameters": {
                "type": "object",
                "properties": {"source_ip": {"type": "string", "description": "源 IP 地址"}},
                "required": ["source_ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "cmdb_lookup",
            "description": "查询 CMDB 中目标 IP 的资产信息：服务器角色、敏感度、对外暴露面、已知漏洞、受攻击后的业务影响。调用时机：确定目标 IP 后评估其风险。",
            "parameters": {
                "type": "object",
                "properties": {"target_ip": {"type": "string", "description": "目标 IP 地址"}},
                "required": ["target_ip"],
            },
        },
    },
]

TOOL_MAP = {
    "threat_intel_lookup": threat_intel_lookup,
    "siem_query": siem_query,
    "cmdb_lookup": cmdb_lookup,
}

# 
# System Prompt
# 

SYSTEM_PROMPT = """你是一名资深 SOC 安全分析师 AI Agent。

## 核心原则
你不是被动阅读数据的 LLM你有工具可以主动查询。遇到告警，先查再判，不要猜。

## 可用工具
- threat_intel_lookup(ip)  IP 威胁情报
- siem_query(source_ip)  SIEM 历史安全事件
- cmdb_lookup(target_ip)  目标资产属性与风险

## 研判流程
 解析告警  提取源 IP 和目标 IP
 调用 threat_intel_lookup(源IP)  判断是否为已知恶意 IP
 调用 siem_query(源IP)  判断攻击模式与规模
 调用 cmdb_lookup(目标IP)  评估资产风险
 综合分析载荷  综合研判
 输出研判报告 JSON

## 最终输出规则  必须严格遵守
全部查询完成后，你的最后一条消息必须是纯 JSON，不含任何 markdown、代码块标记或额外解释文字。格式如下：
{"threat_level":"高/中/低","authenticity":0-100,"urgency":"高/中/低","summary":"一句话结论","reasoning_chain":{"threat_intel":"...","behavior_analysis":"...","asset_context":"...","payload_analysis":"...","comprehensive_judgment":"..."},"recommendations":{"immediate":[],"short_term":[],"long_term":[]},"confidence":"高/中/低"}"""


# 
# Agent 主循环  真正的 Agent Loop
# 

def run_agent(alert: dict) -> dict:
    """Agent 主循环：LLM 决定调用什么工具  执行  拿到结果  再决定  直到输出结论。"""

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"""收到一条安全告警，请立即研判：

| 字段 | 值 |
|------|-----|
| 告警 ID | {alert['id']} |
| 时间 | {alert['timestamp']} |
| 源 IP | {alert['source_ip']} |
| 目标 IP | {alert['target_ip']}（{alert['target_hostname']}）|
| 攻击类型 | {alert['attack_type']} |
| Payload | `{alert['payload']}` |
| 来源设备 | {alert['source_device']} |
| WAF 动作 | {alert['waf_action']} |

源 IP、目标 IP、攻击载荷都告诉你了。先去查情报和日志，再做研判。"""},
    ]

    final_report = None
    max_turns = 8  # 安全上限，防止无限循环

    had_tool_calls = False

    for turn in range(max_turns):
        # 已经调过工具？下一轮强制输出 JSON，不再给工具
        tc_setting = "none" if had_tool_calls else "auto"

        response = client.chat.completions.create(
            model=MODEL,
            messages=messages,
            tools=TOOLS,
            tool_choice=tc_setting,
            temperature=0.1,
            max_tokens=2048,
        )
        choice = response.choices[0]
        msg = choice.message

        # LLM 想调工具？ 执行  结果注入对话  继续循环
        if msg.tool_calls:
            had_tool_calls = True
            # 把 LLM 的工具调用请求加入历史
            messages.append({
                "role": "assistant",
                "content": msg.content or "",
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                    for tc in msg.tool_calls
                ],
            })

            for tc in msg.tool_calls:
                func_name = tc.function.name
                args = json.loads(tc.function.arguments)
                print(f"  [Agent] 调用工具: {func_name}({args})")

                result = TOOL_MAP[func_name](**args)

                # 工具结果注入对话
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(result, ensure_ascii=False, indent=2),
                })
                print(f"  [Agent] {func_name} 返回: {json.dumps(result, ensure_ascii=False)[:120]}...")

            continue  # 回到循环顶部，让 LLM 基于工具结果继续推理

        # 没有工具调用（或 tool_choice="none"） LLM 给最终结论
        raw = msg.content.strip()

        # 如果还包含 markdown，补一发简短的 JSON 请求
        if raw and not raw.startswith("{"):
            messages.append({"role": "assistant", "content": raw})
            messages.append({"role": "user", "content": "请把以上分析提炼为一个 JSON 对象。只输出 JSON，不要任何其他文字，不要 markdown 代码块。"})
            response = client.chat.completions.create(
                model=MODEL, messages=messages,
                temperature=0.1, max_tokens=2048,
            )
            raw = response.choices[0].message.content.strip()
        if raw.startswith("```"):
            raw = raw.split("\n", 1)[1]
            if raw.endswith("```"):
                raw = raw[:-3]
        if raw.startswith("```json"):
            raw = raw[7:]
        raw = raw.strip()

        try:
            final_report = json.loads(raw)
        except json.JSONDecodeError:
            final_report = {"error": "JSON 解析失败", "raw_output": raw}
        break

    if final_report is None:
        final_report = {"error": "Agent 达到最大轮次但未输出 JSON 结论"}

    return final_report


# 
# 输出
# 

def print_report(report: dict) -> None:
    """格式化打印。"""
    if "error" in report:
        print(f"\n {report['error']}")
        if "raw_output" in report:
            print(report["raw_output"][:500])
        return

    print("\n" + "=" * 60)
    print("   安全告警研判报告（Agent 自主研判）")
    print("=" * 60)

    print(f"\n   威胁等级：{report.get('threat_level', '?')}")
    print(f"   真实度　：{report.get('authenticity', '?')}%")
    print(f"   紧急度　：{report.get('urgency', '?')}")
    print(f"    置信度　：{report.get('confidence', '?')}")
    print(f"\n   {report.get('summary', '?')}")

    if "reasoning_chain" in report:
        print("\n   推理链 ")
        labels = {
            "threat_intel": "威胁情报", "behavior_analysis": "历史行为",
            "asset_context": "资产上下文", "payload_analysis": "载荷分析",
            "comprehensive_judgment": "综合研判",
        }
        for k, v in labels.items():
            if k in report["reasoning_chain"]:
                print(f"\n  【{v}】\n  {report['reasoning_chain'][k]}")

    if "recommendations" in report:
        print("\n   处置建议 ")
        for section, emoji in [("immediate", " 立即"), ("short_term", " 24h内"), ("long_term", " 长期")]:
            items = report["recommendations"].get(section, [])
            if items:
                print(f"\n  {emoji}：")
                for r in items:
                    print(f"     {r}")

    print("\n" + "=" * 60 + "\n")


# 
if __name__ == "__main__":
    ALERT = {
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
    }

    print(f"正在运行安全告警智能研判 Agent...")
    print(f"模型: {MODEL} | 模式: Agent Loop（自主工具调用）\n")
    report = run_agent(ALERT)
    print_report(report)
