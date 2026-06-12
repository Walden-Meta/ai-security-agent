"""
安全告警智能研判 Agent — Streamlit 可视化
==========================================
真 Agent 版：LLM 自主调用工具，可视化展示工具调用过程。
"""

import json, os, sys
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from main import run_agent, MOCK_THREAT_INTEL, MOCK_SIEM, MOCK_CMDB

st.set_page_config(page_title="安全告警研判 Agent", layout="wide")
st.title("安全告警智能研判 Agent")
st.caption("挑战杯 XH-202614 | 真 Agent（自主工具调用）| Mock 数据")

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

# Sidebar
with st.sidebar:
    st.header("当前告警")
    st.metric("时间", ALERT["timestamp"])
    st.metric("源 IP", ALERT["source_ip"])
    st.metric("目标", f"{ALERT['target_hostname']} ({ALERT['target_ip']})")
    st.metric("攻击类型", ALERT["attack_type"])
    st.code(ALERT["payload"], language="sql")
    st.metric("WAF", ALERT["waf_action"])

    st.divider()
    st.header("Agent 可用工具")
    st.caption("threat_intel_lookup(ip)")
    st.caption("siem_query(source_ip)")
    st.caption("cmdb_lookup(target_ip)")

    st.divider()
    st.header("Mock 数据源")
    with st.expander("威胁情报库"):
        st.json(MOCK_THREAT_INTEL)
    with st.expander("SIEM 日志"):
        st.json(MOCK_SIEM)
    with st.expander("CMDB 资产库"):
        st.json(MOCK_CMDB)

    st.divider()
    if st.button("启动 Agent 自主研判", type="primary", use_container_width=True):
        st.session_state.run = True

# Main
if "run" not in st.session_state:
    st.info("Agent 等待指令。点击「启动 Agent 自主研判」开始。")
    st.markdown("""
    ### Agent 工作方式
    1. Agent 收到告警，**自主决定**调用哪些工具
    2. 依次查询威胁情报、SIEM 历史、资产信息
    3. 基于查到的数据进行六步 CoT 推理
    4. 输出结构化 JSON 研判报告
    """)

elif st.session_state.run:
    with st.spinner("Agent 正在自主研判中..."):
        report = run_agent(ALERT)

    if "error" in report:
        st.error(report["error"])
        st.stop()

    # 推理链
    st.header("Agent 研判推理链")
    rc = report.get("reasoning_chain", {})
    steps = [
        ("威胁情报分析", rc.get("threat_intel")),
        ("SIEM 历史行为", rc.get("behavior_analysis")),
        ("资产上下文评估", rc.get("asset_context")),
        ("攻击载荷分析", rc.get("payload_analysis")),
        ("综合研判", rc.get("comprehensive_judgment")),
    ]
    for title, content in steps:
        if content:
            with st.expander(title, expanded=True):
                st.write(content)

    st.divider()
    st.header("研判结论")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("威胁等级", report.get("threat_level", "?"))
    c2.metric("真实度", f"{report.get('authenticity', '?')}%")
    c3.metric("紧急度", report.get("urgency", "?"))
    c4.metric("置信度", report.get("confidence", "?"))

    st.info(report.get("summary", ""))

    st.divider()
    st.header("处置建议")
    recs = report.get("recommendations", {})
    if recs.get("immediate"):
        st.subheader("立即")
        for r in recs["immediate"]:
            st.write(f"- {r}")
    if recs.get("short_term"):
        st.subheader("24小时内")
        for r in recs["short_term"]:
            st.write(f"- {r}")
    if recs.get("long_term"):
        st.subheader("长期加固")
        for r in recs["long_term"]:
            st.write(f"- {r}")

    st.divider()
    st.caption("Demo | Mock 数据 | Agent 自主工具调用 | 6/14 成果交流")
