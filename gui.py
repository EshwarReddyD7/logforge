"""LogForge GUI — upload Sysmon/CloudTrail logs, see ATT&CK alerts.

Run:  streamlit run gui.py
"""
import streamlit as st
import sys, os, json
sys.path.insert(0, os.path.dirname(__file__))
from src.engine import Engine
from src.parsers import parse_sysmon, parse_cloudtrail, load_jsonl

st.set_page_config(page_title="LogForge", page_icon="📋", layout="wide")
st.title("LogForge")
st.caption("Mini SIEM with MITRE ATT&CK correlation")

engine = Engine.from_files("rules/default.yaml")

src_type = st.selectbox("Log source", ["Sysmon (JSONL)", "CloudTrail (JSON)"])
uploaded = st.file_uploader("Upload log file", type=["json", "jsonl"])
if st.button("Use demo logs"):
    sysmon = load_jsonl("fixtures/sysmon.jsonl")
    list(engine.feed(parse_sysmon(sysmon)))
    with open("fixtures/cloudtrail.json") as f:
        ct = json.load(f)
    list(engine.feed(parse_cloudtrail(ct)))
elif uploaded:
    content = uploaded.read().decode()
    if src_type.startswith("Sysmon"):
        events = [json.loads(l) for l in content.splitlines() if l.strip()]
        list(engine.feed(parse_sysmon(events)))
    else:
        list(engine.feed(parse_cloudtrail(json.loads(content))))

if engine.alerts:
    st.subheader(f"{len(engine.alerts)} alert(s)")
    techs = sorted({a["technique"] for a in engine.alerts if a.get("technique")})
    st.write(f"**ATT&CK techniques seen:** {', '.join(techs)}")
    for a in engine.alerts:
        with st.container(border=True):
            st.markdown(f"**{a['name']}** — `{a['severity']}` — ATT&CK `{a['technique']}`")
            st.json(a["event"], expanded=False)
else:
    st.info("Upload a log file or click 'Use demo logs'.")

with st.expander("Loaded rules"):
    st.dataframe([{"id": r.id, "name": r.name, "source": r.source, "technique": r.technique,
                   "severity": r.severity} for r in engine.rules],
                 hide_index=True, use_container_width=True)
