import os, json
from fastapi import FastAPI
from .engine import Engine
from .parsers import parse_sysmon, parse_cloudtrail, load_jsonl

app = FastAPI(title="LogForge", version="0.1.0")
engine = Engine.from_files(os.getenv("LF_RULES", "rules/default.yaml"))

# Seed alerts from fixtures
try:
    sysmon = load_jsonl("fixtures/sysmon.jsonl")
    list(engine.feed(parse_sysmon(sysmon)))
    with open("fixtures/cloudtrail.json") as f:
        ct = json.load(f)
    list(engine.feed(parse_cloudtrail(ct)))
except FileNotFoundError:
    pass

@app.get("/health")
def health(): return {"status": "ok", "rules": len(engine.rules)}

@app.get("/alerts")
def alerts(limit: int = 100):
    return {"count": len(engine.alerts), "alerts": engine.alerts[-limit:]}

@app.get("/attack-coverage")
def coverage():
    techs = sorted({a["technique"] for a in engine.alerts if a["technique"]})
    return {"techniques_seen": techs}
