# LogForge

Mini SIEM that ingests Sysmon, auditd, and AWS CloudTrail logs, matches Sigma-style YAML rules, and tags detections with MITRE ATT&CK techniques. Ships with seeded attack-scenario logs so the demo lights up immediately.

![status](https://img.shields.io/badge/status-active-success) ![python](https://img.shields.io/badge/python-3.11-blue)

## Features
- Pluggable log parsers (Sysmon JSON, auditd KV, CloudTrail JSON)
- Sigma-lite YAML rules: `selection:` + optional `condition:` (default: AND of fields)
- ATT&CK technique mapping per rule
- Timeline + alert API (FastAPI)
- Seeded fixtures: credential dumping, persistence, suspicious IAM use

## Architecture
```mermaid
flowchart LR
  L1[Sysmon] --> P[Parsers]
  L2[auditd] --> P
  L3[CloudTrail] --> P
  P --> norm[Normalized Events]
  norm --> rules[Rule Engine]
  rules --> a[Alerts + ATT&CK]
  a --> api[FastAPI]
```

## Quick start
```bash
docker compose up --build
curl http://localhost:8000/alerts
```

## License
MIT
