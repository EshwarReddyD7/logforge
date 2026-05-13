"""Parsers normalize source-specific log lines into a common event dict.

Common fields: ts, source, host, user, image/proc, action, target, raw.
"""
from __future__ import annotations
import json
import re
from typing import Iterable, Iterator, List


def parse_sysmon(records: Iterable[dict]) -> Iterator[dict]:
    for r in records:
        ev = r.get("EventID") or r.get("event_id")
        yield {
            "ts": r.get("UtcTime") or r.get("ts"),
            "source": "sysmon",
            "event_id": ev,
            "host": r.get("Computer"),
            "user": r.get("User"),
            "image": r.get("Image") or r.get("TargetImage"),
            "command_line": r.get("CommandLine"),
            "parent": r.get("ParentImage"),
            "raw": r,
        }


_AUDIT_KV = re.compile(r'(\w+)=("[^"]*"|\S+)')


def parse_auditd(lines: Iterable[str]) -> Iterator[dict]:
    for line in lines:
        d = {k: v.strip('"') for k, v in _AUDIT_KV.findall(line)}
        yield {
            "ts": d.get("time") or d.get("msg", "").strip("()"),
            "source": "auditd",
            "event_id": d.get("type"),
            "host": d.get("node"),
            "user": d.get("uid") or d.get("auid"),
            "image": d.get("exe"),
            "command_line": d.get("proctitle"),
            "raw": d,
        }


def parse_cloudtrail(records: Iterable[dict]) -> Iterator[dict]:
    for r in records:
        yield {
            "ts": r.get("eventTime"),
            "source": "cloudtrail",
            "event_id": r.get("eventName"),
            "host": r.get("recipientAccountId"),
            "user": (r.get("userIdentity") or {}).get("arn"),
            "image": r.get("eventSource"),
            "command_line": json.dumps(r.get("requestParameters") or {})[:500],
            "raw": r,
        }


def load_jsonl(path: str) -> List[dict]:
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]
