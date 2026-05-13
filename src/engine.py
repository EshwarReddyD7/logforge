"""Engine: feed events, match rules, emit alerts."""
from __future__ import annotations
import time
from typing import Iterable, Iterator, List
from .rules import Rule, load_rules


class Engine:
    def __init__(self, rules: List[Rule]):
        self.rules = rules
        self.alerts: list[dict] = []

    @classmethod
    def from_files(cls, rules_path: str) -> "Engine":
        return cls(load_rules(rules_path))

    def feed(self, events: Iterable[dict]) -> Iterator[dict]:
        for e in events:
            for r in self.rules:
                if r.matches(e):
                    alert = {
                        "ts": e.get("ts") or time.time(),
                        "rule_id": r.id, "name": r.name,
                        "technique": r.technique, "severity": r.severity,
                        "event": e,
                    }
                    self.alerts.append(alert)
                    yield alert
