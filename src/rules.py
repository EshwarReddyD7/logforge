"""Sigma-lite rule engine.

Rule YAML format:
  id: 2001
  name: Credential dumping via lsass access
  source: sysmon
  selection:
    event_id: 10
    image: "*lsass.exe"
  technique: T1003.001
  severity: high
"""
from __future__ import annotations
import yaml
import fnmatch
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class Rule:
    id: int
    name: str
    selection: Dict[str, object] = field(default_factory=dict)
    source: str = "any"
    technique: str = ""
    severity: str = "low"

    def matches(self, event: dict) -> bool:
        if self.source != "any" and event.get("source") != self.source:
            return False
        for k, want in self.selection.items():
            got = event.get(k)
            if isinstance(want, list):
                if not any(_match(got, w) for w in want):
                    return False
            else:
                if not _match(got, want):
                    return False
        return True


def _match(got, want) -> bool:
    if got is None:
        return False
    if isinstance(want, str) and ("*" in want or "?" in want):
        return fnmatch.fnmatch(str(got).lower(), want.lower())
    return str(got).lower() == str(want).lower()


def load_rules(path: str) -> List[Rule]:
    with open(path) as f:
        data = yaml.safe_load(f) or []
    return [Rule(**r) for r in data]
