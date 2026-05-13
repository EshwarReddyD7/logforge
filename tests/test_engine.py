from src.engine import Engine
from src.parsers import parse_sysmon, parse_cloudtrail

RULES = "rules/default.yaml"


def test_lsass_access_fires():
    e = Engine.from_files(RULES)
    events = list(parse_sysmon([{"EventID":10,"UtcTime":"t","Computer":"H","Image":"C:\\Windows\\System32\\lsass.exe","User":"SYSTEM"}]))
    alerts = list(e.feed(events))
    assert any(a["rule_id"] == 2001 for a in alerts)


def test_cloudtrail_createuser_fires():
    e = Engine.from_files(RULES)
    events = list(parse_cloudtrail([{"eventTime":"t","eventName":"CreateUser","eventSource":"iam","userIdentity":{"arn":"x"},"recipientAccountId":"1","requestParameters":{}}]))
    alerts = list(e.feed(events))
    assert any(a["rule_id"] == 2003 for a in alerts)


def test_benign_event_no_alert():
    e = Engine.from_files(RULES)
    events = list(parse_sysmon([{"EventID":1,"UtcTime":"t","Computer":"H","Image":"C:\\benign.exe","User":"alice"}]))
    alerts = list(e.feed(events))
    assert alerts == []
