"""Tests for Sigma rules (sigma_rules.py) and the replay check (eval/replay.py).

Needs pySigma: pip install -e ".[sigma]". Without it these tests are skipped.
"""

import builtins
import importlib
import io
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from detection_engine import correlation
from detection_engine.__main__ import main
from detection_engine.events import LogEvent
from detection_engine.evtx import MissingDependency
from detection_engine.rules import DetectionEngine, Severity
from detection_engine.windows import windows_rules

ROOT = Path(__file__).resolve().parents[1]
RULES, CASES = ROOT / "rules" / "sigma", ROOT / "tests" / "replay"
T = datetime(2026, 11, 27, tzinfo=timezone.utc)

pytest.importorskip("sigma")
from detection_engine.sigma_rules import SigmaRuleError, load_rules, parse_rule  # noqa: E402
from eval import replay  # noqa: E402


# --- the shipped rules ---------------------------------------------------------

@pytest.fixture(scope="module")
def replayed():
    return replay.replay(RULES, CASES)


@pytest.mark.parametrize("name", sorted(p.stem for p in RULES.rglob("*.yml")))
def test_rule_catches_its_attack_and_ignores_the_benign_log(replayed, name):
    case = next(c for c in replayed.cases if c.rule.name == f"sigma:{name}")
    assert case.attack_hits == case.attack_events > 0
    assert case.benign_events > 0 and not case.false_alarms


def test_replay_passes_as_a_whole(replayed):
    assert replayed.problems == []
    assert "0.0%" in replay.report(replayed)


# --- the replay check must be able to FAIL -----------------------------------------

@pytest.fixture
def copy(tmp_path):
    shutil.copytree(RULES, tmp_path / "rules")
    shutil.copytree(CASES, tmp_path / "cases")
    return tmp_path


def problems(copy):
    result = replay.replay(copy / "rules", copy / "cases")
    code = replay.main(["--rules", str(copy / "rules"), "--cases", str(copy / "cases")], out=io.StringIO())
    assert code == (1 if result.problems else 0)
    return " ".join(result.problems), result


WHOAMI = "proc_creation_win_whoami_priv_discovery"


def edit_rule(copy, old, new):
    path = copy / "rules" / "windows" / f"{WHOAMI}.yml"
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_replay_fails_when_a_rule_stops_matching(copy):
    edit_rule(copy, "' /priv'", "' /prvi'")
    text, _ = problems(copy)
    assert "fired on 1 of the 2 events" in text


def test_replay_fails_when_a_rule_is_too_broad(copy):
    edit_rule(copy, "condition: all of selection_*", "condition: 1 of selection_*")
    text, result = problems(copy)
    assert "false positive" in text and result.benign_alerted > 0
    assert "0.0%" not in replay.report(result) and "FAILED" in replay.report(result)


def test_replay_fails_without_matching_logs(copy):
    shutil.move(copy / "cases" / WHOAMI, copy / "cases" / "renamed")
    text, _ = problems(copy)
    assert "no folder of replay logs" in text and "`renamed` has replay logs but no rule" in text


def test_replay_fails_on_empty_or_unread_lines(copy):
    log = copy / "cases" / WHOAMI / "benign.xml"
    whole = log.read_text(encoding="utf-8")
    log.write_text("", encoding="utf-8")
    assert "no lines to look at" in problems(copy)[0]
    log.write_text(whole + whole.splitlines()[0].replace("4688", "9999") + "\n", encoding="utf-8")
    assert "lines became events" in problems(copy)[0]


def test_replay_writes_the_github_summary(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    out = io.StringIO()
    assert replay.main([], out=out) == 0
    text = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert text in out.getvalue()
    assert "Rules loaded" in text and "tactics covered" in text and "False-positive rate" in text


# --- how each kind of value is compared -----------------------------------------------

LOGSOURCES = {"process": "{product: windows, category: process_creation}",
              "security": "{product: windows, service: security}",
              "system": "{product: windows, service: system}",
              "aws": "{product: aws, service: cloudtrail}", "web": "{category: webserver}"}


def rule(detection, logsource="aws", condition="sel", extra=""):
    return parse_rule(f"title: Test\nstatus: test\nlogsource: {LOGSOURCES[logsource]}\n{extra}\n"
                      f"detection:\n  sel:\n{detection}\n  condition: {condition}\n")


def aws(**record):
    return LogEvent(T, "cloudtrail", record.get("eventName", "x"), user="carol", src_ip="203.0.113.7",
                    detail={"event": record.get("eventName"), "record": record}, raw=json.dumps(record))


@pytest.mark.parametrize("detection, hit, miss", [
    ("    errorCode: accessdenied", {"errorCode": "AccessDenied"}, {"errorCode": "AccessDenied2"}),
    ("    errorCode: Access*", {"errorCode": "AccessDenied"}, {"errorCode": "NoAccess"}),
    ("    errorCode: 'A?'", {"errorCode": "AB"}, {"errorCode": "ABC"}),
    ("    errorCode: 'a.b'", {"errorCode": "a.b"}, {"errorCode": "axb"}),          # "." isn't a wildcard
    ("    errorCode|cased: Abc", {"errorCode": "Abc"}, {"errorCode": "abc"}),
    ("    errorCode|re: '^A.+d$'", {"errorCode": "Abcd"}, {"errorCode": "xAbcd"}),
    ("    errorCode|re|i: '^a'", {"errorCode": "Abc"}, {"errorCode": "bA"}),
    ("    errorCode|contains|all: [one, two]", {"errorCode": "two one"}, {"errorCode": "one"}),
    ("    errorCode|contains|windash: ' -c '", {"errorCode": "x /c y"}, {"errorCode": "x c y"}),
    ("    errorCode: null", {}, {"errorCode": "x"}),
    ("    errorCode: ''", {"errorCode": ""}, {}),                                  # empty isn't missing
    ("    errorCode|exists: true", {"errorCode": "x"}, {}),
    ("    errorCode|exists: false", {}, {"errorCode": "x"}),
    ("    requestParameters.n: 5", {"requestParameters": {"n": 5}}, {"requestParameters": {"n": 50}}),
    ("    requestParameters.n: 5", {"requestParameters": {"n": "5"}}, {}),
    ("    requestParameters.n|gte: 5", {"requestParameters": {"n": 5}}, {"requestParameters": {"n": 4}}),
    ("    readOnly: true", {"readOnly": True}, {"readOnly": False}),
    ("    requestParameters.ip|cidr: 10.0.0.0/8", {"requestParameters": {"ip": "10.1.2.3"}},
     {"requestParameters": {"ip": "ec2.amazonaws.com"}}),
    ("    requestParameters.items.name: b", {"requestParameters": {"items": [{"name": "a"}, {"name": "b"}]}},
     {"requestParameters": {"items": [{"name": "a"}]}}),
    ("    userIdentity.arn|fieldref: requestParameters.userName",
     {"userIdentity": {"arn": "Dave"}, "requestParameters": {"userName": "dave"}},
     {"userIdentity": {"arn": "erin"}, "requestParameters": {"userName": "dave"}}),
])
def test_values(detection, hit, miss):
    r = rule(detection)
    assert r.matches(aws(**hit)) and not r.matches(aws(**miss))


def test_not_and_missing_fields():
    r = rule("    eventName: A\n  other:\n    errorCode: x", condition="sel and not other")
    assert r.matches(aws(eventName="A")) and r.matches(aws(eventName="A", errorCode="y"))
    assert not r.matches(aws(eventName="A", errorCode="x")) and not r.matches(aws(eventName="B"))


def test_a_rule_only_sees_its_own_log_source():
    r = rule("    errorCode: null")                    # true of any event without an errorCode
    assert r.matches(aws())
    assert not r.matches(LogEvent(T, "web", "http_request", detail={"path": "/"}))


def test_a_web_query_matches_decoded_and_as_sent():
    r = rule("    cs-uri-query|contains: ['../etc', '%2e%2e']", "web")
    event = lambda q, raw: LogEvent(T, "web", "http_request", detail={"query": q, "raw_query": raw})
    assert r.matches(event("f=../etc", "f=..%2fetc")) and r.matches(event("f=..", "f=%2e%2e"))
    assert not r.matches(event("f=a", "f=a"))


# --- rules that could never match are refused --------------------------------------------

@pytest.mark.parametrize("text, reason", [
    (lambda: rule("    LogonType: 10", "security"), "'LogonType' isn't one this engine keeps"),
    (lambda: rule("    CommandLin: x", "process"), "'CommandLin' isn't one"),
    (lambda: rule("    CommandLine|fieldref: Nope", "process"), "'Nope' isn't one"),
    (lambda: rule("    EventID: 4698", "security"), "doesn't read event ID 4698"),
    (lambda: rule("    EventID: 4688", "system"), "doesn't read event ID 4688"),
    (lambda: rule("    CommandLine|expand: '%admins%'", "process"), "placeholder %admins%"),
    (lambda: parse_rule("title: T\nlogsource: {product: windows, category: registry_set}\n"
                        "detection: {sel: {TargetObject: x}, condition: sel}"), "no parser for its log source"),
    (lambda: parse_rule("title: T\nlogsource: {product: windows}\n"
                        "detection: {sel: {EventID: 1}, condition: sel}"), "no parser for its log source"),
    (lambda: rule("    errorCode: x", condition="nope"), "not a valid Sigma rule"),
    (lambda: parse_rule("title: [unclosed"), "not valid YAML"),
    (lambda: parse_rule("title: C\ncorrelation: {type: event_count, rules: [a], group-by: [x], "
                        "timespan: 5m, condition: {gte: 5}}"), "sigma:rule"),
])
def test_unusable_rules_are_refused_with_a_reason(text, reason):
    with pytest.raises(SigmaRuleError) as err:
        text()
    assert reason in str(err.value)


def test_an_event_id_the_rule_excludes_or_only_offers_is_fine():
    rule("    EventID: [517, 1102]", "security")       # one of the two is read
    rule("    EventID: 1102\n  f:\n    EventID: 4698", "security", condition="sel and not f")


def test_every_bad_rule_is_listed_at_once(tmp_path):
    for name in ("a", "b"):
        (tmp_path / f"{name}.yml").write_text("title: x\n", encoding="utf-8")
    with pytest.raises(SigmaRuleError) as err:
        load_rules([tmp_path])
    assert "2 Sigma rule(s)" in str(err.value) and "sigma:a" in str(err.value) and "sigma:b" in str(err.value)
    (tmp_path / "empty").mkdir()
    with pytest.raises(SigmaRuleError, match="no .yml rules"):
        load_rules([tmp_path / "empty"])


# --- alerts, incidents and the command line -------------------------------------------------

def test_alert_has_level_author_and_attack_labels():
    r = rule("    eventName: A", extra="author: Someone\nlevel: critical\n"
             "tags: [attack.command-and-control, attack.t1105, attack.s0029, car.2013-05-009]")
    alert, = r.process(aws(eventName="A"))
    assert alert.severity is Severity.CRITICAL and "Sigma rule by Someone" in alert.summary
    assert (r.tactics, r.techniques) == (["Command and Control"], ["T1105"])


def test_command_line_runs_sigma_rules_next_to_python_rules():
    log = str(CASES / "proc_creation_win_certutil_download" / "attack.xml")
    assert main([log], out=io.StringIO()) == 0         # no Python rule knows certutil
    out = io.StringIO()
    main([log, "--sigma", str(RULES)], out=out)
    text = out.getvalue()
    assert "11 Sigma rules loaded" in text and "Suspicious Download Via Certutil.EXE" in text
    assert "T1027, T1105" in text                      # all of the rule's techniques
    assert main([log, "--sigma", str(ROOT / "missing.yml")], out=io.StringIO()) == 2


def test_sigma_and_python_alerts_become_one_incident():
    rules = load_rules([RULES]) + windows_rules()
    lines = [LogEvent(T, "windows", "process_created", "success", user="alice", detail={"command_line": c, "process": p})
             for c, p in (("whoami /priv", r"C:\Windows\System32\whoami.exe"),
                          ("powershell -enc dwBoAG8AYQBtAGkA", r"C:\x\powershell.exe"))]
    incident, = correlation.Correlator().correlate(DetectionEngine(rules).run(lines))
    assert {a.rule for a in incident.alerts} == {f"sigma:{WHOAMI}", "encoded-powershell"}


@pytest.mark.parametrize("name, score, without, duplicates", [
    ("aws_cloudtrail_disable_logging", 75, 112, 2),
    ("web_path_traversal_exploitation_attempt", 48, 52, 1),
])
def test_command_line_scores_an_event_caught_twice_once(name, score, without, duplicates):
    log = str(next((CASES / name).glob("attack.*")))

    def run(*options):
        out = io.StringIO()
        main([log, "--sigma", str(RULES), *options], out=out)
        return out.getvalue()

    text = run()
    assert f"score {score} " in text and f"4 alerts ({duplicates} duplicate" in text
    assert text.count("(duplicate: not scored)") == duplicates
    text = run("--no-dedup")
    assert f"score {without} " in text and "duplicate" not in text


def test_without_pysigma_the_message_says_how_to_install_it(monkeypatch):
    real = builtins.__import__

    def no_sigma(name, *args, **kwargs):
        if name.split(".")[0] == "sigma":
            raise ModuleNotFoundError(name, name=name)
        return real(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "detection_engine.sigma_rules")
    monkeypatch.setattr(builtins, "__import__", no_sigma)
    with pytest.raises(MissingDependency, match="pip install"):
        importlib.import_module("detection_engine.sigma_rules")
    log = str(CASES / WHOAMI / "attack.xml")
    assert main([log], out=io.StringIO()) == 0         # the rest works without it
    assert main([log, "--sigma", str(RULES)], out=io.StringIO()) == 2
