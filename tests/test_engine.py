"""Tests for the whole engine.

    pytest                         (from projects/detection_engine)
    python tests/test_engine.py    (after: pip install -e .)

Each module keeps its own detailed tests in run_tests(); this file runs
them all, then checks the pieces that join them: format detection
across files, and the command line.
"""

import io
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from itertools import permutations
from pathlib import Path

from detection_engine import baselines, correlation, web, windows
from detection_engine.__main__ import main
from detection_engine.correlation import Correlator, find_duplicates
from detection_engine.events import LogEvent
from detection_engine.parsers import CloudTrailParser, detect_parser, parse_iso_time
from detection_engine.rules import Alert, Severity, Timeline


# --- each module's own tests ---------------------------------------------

def test_baselines():
    baselines.run_tests()


def test_correlation():
    correlation.run_tests()


def test_windows():
    windows.run_tests()


def test_web():
    web.run_tests()


# --- the pieces that join them ----------------------------------------------

def test_events_must_have_a_timezone():
    try:
        LogEvent(datetime(2026, 11, 27), "sshd", "login")
    except ValueError:
        pass
    else:
        raise AssertionError("a naive time was accepted")
    assert LogEvent(datetime(2026, 11, 27, tzinfo=timezone.utc), "sshd", "login", "failure").failed


def test_every_format_is_detected():
    ssh = ["Nov 27 10:15:02 web01 sshd[811]: Failed password for root from 198.51.100.7 port 51122 ssh2"]
    cloud = ['{"eventTime": "2026-11-27T10:14:00Z", "eventName": "ConsoleLogin", '
             '"sourceIPAddress": "203.0.113.77", "userIdentity": {"userName": "carol"}, '
             '"responseElements": {"ConsoleLogin": "Failure"}}']
    for lines, name in ((ssh, "syslog-sshd"), (cloud, "cloudtrail"),
                        (windows.rdp_intrusion(), "windows-xml"), (web.shop_attack(), "web-access")):
        assert detect_parser(lines).name == name


def test_iso_times_parse_on_every_supported_python():
    # fromisoformat() before 3.11 rejects "Z" and 7-digit fractions
    utc = timezone.utc
    assert parse_iso_time("2026-11-27T10:14:00Z") == datetime(2026, 11, 27, 10, 14, tzinfo=utc)
    assert parse_iso_time("2026-11-27T02:10:00.1234567Z") == \
        datetime(2026, 11, 27, 2, 10, 0, 123456, tzinfo=utc)
    assert parse_iso_time("2026-11-27T10:14:00+02:00").utcoffset().total_seconds() == 7200
    p = CloudTrailParser()
    events = list(p.parse(['{"eventTime": "2026-11-27T10:14:00Z", "eventName": "ConsoleLogin", '
                           '"responseElements": {"ConsoleLogin": "Failure"}}']))
    assert p.error_count == 0 and events[0].failed


def test_ssh_parser_reads_what_real_servers_write():
    # Both found on the Loghub OpenSSH sample, a real server's log
    from detection_engine.parsers import SyslogSSHParser
    p = SyslogSSHParser(year=2017)
    rep = p.parse_line("Dec 10 07:27:50 LabSZ sshd[24227]: message repeated 5 times: "
                       "[ Failed password for root from 5.36.59.76 port 42393 ssh2]")
    assert rep.failed and rep.src_ip == "5.36.59.76" and rep.detail["count"] == 5
    spaced = p.parse_line("Dec 10 09:12:35 LabSZ sshd[24361]: Failed password for invalid user  0101 "
                          "from 5.188.10.180 port 36279 ssh2")
    assert spaced.user == " 0101" and spaced.src_ip == "5.188.10.180"
    framed = p.parse_line("Dec 10 09:12:36 LabSZ sshd[1]: Failed password for x from 6.6.6.6 port 1 "
                          "from 10.0.0.1 port 2 ssh2")
    assert framed.src_ip == "10.0.0.1"                    # the LAST from/port: no framing
    new = p.parse_line("Nov 27 10:00:01 web01 sshd-session[3000]: Failed password for root "
                       "from 203.0.113.10 port 41000 ssh2")
    assert new is not None and new.failed                 # OpenSSH 9.8+ program name


def test_repeated_lines_count_as_several_attempts():
    from detection_engine.parsers import SyslogSSHParser
    from detection_engine.rules import BruteForceRule, DetectionEngine
    line = ("Dec 10 07:27:50 LabSZ sshd[24227]: message repeated 5 times: "
            "[ Failed password for root from 5.36.59.76 port 42393 ssh2]")
    events = Timeline(SyslogSSHParser(year=2017).parse([line]))
    alerts = DetectionEngine([BruteForceRule()]).run(events)
    assert len(alerts) == 1 and alerts[0].summary.startswith("5 failed logins")


def test_attackers_guessing_the_same_username_are_not_one_incident():
    from detection_engine.correlation import Correlator
    from detection_engine.parsers import SyslogSSHParser
    from detection_engine.rules import BruteForceRule, DetectionEngine
    lines = [f"Dec 10 07:0{i}:0{s} LabSZ sshd[1]: Failed password for root from 10.0.0.{i} port {s} ssh2"
             for i in (1, 2) for s in range(5)]
    alerts = DetectionEngine([BruteForceRule()]).run(Timeline(SyslogSSHParser(year=2017).parse(lines)))
    incidents = Correlator().correlate(alerts)
    assert len(alerts) == 2 and len(incidents) == 2       # both guessed "root": still strangers


def test_logins_without_an_ip_dont_break_the_new_ip_rule():
    # Found on real Windows logs: console and service logons have no IP
    from detection_engine.rules import NewSourceIPRule
    rule = NewSourceIPRule()
    t = datetime(2026, 11, 27, tzinfo=timezone.utc)
    for ip in (None, "192.0.2.1", None):
        assert rule.process(LogEvent(t, "windows", "login", "success", user="alice", src_ip=ip)) == []
    alert = rule.process(LogEvent(t, "windows", "login", "success", user="alice", src_ip="192.0.2.2"))
    assert len(alert) == 1 and "known: 192.0.2.1" in alert[0].summary


EVTX_STYLE = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"></Provider>
<EventID Qualifiers="">4688</EventID>
<TimeCreated SystemTime="2019-03-19 23:35:07.524200+00:00"></TimeCreated>
<Computer>PC01.example.corp</Computer>
</System>
<EventData><Data Name="SubjectUserName">user01</Data>
<Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
<Data Name="CommandLine">cmd /c echo one
echo two</Data>
</EventData>
</Event>"""


def test_evtx_records_become_one_line_events():
    from detection_engine.evtx import Converter, one_line
    from detection_engine.windows import WindowsEventParser
    line = one_line(EVTX_STYLE)                        # python-evtx's layout and time format
    assert "\n" not in line and line.startswith("<Event")
    assert 'SystemTime="2019-03-19T23:35:07.524200Z"' in line
    event = WindowsEventParser().parse_line(line)
    assert event.detail["command_line"] == "cmd /c echo one\necho two"   # a newline INSIDE a value survives
    assert event.time == datetime(2019, 3, 19, 23, 35, 7, 524200, tzinfo=timezone.utc)
    converter = Converter()
    lines = list(converter.lines([EVTX_STYLE, "<Event><broken", EVTX_STYLE]))
    assert len(lines) == 2 and converter.skipped == 1 and "record 2" in converter.errors[0]


def test_evtx_without_python_evtx_says_how_to_install_it():
    import builtins
    from detection_engine import evtx
    real_import = builtins.__import__

    def no_evtx(name, *args, **kwargs):
        if name.startswith("Evtx"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    builtins.__import__ = no_evtx
    try:
        list(evtx.records("anything.evtx"))
    except evtx.MissingDependency as err:
        assert "pip install" in str(err)
    else:
        raise AssertionError("no error without python-evtx")
    finally:
        builtins.__import__ = real_import


# --- duplicates: one event caught by a Python rule and a Sigma rule -----------

def make_alert(rule, severity, seconds=0, event=None, **who):
    when = datetime(2026, 11, 27, 14, 0, seconds, tzinfo=timezone.utc)
    event = event or LogEvent(when, "web", "http_request", **(who or {"src_ip": "203.0.113.66"}))
    return Alert(when, rule, severity, f"{rule} fired", [event])


SIGMA_WEB, SIGMA_TWO = "sigma:test_web", "sigma:test_two"


@contextmanager
def sigma_labels():
    correlation.ATTACK[SIGMA_WEB] = ("T1190", "Initial Access", "Test")
    correlation.ATTACK[SIGMA_TWO] = ("T1027", "Stealth", "Test")
    correlation.MORE_TECHNIQUES[SIGMA_TWO] = ("T1190",)
    correlation.ATTACK["sigma:test_none"] = ("-", "Unknown", "Test")
    try:
        yield
    finally:
        for name in (SIGMA_WEB, SIGMA_TWO, "sigma:test_none"):
            correlation.ATTACK.pop(name)
        correlation.MORE_TECHNIQUES.pop(SIGMA_TWO)


def test_a_python_and_a_sigma_alert_for_one_event_score_once():
    with sigma_labels():
        low, medium = make_alert("web-attack", Severity.LOW), make_alert(SIGMA_WEB, Severity.MEDIUM)
        for alerts in ([low, medium], [medium, low]):
            incident, = Correlator().correlate(alerts)
            assert incident.score == 25 and incident.duplicates == [low]     # the more severe one counts
            assert len(incident.alerts) == 2 and "web-attack fired (duplicate: not scored)" in incident.report()
            both, = Correlator(dedup=False).correlate(alerts)
            assert both.score == 35 and not both.duplicates and "duplicate" not in both.report()
        tie = [make_alert(SIGMA_WEB, Severity.HIGH), make_alert("web-attack", Severity.HIGH)]
        assert [a.rule for a in find_duplicates(tie)] == [SIGMA_WEB]
        assert find_duplicates([make_alert("web-attack", Severity.LOW), make_alert(SIGMA_TWO, Severity.LOW)])


def test_alerts_that_only_look_alike_are_all_scored():
    H = Severity.HIGH
    with sigma_labels():
        web_attack = make_alert("web-attack", H)
        for other in (make_alert(SIGMA_WEB, H, seconds=1),                   # another time
                      make_alert(SIGMA_WEB, H, src_ip="203.0.113.67"),       # another IP
                      make_alert(SIGMA_WEB, H, user="203.0.113.66"),         # a user, not an IP
                      make_alert("sigma:test_none", H),                      # no technique
                      make_alert("scanner-agent", H),                        # another technique
                      make_alert("web-attack", H)):                          # both Python
            assert find_duplicates([web_attack, other]) == []
        assert find_duplicates([make_alert(SIGMA_WEB, H), make_alert(SIGMA_TWO, H)]) == []   # both Sigma
        assert find_duplicates([Alert(web_attack.time, r, H, "x") for r in ("web-attack", SIGMA_WEB)]) == []


def test_duplicates_are_found_by_user_or_host_when_there_is_no_ip():
    with sigma_labels():
        for who in ({"user": "alice"}, {"host": "WS17"}):
            pair = [make_alert("web-attack", Severity.LOW, **who), make_alert(SIGMA_WEB, Severity.LOW, **who)]
            assert len(find_duplicates(pair)) == 1


def test_two_attacks_in_the_same_second_both_count():
    # Web logs only have whole seconds, so all three share one key
    with sigma_labels():
        t = datetime(2026, 11, 27, 14, 0, tzinfo=timezone.utc)
        first, second = (LogEvent(t, "web", "http_request", src_ip="203.0.113.66") for _ in range(2))
        injection = make_alert("web-attack", Severity.HIGH, event=first)
        traversal = make_alert("web-attack", Severity.LOW, event=second)
        same_line = make_alert(SIGMA_WEB, Severity.HIGH, event=second)
        for order in permutations([injection, traversal, same_line]):
            duplicate, = find_duplicates(order)
            assert duplicate is traversal                                     # paired by log line first


def test_a_duplicate_still_counts_for_sequences():
    with sigma_labels():
        incident, = Correlator().correlate([make_alert("scanner-agent", Severity.LOW),
                                            make_alert("web-attack", Severity.LOW, seconds=5),
                                            make_alert(SIGMA_WEB, Severity.MEDIUM, seconds=5)])
        assert [a.rule for a in incident.duplicates] == ["web-attack"]
        assert incident.sequences == ["web recon then attack"] and incident.score == 10 + 25 + 15


def test_stopping_the_audit_log_is_scored_under_the_tactic_it_is_shown_as():
    t = datetime(2026, 11, 27, tzinfo=timezone.utc)
    alerts = [Alert(t, "cloud-sensitive-action", s, a, [LogEvent(t, "cloudtrail", a, "success", user="carol")])
              for a, s in (("CreateAccessKey", Severity.MEDIUM), ("StopLogging", Severity.HIGH))]
    incident, = Correlator().correlate(alerts)
    assert incident.tactics == ["Persistence", "Defense Impairment"]
    assert incident.score == 25 + 25 + 15                 # HIGH halved as a repeat, and two tactics


def write(lines):
    path = Path(tempfile.mkdtemp()) / "log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_command_line_finds_the_web_attack():
    out = io.StringIO()
    code = main([str(write(web.shop_attack())), "--trust-proxy", web.LOAD_BALANCER], out=out)
    text = out.getvalue()
    assert code == 1                                   # a CRITICAL incident
    assert "web-access, 52 lines, 52 events, 0 unreadable" in text
    assert "ip:198.51.100.99" in text and "web recon then attack" in text
    assert "ip:10.0.0.2" not in text                    # the load balancer isn't blamed


def test_command_line_joins_files_and_reports_errors():
    out = io.StringIO()
    code = main([str(write(web.shop_attack())), str(write(windows.rdp_intrusion()))], out=out)
    assert code == 1 and "windows-xml" in out.getvalue() and "web-access" in out.getvalue()
    quiet = write(['192.0.2.5 - - [27/Nov/2026:14:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"'])
    assert main([str(quiet)], out=io.StringIO()) == 0
    assert main([str(quiet.with_name("missing.log"))], out=io.StringIO()) == 2
    assert main([str(write(["no format knows this line"]))], out=io.StringIO()) == 2


if __name__ == "__main__":
    tests = [value for name, value in sorted(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
        print(f"ok  {test.__name__}")
    print(f"\nAll {len(tests)} tests passed!")
