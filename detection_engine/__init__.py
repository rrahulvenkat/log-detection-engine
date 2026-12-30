"""A small detection engine: parse logs into one event format, run
independent rules over them, and correlate the alerts into incidents.

    events.py       LogEvent, the one format everything shares
    parsers.py      LogParser and the syslog (sshd) and CloudTrail parsers
    rules.py        Rule, Alert, Severity, Timeline, DetectionEngine, core rules
    stats.py        robust statistics for baselines
    baselines.py    rules that learn what's normal (login volume, unusual hours)
    correlation.py  linking alerts into incidents, with MITRE ATT&CK labels
    windows.py      Windows event XML: parser and rules
    web.py          web server access logs: parser and rules
    agent.py        AI agents' tool calls (AgentGuard's audit log): parser and rules
    sigma_rules.py  community Sigma rules, run like any other rule (needs pySigma)
    __main__.py     the command line: python -m detection_engine LOG ...

A parser is registered when its module is imported, so detect_parser()
knows the Windows, web and agent formats only after importing
detection_engine.windows, .web and .agent (the command line imports them all).
The package itself imports only the core, so each module can also be run
on its own to see its demo: python -m detection_engine.web
"""

from .events import LogEvent
from .parsers import LogParser, detect_parser
from .rules import Alert, DetectionEngine, Rule, Severity, Timeline

__all__ = ["Alert", "DetectionEngine", "LogEvent", "LogParser", "Rule", "Severity",
           "Timeline", "detect_parser"]
