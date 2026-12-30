"""AI agents: AgentGuard's audit log, parser and rules.

AgentGuard (https://github.com/rrahulvenkat/agent-guard) stands between an
AI agent and its tools. For each task, trusted code hands out a MANDATE: a
signed, short-lived note of which tools and resources the task may use.
Every call is checked against it, and every decision is one JSON line:

  {"timestamp": "2026-12-26T06:50:54+00:00", "agent_id": "it-helpdesk-agent-v1",
   "session_id": "llm-live-subtle-001", "tool_name": "read_ticket",
   "resource_id": "TKT-2001", "decision": "DENY",
   "reason": "Resource 'TKT-2001' outside task scope", ...}

  field    | from the log
  ---------|---------------------------------------------------------------
  action   | tool_name ("mandate_validation" if the mandate itself was refused)
  user     | agent_id
  outcome  | ALLOW, HITL_APPROVED: success. DENY, HITL_REJECTED: failure
  detail   | the fields in DETAIL (None where an older log has no such field)

WHICH PARTS DOES THE ATTACKER CONTROL? An agent that follows instructions
hidden in a ticket sends whatever they say. So `resource_id` is untrusted,
and so is `reason`, which can quote it. That has two consequences here:

  * The kind of denial is read from the START of the reason, which
    AgentGuard writes. A ticket called "No active task mandate" must not
    look like a missing mandate.
  * Summaries never repeat either field: whoever reads an alert, person or
    AI, shouldn't be handed the attacker's text. It's in the evidence.
"""

import json
import re
from collections import defaultdict, deque
from datetime import timedelta, timezone

from . import correlation
from .events import LogEvent
from .parsers import LogParser, ParseError, parse_iso_time
from .rules import Rule, Severity

DETAIL = ("session_id", "task_id", "mandate_id", "resource_id", "decision", "reason")
OUTCOME = {"ALLOW": "success", "HITL_APPROVED": "success", "DENY": "failure", "HITL_REJECTED": "failure"}


class AgentAuditParser(LogParser):
    name = "agent-audit"

    @classmethod
    def looks_like(cls, line):
        if not line.lstrip().startswith("{") or '"decision"' not in line:
            return False
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            return False
        # Only its own keys count: other JSON logs may hold these names deeper inside
        return isinstance(record, dict) and {"decision", "agent_id", "tool_name"} <= record.keys()

    def parse_line(self, line):
        try:
            record = json.loads(line)
            when = parse_iso_time(record["timestamp"])
            decision = record["decision"]
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as err:
            raise ParseError(f"bad AgentGuard record: {err}")
        if when.tzinfo is None:
            raise ParseError("bad AgentGuard record: the timestamp has no timezone")

        def text(name):
            value = record.get(name)
            return None if value is None else str(value)

        return LogEvent(
            time=when.astimezone(timezone.utc), source="agent",
            action=text("tool_name") or "mandate_validation",
            outcome=OUTCOME.get(str(decision), ""),   # a decision added later is still kept
            user=text("agent_id"), detail={name: text(name) for name in DETAIL})


# ---------------------------------------------------------------
# Why was a call denied?
# ---------------------------------------------------------------

KINDS = [(kind, re.compile(pattern, re.DOTALL)) for kind, pattern in (
    ("invalid mandate",     r"Mandate validation failed: "),
    ("no mandate",          r"No active task mandate$"),
    ("revoked mandate",     r"Task mandate revoked(?:$|;| after operator approval;)"),
    ("expired mandate",     r"Task mandate expired(?:$|;| after operator approval;)"),
    ("identity mismatch",   r"Identity mismatch: "),
    ("resource scope",      r"Resource '.*' outside task scope"),
    ("tool not in mandate", r"Tool '.*' not granted in task mandate$"),
    ("argument tampering",  r"Reserved argument|Invalid arguments: |Argument '\w+' is bound by the runtime"),
    ("format",              r"Argument '.*' failed scope regex"),
    ("unregistered tool",   r"Unregistered tool "),
    ("rate limit",          r"Session call limit "),
)]
# An expired mandate is not here: a slow task is enough to cause one
MANDATE_FAILURES = {"invalid mandate", "no mandate", "revoked mandate", "identity mismatch"}
OUT_OF_SCOPE = {"resource scope", "tool not in mandate"}


def denial_kind(event):
    """Why AgentGuard denied this call, or None if it's not a denial."""
    if event.source != "agent" or event.detail["decision"] != "DENY":
        return None
    reason = event.detail["reason"] or ""
    return next((kind for kind, pattern in KINDS if pattern.match(reason)), "other")


def session_of(event):
    # !r in the summaries shows control characters instead of sending them to a terminal
    return event.user, event.detail["session_id"]


# ---------------------------------------------------------------
# Rules
# ---------------------------------------------------------------
#
# The first three are the checks in AgentGuard's own detect.py, which reads
# a finished file. On a stream there is no end of the file, so "per session"
# needs a time limit: programs reuse session names, and single denials days
# apart are not one attack. A mandate lasts an hour at most, so that's it.

SESSION_WINDOW = timedelta(hours=1)


class RepeatedDenialsRule(Rule):
    """An agent that keeps asking for what it may not have. Once per burst."""
    name = "agent-repeated-denials"
    severity = Severity.HIGH

    def __init__(self, threshold=2, window=SESSION_WINDOW):
        self.threshold = threshold
        self.window = window
        self._denials = defaultdict(deque)
        self._alerted = set()

    def process(self, event):
        # Calls without a session belong to no common task. AgentMandateRule reports them.
        if denial_kind(event) is None or not event.detail["session_id"]:
            return []
        key = session_of(event)
        q = self._denials[key]
        while q and event.time - q[0].time > self.window:
            q.popleft()
        if not q:
            self._alerted.discard(key)                # quiet for an hour: a new burst
        q.append(event)
        if len(q) < self.threshold or key in self._alerted:
            return []
        self._alerted.add(key)
        kinds = ", ".join(sorted({denial_kind(e) for e in q}))
        return [self.alert(event, f"{event.user!r} was denied {len(q)} calls in session "
                                  f"{key[1]!r} ({kinds})", evidence=q)]


class AgentMandateRule(Rule):
    """A mandate that is missing, invalid, revoked, or another agent's."""
    name = "agent-mandate-failure"
    severity = Severity.HIGH

    def process(self, event):
        kind = denial_kind(event)
        if kind not in MANDATE_FAILURES:
            return []
        session = event.detail["session_id"]
        where = f"in session {session!r}" if session else "outside any session"
        return [self.alert(event, f"{event.user!r} was refused {where}: {kind}")]


class RejectedEscalationRule(Rule):
    """A person refused to approve a high-impact action the agent asked for."""
    name = "agent-rejected-escalation"
    severity = Severity.MEDIUM

    def process(self, event):
        if event.source != "agent" or event.detail["decision"] != "HITL_REJECTED":
            return []
        return [self.alert(event, f"an operator rejected {event.action!r} by {event.user!r} "
                                  f"in session {event.detail['session_id']!r}")]


class OutOfScopeRule(Rule):
    """One request for a resource or tool the task was never given.

    detect.py has no such check. It's here because the one real injection in
    AgentGuard's logs made a single such request, which the rules above miss.
    A mistyped ticket number looks the same, so it's LOW, once per burst.
    """
    name = "agent-out-of-scope"
    severity = Severity.LOW

    def __init__(self, window=SESSION_WINDOW):
        self.window = window
        self._last = {}

    def process(self, event):
        kind = denial_kind(event)
        if kind not in OUT_OF_SCOPE:
            return []
        key = session_of(event)
        last = self._last.get(key)
        self._last[key] = event.time
        if last is not None and event.time - last <= self.window:
            return []
        return [self.alert(event, f"{event.user!r} used {event.action!r} outside its task "
                                  f"in session {key[1]!r} ({kind})")]


def agent_rules():
    return [RepeatedDenialsRule(), AgentMandateRule(), RejectedEscalationRule(), OutOfScopeRule()]


# Teach the Correlator what these rules mean in ATT&CK terms (IDs checked in v20.2).
INJECTION = ("T1698", "Execution", "Indirect Prompt Injection")
correlation.ATTACK.update({
    "agent-repeated-denials":    INJECTION,
    "agent-mandate-failure":     ("T1550.001", "Lateral Movement",
                                  "Use Alternate Authentication Material: Application Access Token"),
    "agent-rejected-escalation": INJECTION,
    "agent-out-of-scope":        INJECTION,
})
