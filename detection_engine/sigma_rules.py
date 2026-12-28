"""Sigma rules: run the security community's detections on LogEvents.

    log-detection-engine security.xml --sigma rules/sigma      (needs the [sigma] extra)

Sigma (https://sigmahq.io) is a YAML format for detection rules that isn't
tied to one product; SigmaHQ publishes thousands of them. They name fields
the way each log source does (Image, CommandLine, eventName), while this
engine has its own names for the same things (detail.process,
detail.command_line, detail.event). That's the normalisation problem
every SIEM and XDR has to solve, and it's solved here in three steps:

    Sigma YAML ──> pySigma ──> pipeline() ──> compile_condition() ──> SigmaRule
                   (parses,    (renames        (a Python function      (a Rule like
                   checks)     the fields)     of one LogEvent)        any other)

1. pySigma parses the YAML, so all of Sigma's syntax and modifiers work
   as specified and the rule files stay exactly as published.
2. A pySigma ProcessingPipeline renames the fields, and adds a condition
   that limits each rule to its own kind of event. Renamed fields start
   with "event.", so one that was NOT renamed is easy to spot.
3. The resulting tree of AND/OR/NOT and "field = value" is compiled once
   into nested Python functions, then called for every event.

A rule that can never match is worse than no rule, because it looks like
coverage. So a rule is REFUSED, with the reason, if it needs a log source,
a field, an event ID or a kind of value that the engine doesn't have.
"""

import ipaddress
import operator
import re
from dataclasses import dataclass
from pathlib import Path

from .evtx import MissingDependency

try:
    from sigma.collection import SigmaCollection
    from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT,
                                  ConditionOR, ConditionValueExpression)
    from sigma.exceptions import SigmaError
    from sigma.processing.conditions import LogsourceCondition
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import (AddConditionTransformation,
                                                  FieldMappingTransformation)
    from sigma.rule import SigmaRule as ParsedRule
    from sigma.types import (CompareOperators, SigmaBool, SigmaCasedString, SigmaCIDRExpression,
                             SigmaCompareExpression, SigmaExists, SigmaExpansion, SigmaFieldReference,
                             SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaString,
                             SigmaTimestampPart, SpecialChars)
except ModuleNotFoundError as err:
    if (err.name or "").split(".")[0] != "sigma":
        raise
    raise MissingDependency('Sigma rules need pySigma: pip install "log-detection-engine[sigma]"') from None

from . import correlation
from .rules import Rule, Severity
from .windows import ACTIONS


class SigmaRuleError(ValueError):
    """A rule can't be read, or could never match in this engine."""


# ---------------------------------------------------------------
# 1. The pipeline: Sigma's field names -> the engine's
# ---------------------------------------------------------------
#
# Only fields the engine keeps FAITHFULLY are listed. LogonType, for one,
# is left out: the parser turns "10" into "remote-desktop", so a rule
# asking for LogonType 10 would silently never match. Being refused is
# better.

class CloudTrailMapping(FieldMappingTransformation):
    """The normalised fields by name; any other CloudTrail field is read
    from the original record, which the parser keeps."""

    TOP_LEVEL = {"additionalEventData", "apiVersion", "errorCode", "errorMessage", "eventCategory",
                 "eventSource", "eventType", "eventVersion", "managementEvent", "readOnly",
                 "recipientAccountId", "requestParameters", "resources", "responseElements",
                 "serviceEventDetails", "sharedEventID", "tlsDetails", "userAgent", "userIdentity",
                 "vpcEndpointId"}

    def apply_field_name(self, field):
        if field in self.mapping:
            return self.mapping[field]
        if field and field.split(".")[0] in self.TOP_LEVEL:
            return f"event.detail.record.{field}"
        return None


WINDOWS_FIELDS = {"EventID": "event.detail.event_id", "Provider_Name": "event.detail.provider",
                  "Channel": "event.detail.channel", "Computer": "event.host",
                  "ComputerName": "event.host"}


@dataclass(frozen=True)
class LogSource:
    name: str
    logsource: dict                                    # which Sigma rules it's for
    only: dict                                         # which events those rules may see
    fields: dict                                       # Sigma name -> engine name(s); a list means "either"
    mapping: type = FieldMappingTransformation
    event_ids: frozenset = frozenset()                 # Windows logs: the IDs the parser reads


SYSTEM_IDS = frozenset({104, 7045})
LOG_SOURCES = [
    # Security 4688 and Sysmon 1 both become action "process_created".
    LogSource("windows-process", {"product": "windows", "category": "process_creation"},
              {"event.source": "windows", "event.action": "process_created"},
              WINDOWS_FIELDS | {
                  "Image": "event.detail.process", "NewProcessName": "event.detail.process",
                  "CommandLine": "event.detail.command_line", "User": "event.detail.account",
                  "ParentImage": "event.detail.parent", "ParentProcessName": "event.detail.parent",
                  # Only Sysmon records these: on 4688 they're missing, and don't match
                  "ParentCommandLine": "event.detail.parent_command_line",
                  "OriginalFileName": "event.detail.original_file_name",
                  "IntegrityLevel": "event.detail.integrity", "Hashes": "event.detail.hashes"},
              event_ids=frozenset({1, 4688})),
    LogSource("windows-security", {"product": "windows", "service": "security"},
              {"event.source": "windows", "event.detail.channel": "Security"},
              WINDOWS_FIELDS | {"NewProcessName": "event.detail.process",
                                "CommandLine": "event.detail.command_line",
                                "ParentProcessName": "event.detail.parent"},
              event_ids=frozenset(ACTIONS) - SYSTEM_IDS - {1}),
    LogSource("windows-system", {"product": "windows", "service": "system"},
              {"event.source": "windows", "event.detail.channel": "System"},
              WINDOWS_FIELDS | {"ServiceName": "event.detail.service",
                                "ImagePath": "event.detail.image_path",
                                "AccountName": "event.detail.run_as"},
              event_ids=SYSTEM_IDS),
    LogSource("aws-cloudtrail", {"product": "aws", "service": "cloudtrail"},
              {"event.source": "cloudtrail"},
              {"eventName": "event.detail.event", "awsRegion": "event.detail.region",
               "sourceIPAddress": "event.src_ip", "userIdentity.userName": "event.user",
               "additionalEventData.MFAUsed": "event.detail.mfa"},
              mapping=CloudTrailMapping),
    LogSource("web-access", {"category": "webserver"},
              {"event.source": "web"},
              {"cs-method": "event.detail.method", "sc-status": "event.detail.status",
               # Rules look for "../" and for "%252e": try the query decoded and as sent
               "cs-uri-query": ["event.detail.query", "event.detail.raw_query"],
               "cs-uri-stem": "event.detail.path", "cs-user-agent": "event.detail.agent",
               "cs-referer": "event.detail.referrer", "c-ip": "event.src_ip",
               "cs-username": "event.user"}),
]


def pipeline():
    items = []
    for source in LOG_SOURCES:
        for step, change in (("fields", source.mapping(source.fields)),
                             ("events", AddConditionTransformation(source.only, name=f"only_{source.name}"))):
            # A condition object belongs to one item, so each gets its own
            items.append(ProcessingItem(change, rule_conditions=[LogsourceCondition(**source.logsource)],
                                        identifier=f"{source.name}-{step}"))
    return ProcessingPipeline(items, name="log-detection-engine")


# ---------------------------------------------------------------
# 2. Reading a field from an event
# ---------------------------------------------------------------

def field_values(event, path):
    """Every value at "event.detail.record.a.b". Usually one; several if a
    list is on the way (any of them may match); none if it's missing."""
    first, *rest = path.split(".")[1:]                 # [0] is "event"
    values = [getattr(event, first)]
    for key in rest:
        values = [v[key] for v in flatten(values) if isinstance(v, dict) and key in v]
    return [v for v in flatten(values) if v is not None]


def flatten(values):
    for value in values:
        if isinstance(value, list):
            yield from flatten(value)
        else:
            yield value


def searched_text(event):
    """What a keyword (a value with no field) is looked for in: the line as
    logged, and the parsed fields, where URLs and XML are decoded."""
    yield event.raw
    for value in event.detail.values():
        if isinstance(value, str):
            yield value


# ---------------------------------------------------------------
# 3. Compiling: one Sigma value -> a function of one field value
# ---------------------------------------------------------------

COMPARE = {CompareOperators.LT: operator.lt, CompareOperators.LTE: operator.le,
           CompareOperators.GT: operator.gt, CompareOperators.GTE: operator.ge}


def string_pattern(value, anywhere=False):
    """Sigma strings ignore case unless marked |cased; * and ? are wildcards."""
    parts = []
    for part in value.s:
        if isinstance(part, str):
            parts.append(re.escape(part))
        elif part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            raise SigmaRuleError(f"placeholder %{part.name}% has no value here")
    flags = re.DOTALL | (0 if isinstance(value, SigmaCasedString) else re.IGNORECASE)
    pattern = re.compile("".join(parts), flags)
    return pattern.search if anywhere else pattern.fullmatch


def number_test(compare, number):
    def test(value):
        try:
            return compare(float(value), number)
        except (TypeError, ValueError):
            return False
    return test


def in_network(network):
    def test(value):
        try:
            return ipaddress.ip_address(str(value)) in network
        except ValueError:                             # CloudTrail also puts service names here
            return False
    return test


def value_test(value, anywhere=False):
    """A function of one field value. The types that need the whole event
    (null, exists, fieldref) are handled in compile_field()."""
    if isinstance(value, SigmaString):
        match = string_pattern(value, anywhere)
        return lambda v: match(str(v)) is not None
    if isinstance(value, SigmaTimestampPart):          # a SigmaNumber too, so checked first
        raise SigmaRuleError("time-of-day modifiers aren't supported")
    if isinstance(value, SigmaNumber):
        if anywhere:
            return lambda v: str(value.number) in str(v)
        return number_test(operator.eq, value.number)
    if isinstance(value, SigmaBool):
        return lambda v: str(v).lower() == str(value.boolean).lower()
    if isinstance(value, SigmaRegularExpression):
        flags = 0
        for flag in value.flags:
            flags |= SigmaRegularExpression.sigma_to_python_flags[flag]
        try:
            pattern = re.compile(str(value.regexp), flags)
        except re.error as err:
            raise SigmaRuleError(f"bad regular expression: {err}") from None
        return lambda v: pattern.search(str(v)) is not None
    if isinstance(value, SigmaCIDRExpression):
        return in_network(value.network)
    if isinstance(value, SigmaCompareExpression) and value.op in COMPARE \
            and not isinstance(value.number, SigmaTimestampPart):
        return number_test(COMPARE[value.op], value.number.number)
    if isinstance(value, SigmaExpansion):              # |windash, |base64offset: any variant
        tests = [value_test(v, anywhere) for v in value.values]
        return lambda v: any(test(v) for test in tests)
    raise SigmaRuleError(f"{type(value).__name__} values aren't supported")


def check_mapped(field):
    if not field.startswith("event."):
        raise SigmaRuleError(f"field {field!r} isn't one this engine keeps for that log source")


def compile_field(field, value):
    check_mapped(field)
    if isinstance(value, SigmaNull):
        return lambda e: not field_values(e, field)
    if isinstance(value, SigmaExists):
        return lambda e: bool(field_values(e, field)) == value.exists
    if isinstance(value, SigmaFieldReference):
        check_mapped(value.field)
        fold = str if getattr(value, "cased", False) else lambda v: str(v).lower()
        same = (str.__contains__ if value.starts_with and value.ends_with else
                str.startswith if value.starts_with else
                str.endswith if value.ends_with else operator.eq)
        return lambda e: any(same(fold(a), fold(b)) for a in field_values(e, field)
                             for b in field_values(e, value.field))
    test = value_test(value)
    return lambda e: any(test(v) for v in field_values(e, field))


def compile_condition(node):
    """A condition tree -> a function of one LogEvent, True if it matches."""
    if isinstance(node, (ConditionAND, ConditionOR)):
        parts = [compile_condition(arg) for arg in node.args]
        every = all if isinstance(node, ConditionAND) else any
        return lambda e: every(part(e) for part in parts)
    if isinstance(node, ConditionNOT):
        inner = compile_condition(node.args[0])
        return lambda e: not inner(e)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return compile_field(node.field, node.value)
    if isinstance(node, ConditionValueExpression):
        test = value_test(node.value, anywhere=True)
        return lambda e: any(test(text) for text in searched_text(e))
    raise SigmaRuleError(f"can't evaluate {type(node).__name__}")


def required_event_ids(node):
    """The event IDs a rule asks for (not the ones it excludes)."""
    if isinstance(node, (ConditionAND, ConditionOR)):
        return set().union(*(required_event_ids(arg) for arg in node.args))
    if isinstance(node, ConditionFieldEqualsValueExpression) \
            and node.field == WINDOWS_FIELDS["EventID"]:
        try:
            return {int(str(node.value))}
        except ValueError:
            return set()
    return set()


# ---------------------------------------------------------------
# 4. The rule
# ---------------------------------------------------------------

LEVELS = {"INFORMATIONAL": Severity.LOW, "LOW": Severity.LOW, "MEDIUM": Severity.MEDIUM,
          "HIGH": Severity.HIGH, "CRITICAL": Severity.CRITICAL}


def attack_tags(tags):
    """(tactics, techniques) from tags like attack.credential-access and attack.t1003.001."""
    tactics, techniques = [], []
    for tag in tags:
        if tag.namespace != "attack":
            continue
        if re.fullmatch(r"t\d{4}(\.\d{3})?", tag.name):
            techniques.append(tag.name.upper())
        elif not re.fullmatch(r"[gs]\d{4}", tag.name):       # groups and software
            words = re.split(r"[-_]", tag.name)
            tactics.append(" ".join(w if w == "and" else w.capitalize() for w in words))
    return tactics, techniques


def what_happened(event):
    d = event.detail
    text = (d.get("command_line") or d.get("image_path") or d.get("request") or d.get("event")
            or d.get("process") or event.action)
    text = " ".join(str(text).split())
    return text if len(text) <= 160 else text[:157] + "..."


class SigmaRule(Rule):
    """One Sigma rule, usable anywhere a Python rule is."""

    def __init__(self, parsed, name):
        self.name = name
        self.title = parsed.title
        self.author = parsed.author
        self.severity = LEVELS[parsed.level.name] if parsed.level else Severity.MEDIUM
        self.tactics, self.techniques = attack_tags(parsed.tags)
        source = next((s for s in LOG_SOURCES
                       if parsed.logsource in LogsourceCondition(**s.logsource).logsource), None)
        if source is None:
            raise SigmaRuleError(f"no parser for its log source ({parsed.logsource})")
        self.log_source = source.name

        pipeline().apply(parsed)
        trees = [condition.parsed for condition in parsed.detection.parsed_condition]
        if not trees or None in trees:
            raise SigmaRuleError("it has no condition to check")
        for tree in trees:
            wanted = required_event_ids(tree)
            if source.event_ids and wanted and not wanted & source.event_ids:
                raise SigmaRuleError(f"the parser doesn't read event ID {', '.join(map(str, sorted(wanted)))}")
        self._matches = [compile_condition(tree) for tree in trees]

    def matches(self, event):
        return any(match(event) for match in self._matches)

    def process(self, event):
        if not self.matches(event):
            return []
        # The Detection Rule License asks for the author in every match message.
        by = f" (Sigma rule by {self.author})" if self.author else ""
        who = " ".join(x for x in (event.user or event.src_ip, f"on {event.host}" if event.host else "") if x)
        return [self.alert(event, f"{self.title}: {who + ': ' if who else ''}{what_happened(event)}{by}")]


def teach_correlator(rule):
    """Label the rule's alerts in incidents, from its own ATT&CK tags."""
    correlation.ATTACK[rule.name] = (rule.techniques[0] if rule.techniques else "-",
                                     rule.tactics[0] if rule.tactics else "Unknown", rule.title)
    correlation.MORE_TECHNIQUES[rule.name] = tuple(rule.techniques[1:])


def parse_rule(text, name="sigma:rule"):
    """One Sigma rule from its YAML text. Raises SigmaRuleError."""
    try:
        parsed = list(SigmaCollection.from_yaml(text))
        if len(parsed) != 1 or not isinstance(parsed[0], ParsedRule):
            raise SigmaRuleError("expected exactly one detection rule (correlations and filters "
                                 "aren't supported)")
        return SigmaRule(parsed[0], name)
    except SigmaRuleError as err:
        raise SigmaRuleError(f"{name}: {err}") from None
    except (SigmaError, ValueError) as err:
        raise SigmaRuleError(f"{name}: not a valid Sigma rule: {err}") from None
    except Exception as err:
        if type(err).__module__.split(".")[0] != "yaml":
            raise
        raise SigmaRuleError(f"{name}: not valid YAML: {' '.join(str(err).split())}") from None


def rule_files(paths):
    files = []
    for path in map(Path, paths):
        found = sorted(path.rglob("*.yml")) if path.is_dir() else [path]
        if not found:
            raise SigmaRuleError(f"no .yml rules in {path}")
        files += found
    return files


def load_rules(paths):
    """Every Sigma rule in these files and folders, ready for DetectionEngine.

    One unusable rule stops the load, and every reason is listed at once.
    """
    rules, problems = {}, []
    for file in dict.fromkeys(rule_files(paths)):
        name = f"sigma:{file.stem}"
        if name in rules:
            problems.append(f"{name}: two files have this name")
            continue
        try:
            rules[name] = parse_rule(file.read_text(encoding="utf-8"), name)
        except SigmaRuleError as err:
            problems.append(str(err))
    if problems:
        raise SigmaRuleError(f"{len(problems)} Sigma rule(s) can't be used:\n  " + "\n  ".join(problems))
    for rule in rules.values():
        teach_correlator(rule)
    return list(rules.values())
