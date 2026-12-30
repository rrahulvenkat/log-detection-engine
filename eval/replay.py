"""Replay test for detection rules: attack logs must alert, benign logs must not.

    pip install -e ".[sigma]"
    python eval/replay.py

Every Sigma rule in rules/sigma/, and every Python rule for AI agents, has a
folder of the same name in tests/replay/ holding two logs:

    attack.*   what the rule is for: a Sigma rule must fire on every event,
               a Python rule (which may need several events) at least once
    benign.*   ordinary activity that looks similar: NOTHING may fire on it

"Nothing" is meant literally. Each benign log goes through every Sigma rule
AND every Python rule, so a new rule is checked against the normal traffic
of all the others.

GitHub Actions runs this whenever a rule changes
(.github/workflows/detection-as-code.yml). The report is markdown: it goes
to the job log, and to the run's summary page. Exit codes: 0 all good,
1 a check failed.
"""

import argparse
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from detection_engine.agent import agent_rules
from detection_engine.correlation import ATTACK
from detection_engine.parsers import LogToolError, detect_parser
from detection_engine.rules import DetectionEngine, Timeline
from detection_engine.sigma_rules import SigmaRuleError, load_rules
from detection_engine.web import rules_with_web
from detection_engine.windows import windows_rules

ROOT = Path(__file__).resolve().parents[1]


def python_rules():
    return rules_with_web() + windows_rules() + agent_rules()


@dataclass
class Case:
    """One rule and what happened when its two logs were replayed."""
    rule: object
    attack_events: int = 0
    attack_hits: int = 0                               # attack events THIS rule fired on
    benign_events: int = 0
    false_alarms: dict = field(default_factory=dict)   # benign event number -> names of rules that fired


@dataclass
class Result:
    sigma: list
    python: list
    cases: list
    problems: list

    @property
    def benign_events(self):
        return sum(c.benign_events for c in self.cases)

    @property
    def benign_alerted(self):
        return sum(len(c.false_alarms) for c in self.cases)

    @property
    def ok(self):
        return not self.problems


def read_log(folder, kind):
    """The events in attack.* or benign.*. Raises ValueError if they can't all be read."""
    files = sorted(folder.glob(f"{kind}.*"))
    if len(files) != 1:
        raise ValueError(f"needs exactly one {kind}.* file, found {len(files)}")
    lines = files[0].read_text(encoding="utf-8").splitlines()
    try:
        parser = detect_parser(lines, year=2026)
        events = list(parser.parse(lines))
    except LogToolError as err:
        raise ValueError(f"{files[0].name}: {err}") from None
    # A line the parser skips would never be tested, and nobody would notice
    if parser.error_count or len(events) != parser.lines_read:
        raise ValueError(f"{files[0].name}: only {len(events)} of {parser.lines_read} lines became events")
    return Timeline(events)


def alerts_on(rules, events):
    return DetectionEngine(rules).run(events)


def replay(rules_dir, cases_dir):
    problems, cases = [], []
    try:
        sigma = load_rules([rules_dir])
    except SigmaRuleError as err:
        return Result([], python_rules(), [], [str(err)])
    folders = {p.name: p for p in sorted(Path(cases_dir).iterdir()) if p.is_dir()}
    # The older Python rules are tested in their own modules. Logs for them are welcome too
    required = {rule.name for rule in agent_rules()}
    for rule in sigma + [r for r in python_rules() if r.name in required or r.name in folders]:
        folder = folders.pop(rule.name.removeprefix("sigma:"), None)
        if folder is None:
            problems.append(f"`{rule.name}` has no folder of replay logs")
            continue
        case = Case(rule)
        cases.append(case)
        try:
            attack, benign = read_log(folder, "attack"), read_log(folder, "benign")
        except ValueError as err:
            problems.append(f"`{folder.name}`: {err}")
            continue
        case.attack_events, case.benign_events = len(attack), len(benign)
        case.attack_hits = len({id(event) for alert in alerts_on([rule], attack) for event in alert.evidence})
        if case.attack_hits < (len(attack) if rule in sigma else 1):
            problems.append(f"`{rule.name}` fired on {case.attack_hits} of the {len(attack)} "
                            f"events in its attack log")
        # Fresh Python rules for each log: some remember earlier events
        numbers = {id(event): n for n, event in enumerate(benign, start=1)}
        for alert in alerts_on(sigma + python_rules(), benign):
            for event in alert.evidence:
                case.false_alarms.setdefault(numbers[id(event)], set()).add(alert.rule)
        for number, names in sorted(case.false_alarms.items()):
            problems.append(f"false positive: benign event {number} of `{folder.name}` "
                            f"set off {', '.join(f'`{n}`' for n in sorted(names))}")
    problems += [f"`{name}` has replay logs but no rule" for name in folders]
    return Result(sigma, python_rules(), cases, problems)


def tactics_of(result):
    """tactic -> number of rules covering it."""
    count = {}
    for rule in result.sigma:
        for tactic in rule.tactics:
            count[tactic] = count.get(tactic, 0) + 1
    for rule in result.python:
        if rule.name in ATTACK:
            tactic = ATTACK[rule.name][1]
            count[tactic] = count.get(tactic, 0) + 1
    return dict(sorted(count.items()))


def report(result):
    tactics = tactics_of(result)
    sigma = [c for c in result.cases if c.rule in result.sigma]
    python = [c for c in result.cases if c.rule not in result.sigma]
    detected = sum(c.attack_events > 0 and c.attack_hits == c.attack_events for c in sigma)
    if result.benign_events:
        rate = (f"**{100 * result.benign_alerted / result.benign_events:.1f}%** "
                f"({result.benign_alerted} of {result.benign_events} benign events raised an alert)")
    else:
        rate = "not measured: no benign events were replayed"
    out = [f"# Detection-as-Code: {'passed' if result.ok else 'FAILED'}", "",
           "| | |", "|---|---|",
           f"| Rules loaded | **{len(result.sigma) + len(result.python)}** "
           f"({len(result.sigma)} Sigma, {len(result.python)} Python) |",
           f"| Sigma rules that caught their attack log | {detected} of {len(result.sigma)} |",
           f"| Python rules with replay logs that caught their attack | {sum(c.attack_hits > 0 for c in python)} of {len(python)} |",
           f"| False-positive rate | {rate} |",
           f"| MITRE ATT&CK tactics covered | **{len(tactics)}** |", ""]
    if result.problems:
        out += ["## What failed", ""] + [f"- {p}" for p in result.problems] + [""]
    out += ["## ATT&CK coverage", "", "| Tactic | Rules |", "|---|---|"]
    out += [f"| {tactic} | {n} |" for tactic, n in tactics.items()]
    out += ["", "## Sigma rules", "",
            "| Rule | Level | Techniques | Attack events caught | False alarms |", "|---|---|---|---|---|"]
    for c in sigma:
        out.append(f"| {c.rule.title} | {c.rule.severity} | {', '.join(c.rule.techniques) or '-'} "
                   f"| {c.attack_hits} of {c.attack_events} | {len(c.false_alarms)} of {c.benign_events} |")
    out += ["", "## Python rules with replay logs", "",
            "| Rule | Level | Technique | Attack events in its alerts | False alarms |", "|---|---|---|---|---|"]
    for c in python:
        out.append(f"| {c.rule.name} | {c.rule.severity} | {ATTACK[c.rule.name][0]} "
                   f"| {c.attack_hits} of {c.attack_events} | {len(c.false_alarms)} of {c.benign_events} |")
    return "\n".join(out) + "\n"


def main(argv=None, out=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--rules", type=Path, default=ROOT / "rules" / "sigma")
    p.add_argument("--cases", type=Path, default=ROOT / "tests" / "replay")
    args = p.parse_args(argv)
    result = replay(args.rules, args.cases)
    text = report(result)
    print(text, file=out or sys.stdout)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
