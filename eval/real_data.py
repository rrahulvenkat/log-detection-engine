"""Run the engine on public real-world logs and write results/REAL_DATA.md.

    python eval/real_data.py --download     # fetch the datasets into data/ (once)
    python eval/real_data.py                # score them and write the report

The datasets (all public; data/ is git-ignored, so none of it is committed):

  ssh        Loghub's OpenSSH sample: 2,000 lines from a real server under
             attack. Loghub labels every line with its message type, which
             is an answer key nobody here wrote, so SSH detection is SCORED.
  elastic    Elastic's apache_logs sample: 10,000 real access-log lines from
             a personal website, May 2015. No answer key: alerts are listed
             for a person to review.
  secrepo    SecRepo's access logs from another real website, the week of
             1-7 March 2017. Chosen as HELD-OUT data before any of it was
             looked at, and only run after the rule changes were final.

IP addresses are masked in the report (198.51.x.x): they belong to real
people, and the report doesn't need them to make its point.
"""

import argparse
import csv
import gzip
import re
import sys
import urllib.request
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

from detection_engine.correlation import Correlator
from detection_engine.parsers import SyslogSSHParser
from detection_engine.rules import BruteForceRule, DetectionEngine, Timeline
from detection_engine.web import WebAccessParser, rules_with_web

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
REPORT = ROOT / "results" / "REAL_DATA.md"

LOGHUB = "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/"
ELASTIC = ("https://raw.githubusercontent.com/elastic/examples/master/"
           "Common%20Data%20Formats/apache_logs/apache_logs")
SECREPO = "http://www.secrepo.com/self.logs/access.log.2017-03-{:02d}.gz"
SECREPO_DAYS = range(1, 8)
SSH_YEAR = 2017                      # Loghub's sample has no year; any non-leap year works
THRESHOLD, WINDOW = 5, timedelta(minutes=1)    # BruteForceRule as the command line uses it


def download():
    DATA.mkdir(exist_ok=True)
    files = {"OpenSSH_2k.log": LOGHUB + "OpenSSH_2k.log",
             "OpenSSH_2k.log_structured.csv": LOGHUB + "OpenSSH_2k.log_structured.csv",
             "apache_logs": ELASTIC}
    files.update({f"secrepo/access.log.2017-03-{d:02d}.gz": SECREPO.format(d) for d in SECREPO_DAYS})
    for name, url in files.items():
        path = DATA / name
        if path.exists():
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(url, headers={"User-Agent": "log-detection-engine-eval"})
        with urllib.request.urlopen(request, timeout=60) as response:
            path.write_bytes(response.read())
        print(f"downloaded {name}")


def mask(text):
    """198.51.100.7 -> 198.51.x.x, everywhere in a string."""
    return re.sub(r"\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}\b", r"\1.x.x", text)


# ---------------------------------------------------------------------------
# SSH, scored against Loghub's labels
# ---------------------------------------------------------------------------
#
# Loghub's EventIds say which lines are login attempts: E8, E9 and E10 are
# "Failed <method> for ..." (one attempt each) and E14 is "message repeated
# N times: [ Failed password ... ]" (N attempts). Every other template is a
# companion line (PAM, "Invalid user", disconnects) and counts zero. This is
# the same counting rule as ssh-detection-eval.

ATTEMPTS = {"E8", "E9", "E10"}
LAST_FROM = re.compile(r"from (\S+) port \d+")


def ssh_truth(rows):
    truth = {}
    for i, row in enumerate(rows):
        if row["EventId"] in ATTEMPTS:
            n = 1
        elif row["EventId"] == "E14":
            n = int(re.match(r"message repeated (\d+) times", row["Content"])[1])
        else:
            continue
        when = datetime.strptime(f"{SSH_YEAR} {row['Date']} {row['Day']} {row['Time']}",
                                 "%Y %b %d %H:%M:%S")
        truth[i] = (n, LAST_FROM.findall(row["Content"])[-1], when)
    return truth


def true_brute_force(truth):
    recent, hit = defaultdict(deque), set()
    for _, (n, ip, when) in sorted(truth.items(), key=lambda kv: kv[1][2]):
        q = recent[ip]
        q.extend([when] * n)
        while when - q[0] > WINDOW:
            q.popleft()
        if len(q) >= THRESHOLD:
            hit.add(ip)
    return hit


def score_ssh():
    raw = (DATA / "OpenSSH_2k.log").read_text(encoding="utf-8").splitlines()
    with open(DATA / "OpenSSH_2k.log_structured.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    # The two files are the same lines in the same order (the CSV trims trailing spaces).
    assert len(raw) == len(rows) and all(r.rstrip().endswith(row["Content"].rstrip())
                                         for r, row in zip(raw, rows))
    truth = ssh_truth(rows)
    parser = SyslogSSHParser(year=SSH_YEAR)
    counted, wrong_ip, events = {}, 0, []
    for i, line in enumerate(raw):
        event = parser.parse_line(line)
        if event is None:
            continue
        event.raw = line
        events.append(event)
        if event.action == "login" and event.failed:
            counted[i] = event.detail.get("count", 1)
            if i in truth and event.src_ip != truth[i][1]:
                wrong_ip += 1

    true_total = sum(n for n, _, _ in truth.values())
    correct = sum(min(counted.get(i, 0), n) for i, (n, _, _) in truth.items())
    extra = sum(c for i, c in counted.items() if i not in truth) + \
        sum(max(0, counted.get(i, 0) - n) for i, (n, _, _) in truth.items())
    alerts = DetectionEngine([BruteForceRule(THRESHOLD, WINDOW)]).run(Timeline(events))
    flagged = {a.evidence[0].src_ip for a in alerts if "failed logins" in a.summary}
    real = true_brute_force(truth)
    incidents = Correlator().correlate(alerts)
    return {"lines": len(raw), "true_attempts": true_total, "counted": sum(counted.values()),
            "correct": correct, "extra": extra, "wrong_ip": wrong_ip,
            "real": len(real), "found": len(flagged & real), "false_alarms": len(flagged - real),
            "missed": sorted(real - flagged), "logged_in_after": sum("logged in" in a.summary for a in alerts),
            "incidents": len(incidents),
            "severities": Counter(str(i.severity) for i in incidents)}


# ---------------------------------------------------------------------------
# Web logs: no answer key, so list what fired
# ---------------------------------------------------------------------------

def read_lines(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()


def run_web(paths):
    parser = WebAccessParser()
    events = []
    for path in paths:
        events += parser.parse(read_lines(path))
    alerts = DetectionEngine(rules_with_web()).run(Timeline(events))
    incidents = Correlator().correlate(alerts)
    kinds = Counter()
    for a in alerts:
        kind = a.rule + (f": {a.summary.split(' from ')[0]}" if a.rule == "web-attack" else "")
        kinds[(kind, str(a.severity))] += 1
    return {"lines": parser.lines_read, "events": len(events), "unreadable": parser.error_count,
            "alerts": alerts, "kinds": kinds, "incidents": incidents}


def pct(part, whole):
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def report(ssh, webs):
    out = ["# The engine on public real-world logs", "",
           "Generated by `python eval/real_data.py`. IPs are masked.", "",
           "## SSH: Loghub OpenSSH sample, scored against Loghub's labels", "",
           f"{ssh['lines']} lines from a real server. Brute force = {THRESHOLD}+ failed logins "
           f"from one IP within {int(WINDOW.total_seconds() // 60)} minute, as the command line runs it.", "",
           "| | |", "|---|---|",
           f"| Attempt recall | {pct(ssh['correct'], ssh['true_attempts'])} ({ssh['correct']} of {ssh['true_attempts']}) |",
           f"| Attempt precision | {pct(ssh['correct'], ssh['correct'] + ssh['extra'])} |",
           f"| Wrong IP on a counted attempt | {ssh['wrong_ip']} |",
           f"| Brute-force IPs found | {ssh['found']} of {ssh['real']} |",
           f"| False brute-force alarms | {ssh['false_alarms']} |",
           f"| Logins after a brute force | {ssh['logged_in_after']} |",
           f"| Incidents | {ssh['incidents']} ({', '.join(f'{n} {s}' for s, n in sorted(ssh['severities'].items()))}) |"]
    if ssh["missed"]:
        out.append(f"\nMissed: {', '.join(mask(ip) for ip in ssh['missed'])}")
    for name, w in webs.items():
        out += ["", f"## Web: {name}", "",
                f"{w['lines']} lines, {w['unreadable']} unreadable, {len(w['alerts'])} alerts, "
                f"{len(w['incidents'])} incidents. No answer key: every alert is listed for review.", ""]
        if w["kinds"]:
            out += ["| Alert | Severity | Count |", "|---|---|---|"]
            out += [f"| {kind} | {sev} | {n} |" for (kind, sev), n in sorted(w["kinds"].items())]
            out += ["", "<details><summary>Every alert</summary>", "", "```"]
            out += [mask(str(a)) for a in sorted(w["alerts"], key=lambda a: a.time)]
            out += ["```", "", "</details>"]
    return "\n".join(out) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--download", action="store_true", help="fetch the public datasets into data/")
    args = p.parse_args(argv)
    if args.download:
        download()
    needed = [DATA / "OpenSSH_2k.log", DATA / "apache_logs"]
    if not all(path.exists() for path in needed):
        print("error: datasets missing: run with --download first", file=sys.stderr)
        return 2
    ssh = score_ssh()
    webs = {"Elastic apache_logs sample (May 2015)": run_web([DATA / "apache_logs"])}
    week = sorted((DATA / "secrepo").glob("access.log.2017-03-0*.gz"))
    if week:
        webs["SecRepo, 1-7 March 2017 (held out)"] = run_web(week)
    text = report(ssh, webs)
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(text, encoding="utf-8")
    print(text)
    print(f"(written to {REPORT.relative_to(ROOT)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
