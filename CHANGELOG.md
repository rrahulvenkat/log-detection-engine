# Changelog

## 0.3.0

- **One event, one score.** When a Python rule and a Sigma rule catch the same
  event, only the more severe alert is scored. Alerts match on time, source IP
  (or user, or host) and ATT&CK technique. Both are still shown, with one
  marked `(duplicate: not scored)`. `--no-dedup` scores both.
  On the replay logs, disabling CloudTrail goes from 128 to 75 (still HIGH) and
  path traversal from 52 to 48 (still MEDIUM).
- **Fixed:** turning off cloud logging was shown as Defense Impairment but
  scored as Persistence, so an incident could gain or miss the 15 points for
  covering another tactic. This can change scores without Sigma rules too.

## 0.2.0

The engine now runs community Sigma rules next to its own Python rules, and
every rule change is tested automatically.

- **Sigma rules** (`--sigma PATH`, optional `[sigma]` extra). pySigma parses
  the YAML and renames Sigma's fields to the engine's; the rule files stay as
  published. Rules that could never match are refused with a reason.
- **11 SigmaHQ rules** for Windows, AWS CloudTrail and web logs, in `rules/sigma/`.
- **Detection-as-Code**: `eval/replay.py` replays an attack log and a benign
  log for every Sigma rule. GitHub Actions runs it when a rule changes and
  reports the rules loaded, ATT&CK tactics covered and false-positive rate.
- **Sysmon process creation** (event 1) is read, with the same field names as
  Security event 4688, plus the original file name, hashes and parent command line.
- **ATT&CK v19 labels.** "Defense Evasion" was split into "Stealth" and
  "Defense Impairment": clearing Windows logs is now T1685.005 (was
  T1070.001), and disabling cloud logs T1685.002 (was T1562.008).
- Events keep more detail: the Windows provider and channel, the full
  CloudTrail record, and the web query string as it was sent.

## 0.1.0

- Parsers for SSH, web access, Windows and CloudTrail logs, all producing one event format.
- Python rules, per-user baselines, and correlation into incidents with ATT&CK labels.
- Windows `.evtx` files (optional `[evtx]` extra).
- Tested on public real-world logs: Loghub OpenSSH, Elastic, SecRepo and
  EVTX-ATTACK-SAMPLES. Ten problems found and fixed.
