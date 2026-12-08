#!/usr/bin/env python3
"""Check the rules of wazuh_rule.xml against the sample logs in ../logs/.

No Wazuh manager needed: this validates the PCRE2 patterns with Python's `re`
module (compatible for the syntax used here) and simulates the correlation
rules of the cascade:

- 100302: `frequency` matches of 100301 from the same source within `timeframe`
- 100303: SSH login from a host that triggered 100302 less than `timeframe` ago
- 100308: credential access (100306/100307) less than `timeframe` after 100305

Run: python3 test_wazuh_rule.py
"""
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE / "wazuh_rule.xml"
LOGS = HERE.parent / "logs"
LOG_FILES = ("kern.log.sample", "auth.log.sample", "audit.log.sample")

# Expected number of matching log lines per rule pattern (all sample logs).
# 100303 matches 2 "Accepted" lines but only one comes after the scan.
EXPECTED = {"100301": 12, "100303": 2, "100304": 1, "100305": 1,
            "100306": 1, "100307": 1}

# Synthetic lines for the other GTFOBins escapes covered by 100305
SUDO = "Jun 02 09:00:00 host sudo[42]:     john : TTY=pts/1 ; PWD=/home/john ; USER=root ; COMMAND="
GTFO_POSITIVE = [
    SUDO + "/usr/bin/vim -c ':!/bin/sh'",
    SUDO + "/usr/bin/awk BEGIN {system(\"/bin/bash\")}",
    SUDO + "/usr/bin/env /bin/sh",
]
GTFO_NEGATIVE = [
    SUDO + "/usr/bin/find /tmp -name *.log -exec rm {} ;",
    SUDO + "/usr/bin/vim /etc/hosts",
    SUDO + "/usr/bin/systemctl restart ssh",
]

SRC_RE = re.compile(r"\bSRC=(\S+)")
FROM_RE = re.compile(r" from (\S+) port \d+")


def load_rules():
    root = ET.fromstring(RULES.read_text(encoding="utf-8"))
    rules = {}
    for rule in root.iter("rule"):
        regex = rule.find("regex")
        rules[rule.get("id")] = {
            "regex": re.compile(regex.text) if regex is not None else None,
            "frequency": int(rule.get("frequency", 0)),
            "timeframe": int(rule.get("timeframe", 0)),
        }
    return rules


def timestamp(line):
    return datetime.strptime("2026 " + line[:15], "%Y %b %d %H:%M:%S")


def load_lines():
    lines = []
    for name in LOG_FILES:
        lines += [l for l in (LOGS / name).read_text(encoding="utf-8").splitlines()
                  if l.strip() and not l.startswith("#")]
    return sorted(lines, key=timestamp)  # stable: keeps file order on ties


def report(ok, rule_id, message):
    print(f"{'OK  ' if ok else 'FAIL'} {rule_id}: {message}")
    return not ok


def main():
    rules = load_rules()
    lines = load_lines()
    hits = {rid: [l for l in lines if r["regex"] and r["regex"].search(l)]
            for rid, r in rules.items()}
    failures = 0

    for rid, expected in EXPECTED.items():
        failures += report(len(hits[rid]) == expected, rid,
                           f"{len(hits[rid])} match(es), expected {expected}")

    # A log line must never raise two different single-event rules
    overlaps = [l for l in lines if sum(l in hits[rid] for rid in EXPECTED) > 1]
    failures += report(not overlaps, "all", f"{len(overlaps)} line(s) matched by several rules")

    gtfo = rules["100305"]["regex"]
    ok = all(gtfo.search(l) for l in GTFO_POSITIVE) and not any(gtfo.search(l) for l in GTFO_NEGATIVE)
    failures += report(ok, "100305", "synthetic GTFOBins / legitimate sudo lines")

    # 100302: frequency matches of 100301 from the same source IP within timeframe
    freq, window = rules["100302"]["frequency"], rules["100302"]["timeframe"]
    scans = {}  # source IP -> time the scan threshold was reached
    by_source = {}
    for line in hits["100301"]:
        src = SRC_RE.search(line).group(1)
        times = by_source.setdefault(src, [])
        times.append(timestamp(line))
        if (src not in scans and len(times) >= freq
                and (times[-1] - times[-freq]).total_seconds() <= window):
            scans[src] = times[-1]
    failures += report(list(scans) == ["172.16.0.20"], "100302",
                       f"port scan threshold ({freq} in {window}s) reached by {sorted(scans) or 'nobody'}")

    # 100303: SSH login from the scanning host, after the scan, within timeframe
    window = rules["100303"]["timeframe"]
    pivots = []
    for line in hits["100303"]:
        src, when = FROM_RE.search(line).group(1), timestamp(line)
        if src in scans and 0 <= (when - scans[src]).total_seconds() <= window:
            pivots.append(line)
    failures += report(len(pivots) == 1 and "john from 172.16.0.20" in pivots[0], "100303",
                       f"{len(pivots)} SSH login(s) correlated with the scan, expected 1 (john from 172.16.0.20)")

    # 100308: 100306/100307 less than timeframe after 100305
    window = rules["100308"]["timeframe"]
    escalations = [timestamp(l) for l in hits["100305"]]
    dumps = [l for l in hits["100306"] + hits["100307"]
             if any(0 <= (timestamp(l) - t).total_seconds() <= window for t in escalations)]
    failures += report(len(dumps) == 2, "100308",
                       f"{len(dumps)} credential access event(s) after the sudo shell escape, expected 2")

    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
