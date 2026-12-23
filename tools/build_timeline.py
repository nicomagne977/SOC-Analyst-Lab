#!/usr/bin/env python3
"""Build an incident timeline (Markdown) from the sample logs of a scenario.

For each scenario that has an ``incidents/<scenario>/timeline_rules.json`` file,
this script:

1. reads the log files listed in the rules (``logs/auth.log.sample``…);
2. normalises every timestamp to UTC — syslog lines (``May 28 16:02:09 host
   prog[pid]: msg``) take the year and UTC offset declared for their file,
   ISO 8601 lines (``2025-05-28T16:02:09+02:00 host …``) carry their own
   offset, and auditd lines can use their ``msg=audit(<epoch>…)`` clock;
3. keeps only the lines matched by a rule (pattern → event, ATT&CK technique,
   incident phase) and merges repeated events (scan, brute force, beaconing)
   into a single row;
4. writes ``incidents/<scenario>/report/timeline.md``, sorted chronologically.

Comments, blank lines and lines without a readable timestamp are ignored.
Standard library only. Run from anywhere:

    python3 tools/build_timeline.py              # every scenario with rules
    python3 tools/build_timeline.py 03           # one scenario (number or folder)
    python3 tools/build_timeline.py --check      # exit 1 if a timeline is stale

Rules file format (all keys except ``logs`` and ``rules`` are optional)::

    {
      "title": "Incident 03 — Lateral Movement + Privilege Escalation",
      "year": 2025,                      # syslog lines have no year
      "logs": [
        {"file": "logs/auth.log.sample", "utc_offset": "+00:00",
         "clock": "syslog"}              # or "audit": use msg=audit(epoch)
      ],
      "rules": [
        {"pattern": "Accepted password for (?P<user>\\\\S+) from (?P<ip>\\\\S+)",
         "event": "SSH login as {user} from {ip}",
         "technique": "T1021.004",      # string, list, or "" for none
         "phase": "Lateral Movement",
         "files": ["logs/auth.log.sample"],   # restrict to some logs
         "group_by": ["ip"],            # merge consecutive matches
         "group_window": 120}           # max seconds between merged lines
      ]
    }

The first rule whose pattern matches a line wins. Patterns are Python regular
expressions searched in the whole line; named groups (plus ``host`` and
``program`` taken from the line) can be used in ``event``.
"""
import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INCIDENTS = ROOT / "incidents"
RULES_NAME = "timeline_rules.json"
OUTPUT = Path("report") / "timeline.md"
ATTACK_URL = "https://attack.mitre.org/techniques/"

MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>\S+)\s+(?P<rest>.*)$")
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<rest>.*)$")
PROGRAM_RE = re.compile(r"^(?P<program>[^\s:\[]+)(?:\[\d+\])?:")
AUDIT_CLOCK_RE = re.compile(r"msg=audit\((?P<epoch>\d+(?:\.\d+)?):\d+\)")
OFFSET_RE = re.compile(r"^(?P<sign>[+-])(?P<h>\d{2}):?(?P<m>\d{2})$")
TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class RulesError(Exception):
    """Invalid timeline_rules.json."""


@dataclass
class Line:
    """One log line with a readable timestamp."""
    when: datetime          # timezone-aware, UTC
    host: str
    program: str
    text: str               # the whole raw line
    source: str             # log file label, e.g. "auth.log"
    order: tuple            # (file index, line number): stable tie-break


@dataclass
class Row:
    """One row of the timeline (possibly several merged log lines)."""
    start: datetime
    end: datetime
    source: str
    event: str
    techniques: list
    phase: str
    rule_index: int
    key: tuple
    count: int = 1
    order: tuple = field(default=())


# --- parsing -----------------------------------------------------------------

def parse_offset(value):
    """'+02:00' / '-0500' / 'Z' / 'UTC' → timezone."""
    if value in (None, "", "Z", "UTC", "utc"):
        return timezone.utc
    match = OFFSET_RE.match(value)
    if not match:
        raise RulesError(f"invalid utc_offset {value!r} (expected e.g. '+02:00')")
    delta = timedelta(hours=int(match["h"]), minutes=int(match["m"]))
    return timezone(-delta if match["sign"] == "-" else delta)


def parse_line(raw, year, tz, clock):
    """Return (UTC datetime, host, program) or None if the line is unreadable."""
    line = raw.strip()
    if not line or line.startswith("#"):
        return None

    match = ISO_RE.match(line)
    if match:
        stamp = match["ts"].replace(" ", "T").replace("Z", "+00:00")
        stamp = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", stamp)
        try:
            when = datetime.fromisoformat(stamp)
        except ValueError:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=tz)
    else:
        match = SYSLOG_RE.match(line)
        if not match or match["mon"] not in MONTHS:
            return None
        try:
            hour, minute, second = (int(x) for x in match["time"].split(":"))
            when = datetime(year, MONTHS[match["mon"]], int(match["day"]),
                            hour, minute, second, tzinfo=tz)
        except ValueError:          # Feb 30, 25:00:00…
            return None

    if clock == "audit":
        audit = AUDIT_CLOCK_RE.search(line)
        if audit:
            when = datetime.fromtimestamp(float(audit["epoch"]), tz=timezone.utc)

    program = PROGRAM_RE.match(match["rest"])
    return (when.astimezone(timezone.utc), match["host"],
            program["program"] if program else "")


def source_label(file_name):
    name = Path(file_name).name
    return name[:-len(".sample")] if name.endswith(".sample") else name


def read_lines(scenario_dir, config):
    """Read every log of the scenario. Returns (lines, ignored count)."""
    year = config.get("year", datetime.now(timezone.utc).year)
    lines, ignored = [], 0
    for index, log in enumerate(config["logs"]):
        path = scenario_dir / log["file"]
        if not path.is_file():
            raise RulesError(f"log file not found: {path.relative_to(ROOT)}")
        tz = parse_offset(log.get("utc_offset"))
        clock = log.get("clock", "syslog")
        if clock not in ("syslog", "audit"):
            raise RulesError(f"invalid clock {clock!r} for {log['file']}")
        for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            parsed = parse_line(raw, year, tz, clock)
            if parsed is None:
                if raw.strip() and not raw.strip().startswith("#"):
                    ignored += 1
                continue
            when, host, program = parsed
            lines.append(Line(when, host, program, raw.strip(),
                              source_label(log["file"]), (index, number)))
    return lines, ignored


# --- rules -------------------------------------------------------------------

def load_rules(config):
    """Validate and compile the rules of a timeline_rules.json."""
    if not isinstance(config.get("logs"), list) or not config["logs"]:
        raise RulesError("'logs' must be a non-empty list")
    if not isinstance(config.get("rules"), list) or not config["rules"]:
        raise RulesError("'rules' must be a non-empty list")
    files = {log.get("file") for log in config["logs"]}
    compiled = []
    for index, rule in enumerate(config["rules"]):
        for key in ("pattern", "event", "phase"):
            if not isinstance(rule.get(key), str):
                raise RulesError(f"rule {index + 1}: '{key}' is required")
        try:
            pattern = re.compile(rule["pattern"])
        except re.error as error:
            raise RulesError(f"rule {index + 1}: invalid pattern ({error})") from None
        techniques = rule.get("technique", "")
        techniques = [techniques] if isinstance(techniques, str) else list(techniques)
        techniques = [t for t in techniques if t]
        for technique in techniques:
            if not TECHNIQUE_RE.match(technique):
                raise RulesError(f"rule {index + 1}: invalid technique {technique!r}")
        unknown = set(rule.get("files", [])) - files
        if unknown:
            raise RulesError(f"rule {index + 1}: unknown files {sorted(unknown)}")
        compiled.append({
            "pattern": pattern,
            "event": rule["event"],
            "techniques": techniques,
            "phase": rule["phase"],
            "files": {source_label(f) for f in rule.get("files", [])},
            "group_by": rule.get("group_by"),
            "group_window": rule.get("group_window", 60),
        })
    return compiled


def match_line(line, rules):
    """Return (rule index, rule, event text, group key) or None."""
    for index, rule in enumerate(rules):
        if rule["files"] and line.source not in rule["files"]:
            continue
        found = rule["pattern"].search(line.text)
        if not found:
            continue
        values = {"host": line.host, "program": line.program}
        values.update({k: v for k, v in found.groupdict().items() if v is not None})
        try:
            event = rule["event"].format(**values)
        except (KeyError, IndexError) as error:
            raise RulesError(f"rule {index + 1}: unknown field {error} in 'event'") from None
        key = None
        if rule["group_by"] is not None:
            key = (line.host, line.source) + tuple(values.get(g, "") for g in rule["group_by"])
        return index, rule, event, key
    return None


def build_rows(lines, rules):
    """Match, sort and merge the log lines into timeline rows."""
    rows = []
    open_groups = {}            # (rule index, key) → Row still accepting lines
    for line in sorted(lines, key=lambda l: (l.when, l.order)):
        matched = match_line(line, rules)
        if matched is None:
            continue
        index, rule, event, key = matched
        if key is not None:
            group = open_groups.get((index, key))
            window = timedelta(seconds=rule["group_window"])
            if group is not None and line.when - group.end <= window:
                group.end = line.when
                group.count += 1
                continue
        row = Row(line.when, line.when, f"{line.host} · {line.source}", event,
                  rule["techniques"], rule["phase"], index, key, order=line.order)
        rows.append(row)
        if key is not None:
            open_groups[(index, key)] = row
    return rows


# --- rendering ---------------------------------------------------------------

def format_time(when, with_date):
    return when.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S")


def technique_key(technique_id):
    parent, _, sub = technique_id[1:].partition(".")
    return (int(parent), int(sub or 0))


def technique_links(techniques):
    if not techniques:
        return "—"
    return ", ".join(f"[{t}]({ATTACK_URL}{t.replace('.', '/')}/)" for t in techniques)


def escape(text):
    return text.replace("|", "\\|")


def render(scenario_dir, config, rows, line_count, ignored):
    name = scenario_dir.name
    title = config.get("title", f"Incident {name}")
    dates = sorted({r.start.date() for r in rows} | {r.end.date() for r in rows})
    with_date = len(dates) > 1
    sources = ", ".join(f"`{log['file']}`" for log in config["logs"])

    out = [
        f"# {title} — Timeline",
        "",
        f"> Generated by [`tools/build_timeline.py`](../../../tools/build_timeline.py) from "
        f"{sources} and [`{RULES_NAME}`](../{RULES_NAME}) — do not edit by hand.",
        f"> Regenerate: `python3 tools/build_timeline.py {name.split('-')[0]}` "
        f"· check: `python3 tools/build_timeline.py --check`",
        "",
    ]
    if not rows:
        out += ["No event matched the rules.", ""]
        return "\n".join(out)

    date_note = "" if with_date else f" on {dates[0].isoformat()}"
    out += [
        f"All times are UTC{date_note}. Repeated events (scan, brute force, beaconing) are "
        "merged into one row: *first → last (× number of log lines)*.",
        "",
        "| Time (UTC) | Source | Event | ATT&CK | Phase |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        time = format_time(row.start, with_date)
        event = escape(row.event)
        if row.count > 1:
            time += f" → {format_time(row.end, with_date)}"
            event += f" (× {row.count})"
        out.append(f"| {time} | {row.source} | {event} | "
                   f"{technique_links(row.techniques)} | {row.phase} |")

    first, last = rows[0].start, max(r.end for r in rows)
    minutes, seconds = divmod(int((last - first).total_seconds()), 60)
    techniques = sorted({t for r in rows for t in r.techniques}, key=technique_key)
    phases = list(dict.fromkeys(r.phase for r in rows))
    hosts = sorted({r.source.split(" · ")[0] for r in rows})
    out += [
        "",
        "## Summary",
        "",
        f"- **First event:** {format_time(first, True)} UTC — **last event:** "
        f"{format_time(last, True)} UTC (duration {minutes} min {seconds:02d} s)",
        f"- **Hosts:** {', '.join(f'`{h}`' for h in hosts)}",
        f"- **Phases:** {' → '.join(phases)}",
        f"- **ATT&CK techniques seen:** {technique_links(techniques)}",
        f"- **Log lines:** {sum(r.count for r in rows)} kept out of {line_count} "
        f"timestamped lines ({ignored} unreadable line{'s' if ignored != 1 else ''} ignored)",
        "",
    ]
    return "\n".join(out)


def build_timeline(scenario_dir):
    """Return the Markdown timeline of a scenario folder."""
    rules_path = scenario_dir / RULES_NAME
    try:
        config = json.loads(rules_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise RulesError(f"{RULES_NAME}: invalid JSON ({error})") from None
    rules = load_rules(config)
    lines, ignored = read_lines(scenario_dir, config)
    rows = build_rows(lines, rules)
    return render(scenario_dir, config, rows, len(lines), ignored)


# --- command line ------------------------------------------------------------

def find_scenarios(selector, incidents=INCIDENTS):
    """Scenario folders matching '03', '3', '03-lateral-movement' or a path."""
    with_rules = sorted(p.parent for p in incidents.glob(f"*/{RULES_NAME}"))
    if selector is None:
        return with_rules
    path = Path(selector)
    if (path / RULES_NAME).is_file():
        return [path.resolve()]
    wanted = selector.strip("/").split("/")[-1]
    number = wanted.split("-")[0]
    matches = [p for p in with_rules
               if p.name == wanted or (number.isdigit() and p.name.split("-")[0].lstrip("0")
                                       == number.lstrip("0"))]
    return matches


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scenario", nargs="?",
                        help="scenario number or folder (default: every scenario with rules)")
    parser.add_argument("--check", action="store_true",
                        help="do not write; exit 1 if a timeline is out of date")
    parser.add_argument("--stdout", action="store_true",
                        help="print the timeline instead of writing it")
    args = parser.parse_args(argv)

    scenarios = find_scenarios(args.scenario)
    if not scenarios:
        print(f"no scenario with {RULES_NAME} matches {args.scenario!r}"
              if args.scenario else f"no incidents/*/{RULES_NAME} found", file=sys.stderr)
        return 2

    stale = 0
    for scenario_dir in scenarios:
        try:
            content = build_timeline(scenario_dir)
        except RulesError as error:
            print(f"{scenario_dir.name}: {error}", file=sys.stderr)
            return 2
        target = scenario_dir / OUTPUT
        try:
            relative = target.relative_to(ROOT)
        except ValueError:
            relative = target
        if args.stdout:
            print(content, end="")
        elif args.check:
            current = target.read_text(encoding="utf-8") if target.exists() else ""
            if current != content:
                print(f"{relative} is out of date: run python3 tools/build_timeline.py "
                      f"{scenario_dir.name.split('-')[0]}")
                stale += 1
            else:
                print(f"{relative} is up to date")
        else:
            target.parent.mkdir(exist_ok=True)
            target.write_text(content, encoding="utf-8")
            rows = sum(1 for l in content.splitlines() if l.startswith("| ") and "Time (UTC)" not in l)
            print(f"Wrote {relative}: {rows} events")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
