"""Tests for tools/build_timeline.py on small synthetic logs.

Run: python3 -m pytest -q   (or: python3 -m unittest discover -s tests)
"""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import build_timeline as bt  # noqa: E402


def make_scenario(root, logs, rules, name="09-test"):
    """Create incidents/<name>/ with log files and timeline_rules.json."""
    scenario = Path(root) / name
    (scenario / "logs").mkdir(parents=True)
    log_entries = []
    for file_name, content, extra in logs:
        (scenario / "logs" / file_name).write_text(content, encoding="utf-8")
        log_entries.append({"file": f"logs/{file_name}", **extra})
    config = {"title": "Test", "year": 2025, "logs": log_entries, "rules": rules}
    (scenario / bt.RULES_NAME).write_text(json.dumps(config), encoding="utf-8")
    return scenario


def table_rows(markdown):
    return [line for line in markdown.splitlines()
            if line.startswith("| ") and not line.startswith("| Time")]


LOGIN = {"pattern": "Accepted password for (?P<user>\\S+)", "event": "login {user}",
         "technique": "T1021.004", "phase": "Lateral Movement"}
SCAN = {"pattern": "BLOCK SRC=(?P<src>\\S+)", "event": "scan from {src}",
        "technique": "T1046", "phase": "Discovery",
        "group_by": ["src"], "group_window": 10}


class ParseLineTest(unittest.TestCase):
    def test_syslog_line_uses_year_and_offset(self):
        tz = bt.parse_offset("+02:00")
        when, host, program = bt.parse_line(
            "May 28 16:02:09 web01 sshd[12]: hello", 2025, tz, "syslog")
        self.assertEqual(when, datetime(2025, 5, 28, 14, 2, 9, tzinfo=timezone.utc))
        self.assertEqual((host, program), ("web01", "sshd"))

    def test_iso_line_keeps_its_own_offset(self):
        when, host, _ = bt.parse_line(
            "2025-05-28T16:02:09-05:00 db01 kernel: x", 2025, timezone.utc, "syslog")
        self.assertEqual(when, datetime(2025, 5, 28, 21, 2, 9, tzinfo=timezone.utc))
        self.assertEqual(host, "db01")

    def test_audit_clock(self):
        line = ('May 28 18:02:09 h audit[1]: type=EXECVE '
                'msg=audit(1748448129.512:1201): argc=1 a0="id"')
        when, _, _ = bt.parse_line(line, 2025, timezone.utc, "audit")
        self.assertEqual(when, datetime(2025, 5, 28, 16, 2, 9, 512000, tzinfo=timezone.utc))
        when, _, _ = bt.parse_line(line, 2025, timezone.utc, "syslog")
        self.assertEqual(when.hour, 18)

    def test_unreadable_lines_are_ignored(self):
        for line in ("", "# comment", "garbage without date",
                     "Foo 28 16:02:09 h x: y", "Feb 30 10:00:00 h x: y"):
            self.assertIsNone(bt.parse_line(line, 2025, timezone.utc, "syslog"), line)

    def test_invalid_offset(self):
        with self.assertRaises(bt.RulesError):
            bt.parse_offset("Europe/Paris")


class BuildTimelineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_chronological_order_across_files(self):
        scenario = make_scenario(self.root, [
            ("b.log", "May 28 10:00:05 h sshd[1]: Accepted password for bob\n", {}),
            ("a.log", "May 28 10:00:01 h sshd[1]: Accepted password for alice\n"
                      "May 28 10:00:09 h sshd[1]: Accepted password for carol\n", {}),
        ], [LOGIN])
        rows = table_rows(bt.build_timeline(scenario))
        self.assertEqual([r.split(" | ")[2] for r in rows],
                         ["login alice", "login bob", "login carol"])

    def test_time_zones_are_normalised_to_utc(self):
        # 12:00 in Paris summer time (+02:00) happens BEFORE 10:30 UTC.
        scenario = make_scenario(self.root, [
            ("utc.log", "May 28 10:30:00 h sshd[1]: Accepted password for utc\n",
             {"utc_offset": "+00:00"}),
            ("paris.log", "May 28 12:00:00 h sshd[1]: Accepted password for paris\n",
             {"utc_offset": "+02:00"}),
            ("iso.log", "2025-05-28T06:15:00-04:00 h sshd[1]: Accepted password for ny\n", {}),
        ], [LOGIN])
        rows = table_rows(bt.build_timeline(scenario))
        self.assertTrue(rows[0].startswith("| 10:00:00 |") and "login paris" in rows[0])
        self.assertTrue(rows[1].startswith("| 10:15:00 |") and "login ny" in rows[1])
        self.assertTrue(rows[2].startswith("| 10:30:00 |") and "login utc" in rows[2])

    def test_unreadable_and_unmatched_lines_are_skipped(self):
        scenario = make_scenario(self.root, [
            ("a.log", "# header comment\n\nthis line has no timestamp\n"
                      "May 28 10:00:00 h cron[1]: nothing interesting\n"
                      "May 28 10:00:01 h sshd[1]: Accepted password for alice\n", {}),
        ], [LOGIN])
        markdown = bt.build_timeline(scenario)
        self.assertEqual(len(table_rows(markdown)), 1)
        self.assertIn("1 kept out of 2 timestamped lines (1 unreadable line ignored)", markdown)

    def test_repeated_events_are_merged(self):
        lines = "".join(f"May 28 10:00:0{i} h kernel: BLOCK SRC=10.0.0.5\n" for i in range(5))
        lines += "May 28 10:00:30 h kernel: BLOCK SRC=10.0.0.5\n"   # beyond the window
        lines += "May 28 10:00:31 h kernel: BLOCK SRC=10.0.0.9\n"   # other source
        scenario = make_scenario(self.root, [("k.log", lines, {})], [SCAN])
        rows = table_rows(bt.build_timeline(scenario))
        self.assertEqual(len(rows), 3)
        self.assertIn("10:00:00 → 10:00:04", rows[0])
        self.assertIn("scan from 10.0.0.5 (× 5)", rows[0])
        self.assertIn("scan from 10.0.0.5 |", rows[1])
        self.assertIn("scan from 10.0.0.9 |", rows[2])

    def test_first_matching_rule_wins_and_files_filter(self):
        special = dict(LOGIN, pattern="Accepted password for root", event="ROOT login",
                       files=["logs/a.log"])
        scenario = make_scenario(self.root, [
            ("a.log", "May 28 10:00:01 h sshd[1]: Accepted password for root\n", {}),
            ("b.log", "May 28 10:00:02 h sshd[1]: Accepted password for root\n", {}),
        ], [special, LOGIN])
        rows = table_rows(bt.build_timeline(scenario))
        self.assertIn("ROOT login", rows[0])
        self.assertIn("login root", rows[1])

    def test_technique_links_and_pipes_escaped(self):
        rule = dict(LOGIN, event="cmd a|b {user}", technique=["T1003.008", "T1046"])
        scenario = make_scenario(self.root, [
            ("a.log", "May 28 10:00:01 h sshd[1]: Accepted password for x\n", {})], [rule])
        row = table_rows(bt.build_timeline(scenario))[0]
        self.assertIn("cmd a\\|b x", row)
        self.assertIn("[T1003.008](https://attack.mitre.org/techniques/T1003/008/)", row)

    def test_invalid_rules_are_reported(self):
        for bad in ({"pattern": "(", "event": "x", "phase": "p"},
                    {"pattern": "x", "event": "x", "phase": "p", "technique": "1046"},
                    {"pattern": "x", "event": "x", "phase": "p", "files": ["logs/zz.log"]},
                    {"pattern": "x", "event": "x"}):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as root:
                scenario = make_scenario(root, [("a.log", "May 28 10:00:01 h x: x\n", {})], [bad])
                with self.assertRaises(bt.RulesError):
                    bt.build_timeline(scenario)

    def test_find_scenarios(self):
        make_scenario(self.root, [("a.log", "", {})], [LOGIN], name="03-lateral")
        make_scenario(self.root, [("a.log", "", {})], [LOGIN], name="12-other")
        incidents = Path(self.root)
        self.assertEqual([p.name for p in bt.find_scenarios("3", incidents)], ["03-lateral"])
        self.assertEqual([p.name for p in bt.find_scenarios("03-lateral", incidents)],
                         ["03-lateral"])
        self.assertEqual(len(bt.find_scenarios(None, incidents)), 2)
        self.assertEqual(bt.find_scenarios("7", incidents), [])


class RepositoryTimelinesTest(unittest.TestCase):
    """The committed report/timeline.md files must match the logs and rules."""

    def test_committed_timelines_are_up_to_date(self):
        scenarios = bt.find_scenarios(None)
        self.assertTrue(scenarios, "no timeline_rules.json in incidents/")
        for scenario in scenarios:
            with self.subTest(scenario=scenario.name):
                current = (scenario / bt.OUTPUT).read_text(encoding="utf-8")
                self.assertEqual(current, bt.build_timeline(scenario),
                                 "run python3 tools/build_timeline.py")

    def test_scenario_03_key_events(self):
        scenario = bt.find_scenarios("03")[0]
        markdown = bt.build_timeline(scenario)
        rows = table_rows(markdown)
        times = [r.split(" | ")[0].strip("| ").split(" ")[0] for r in rows]
        self.assertEqual(times, sorted(times))
        for expected in ("(× 12)", "SSH login as `john` from 172.16.0.20", "sudo -l",
                         "/usr/bin/find", "`/etc/shadow` read as root by `cat`",
                         "Memory of process 702", "203.0.113.50"):
            self.assertTrue(any(expected in r for r in rows), expected)
        # Legitimate activity must not appear
        for noise in ("admin", "198.51.100.23", "224.0.0.251", "unix_chkpwd", "-delete"):
            self.assertFalse(any(noise in r for r in rows), noise)


if __name__ == "__main__":
    unittest.main()
