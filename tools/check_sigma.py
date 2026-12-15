#!/usr/bin/env python3
"""Validate the Sigma rules of each scenario and test their selections against the sample logs.

No external converter needed. Uses PyYAML when available, otherwise a small built-in reader for
the subset of YAML used by these rules. For each rule file it:

  1. checks the required Sigma fields are present (title, id, logsource/correlation, level…);
  2. applies the `detection` selections to the scenario's sample log with a simplified
     substring match (one line = one event) and prints "N events detected, expected M".

This is a lab aid, not a full Sigma engine: the real backend query comes from
`sigma convert`. The substring match only confirms the selection keywords actually fire on the
recorded evidence. Run from anywhere:  python3 tools/check_sigma.py
Exit code 0 if everything matches, 1 otherwise, 2 on error.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Rule file -> (sample log, {rule title: expected substring-match count on the sample})
CASES = {
    "incidents/01-brute-force-ssh/detection/sigma_rule.yml": (
        "incidents/01-brute-force-ssh/logs/auth.log.sample",
        {"SSH Failed Password": 22},
    ),
    "incidents/02-phishing-malware/detection/sigma_rule.yml": (
        "incidents/02-phishing-malware/logs/powershell_events.log",
        {"Reverse Shell via /dev/tcp": 1,
         "Data Exfiltration via curl Upload": 1,
         "Logging Disabled (auditd stopped)": 1},
    ),
}

REQUIRED = ("title", "id", "level")


def load_docs(text):
    """Parse the multi-document YAML. Prefer PyYAML; fall back to a small subset reader."""
    try:
        import yaml
        return [d for d in yaml.safe_load_all(text) if d]
    except ImportError:
        return _mini_yaml(text)


def _mini_yaml(text):
    """Very small YAML reader for the structure used by these rules (2-space indent,
    mappings, lists, mapping-of-lists). Comments and blank lines ignored."""
    docs, cur, stack = [], {}, [(-1, None)]

    def push(doc):
        if doc:
            docs.append(doc)

    lines = text.splitlines()
    i = 0
    cur = {}
    # Split on document markers first.
    chunks, buf = [], []
    for ln in lines:
        if ln.strip() == "---":
            chunks.append(buf); buf = []
        else:
            buf.append(ln)
    chunks.append(buf)

    for chunk in chunks:
        doc = _parse_block([l for l in chunk if l.strip() and not l.lstrip().startswith("#")], 0)
        if doc:
            docs.append(doc)
    return docs


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _scalar(v):
    v = v.strip()
    if len(v) >= 2 and v[0] in "'\"" and v[-1] == v[0]:
        return v[1:-1]
    return v


def _parse_block(lines, base):
    """Parse a block of lines at a given indent into a dict (or list)."""
    result = {}
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        ind = _indent(line)
        if ind != base:
            i += 1
            continue
        stripped = line.strip()
        if stripped.startswith("- "):
            # a list at this level
            items = []
            while i < n and _indent(lines[i]) == base and lines[i].strip().startswith("- "):
                items.append(_scalar(lines[i].strip()[2:]))
                i += 1
            return items
        key, _, rest = stripped.partition(":")
        key = key.strip()
        rest = rest.strip()
        # gather children (deeper indent)
        j = i + 1
        child = []
        while j < n and _indent(lines[j]) > base:
            child.append(lines[j])
            j += 1
        if rest:
            result[key] = _scalar(rest)
        elif child:
            child_base = _indent(child[0])
            result[key] = _parse_block(child, child_base)
        else:
            result[key] = None
        i = j
    return result


def collect_strings(detection):
    """All string literals in the detection block, except the `condition` line."""
    out = []

    def walk(v):
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, list):
            for x in v:
                walk(x)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(x)

    for k, v in (detection or {}).items():
        if k == "condition":
            continue
        walk(v)
    return out


def main():
    total_fail = 0
    for rel, (log_rel, expected) in CASES.items():
        path = ROOT / rel
        print(f"\n=== {rel} ===")
        try:
            docs = load_docs(path.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            print(f"FAIL  cannot parse: {e}")
            total_fail += 1
            continue
        log_lines = [l for l in (ROOT / log_rel).read_text(encoding="utf-8").splitlines()
                     if l.strip() and not l.startswith("#")]
        seen_titles = set()
        for doc in docs:
            title = doc.get("title", "<no title>")
            seen_titles.add(title)
            missing = [f for f in REQUIRED if not doc.get(f)]
            if missing:
                print(f"FAIL  '{title}': missing field(s) {', '.join(missing)}")
                total_fail += 1
                continue
            if "correlation" in doc:
                corr = doc["correlation"]
                ok = bool(corr.get("rules")) and bool(corr.get("condition"))
                print(f"{'OK  ' if ok else 'FAIL'} '{title}': correlation "
                      f"({corr.get('type', '?')}) references {corr.get('rules')}")
                total_fail += not ok
                continue
            if "detection" not in doc:
                print(f"FAIL  '{title}': no detection and no correlation")
                total_fail += 1
                continue
            strings = collect_strings(doc["detection"])
            if not strings:
                print(f"FAIL  '{title}': detection has no match strings")
                total_fail += 1
                continue
            hits = [l for l in log_lines if all(s in l for s in strings)]
            exp = expected.get(title)
            if exp is None:
                print(f"....  '{title}': {len(hits)} events detected (no expected count set)")
                continue
            ok = len(hits) == exp
            print(f"{'OK  ' if ok else 'FAIL'} '{title}': {len(hits)} events detected, expected {exp}")
            total_fail += not ok
        for title, exp in expected.items():
            if title not in seen_titles:
                print(f"FAIL  expected a rule titled '{title}' but none was found")
                total_fail += 1

    print(f"\n{'All Sigma checks passed.' if not total_fail else f'{total_fail} check(s) FAILED.'}")
    return 0 if not total_fail else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)
