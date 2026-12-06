#!/usr/bin/env python3
"""Build mitre/layer.json (MITRE ATT&CK Navigator layer) from the README.

Reads the *Scenarios* table of the main README.md, extracts the technique IDs
(Txxxx or Txxxx.xxx) and the status of each scenario, then writes a layer that
colours every covered technique:

- green  = covered by at least one ✅ Complete scenario
- yellow = covered only by 🚧 In progress scenarios

Standard library only. Run from anywhere:

    python3 tools/build_navigator_layer.py          # (re)write mitre/layer.json
    python3 tools/build_navigator_layer.py --check  # exit 1 if the layer is stale
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
LAYER = ROOT / "mitre" / "layer.json"

REPO_URL = "https://github.com/nicomagne977/SOC-Analyst-Lab"
BRANCH = "master"

COMPLETE, IN_PROGRESS = "complete", "in progress"
COLORS = {COMPLETE: "#8ec843", IN_PROGRESS: "#fcdf4f"}
LABELS = {COMPLETE: "Complete scenario", IN_PROGRESS: "Scenario in progress"}

TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")


def split_row(line):
    """Split a Markdown table row into stripped cells."""
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def read_scenarios_table(text):
    """Return the rows of the table under '## Scenarios' as dicts."""
    lines = text.splitlines()
    try:
        start = next(i for i, l in enumerate(lines) if l.strip().lower() == "## scenarios")
    except StopIteration:
        sys.exit("README.md: '## Scenarios' section not found")

    table = []
    for line in lines[start + 1:]:
        if line.startswith("#"):
            break
        if line.lstrip().startswith("|"):
            table.append(line)
        elif table:
            break
    if len(table) < 3:
        sys.exit("README.md: Scenarios table not found or empty")

    header = [h.lower() for h in split_row(table[0])]
    rows = []
    for line in table[2:]:  # skip header and separator
        cells = split_row(line)
        rows.append(dict(zip(header, cells)))
    return rows


def parse_status(cell):
    lowered = cell.lower()
    if "complete" in lowered:
        return COMPLETE
    if "in progress" in lowered:
        return IN_PROGRESS
    sys.exit(f"README.md: unknown scenario status {cell!r}")


def parse_scenario(row):
    for column in ("#", "scenario", "mitre att&ck", "status"):
        if column not in row:
            sys.exit(f"README.md: column {column!r} missing from the Scenarios table")

    number_cell = row["#"]
    link = LINK_RE.search(number_cell)
    number = link.group(1) if link else number_cell
    path = link.group(2) if link else ""
    name = re.split(r"<br\s*/?>", row["scenario"])[0].strip()

    # Drop link targets: attack.mitre.org/techniques/T1110/001/ would yield T1110.
    mitre_text = LINK_RE.sub(lambda m: m.group(1), row["mitre att&ck"])
    techniques = sorted(set(TECHNIQUE_RE.findall(mitre_text)))
    if not techniques:
        sys.exit(f"README.md: no ATT&CK technique found for scenario {number}")

    url = f"{REPO_URL}/tree/{BRANCH}/{path.strip('/')}" if path else REPO_URL
    return {
        "number": number,
        "name": name,
        "url": url,
        "status": parse_status(row["status"]),
        "techniques": techniques,
    }


def technique_key(technique_id):
    parent, _, sub = technique_id[1:].partition(".")
    return (int(parent), int(sub or 0))


def build_layer(scenarios):
    coverage = {}
    for scenario in scenarios:
        for technique_id in scenario["techniques"]:
            coverage.setdefault(technique_id, []).append(scenario)

    techniques = []
    for technique_id in sorted(coverage, key=technique_key):
        covering = coverage[technique_id]
        status = COMPLETE if any(s["status"] == COMPLETE for s in covering) else IN_PROGRESS
        techniques.append({
            "techniqueID": technique_id,
            "score": 2 if status == COMPLETE else 1,
            "color": COLORS[status],
            "comment": "; ".join(
                f"Scenario {s['number']} — {s['name']} ({LABELS[s['status']].lower()}): {s['url']}"
                for s in covering
            ),
            "enabled": True,
            "links": [
                {"label": f"Scenario {s['number']} — {s['name']}", "url": s["url"]}
                for s in covering
            ],
        })

    return {
        "name": "SOC Analyst Lab — detection coverage",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Techniques covered by the SOC Analyst Lab scenarios. Generated from the "
            "Scenarios table of README.md by tools/build_navigator_layer.py — do not edit by hand. "
            + REPO_URL
        ),
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "max",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
            "expandedSubtechniques": "annotated",
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ffffff", "#8ec843"], "minValue": 0, "maxValue": 2},
        "legendItems": [
            {"label": LABELS[COMPLETE], "color": COLORS[COMPLETE]},
            {"label": LABELS[IN_PROGRESS], "color": COLORS[IN_PROGRESS]},
        ],
        "metadata": [{"name": "source", "value": f"{REPO_URL}/blob/{BRANCH}/README.md"}],
        "links": [{"label": "SOC Analyst Lab", "url": REPO_URL}],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


def render(layer):
    return json.dumps(layer, indent=2, ensure_ascii=False) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="do not write; exit 1 if mitre/layer.json is out of date")
    args = parser.parse_args()

    rows = read_scenarios_table(README.read_text(encoding="utf-8"))
    scenarios = [parse_scenario(row) for row in rows]
    content = render(build_layer(scenarios))

    relative = LAYER.relative_to(ROOT)
    if args.check:
        current = LAYER.read_text(encoding="utf-8") if LAYER.exists() else ""
        if current != content:
            print(f"{relative} is out of date: run python3 tools/build_navigator_layer.py")
            return 1
        print(f"{relative} is up to date")
        return 0

    LAYER.parent.mkdir(exist_ok=True)
    LAYER.write_text(content, encoding="utf-8")
    covered = len(json.loads(content)["techniques"])
    print(f"Wrote {relative}: {len(scenarios)} scenarios, {covered} techniques")
    return 0


if __name__ == "__main__":
    sys.exit(main())
