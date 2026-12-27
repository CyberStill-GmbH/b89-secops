#!/usr/bin/env python3
"""Evaluate synthetic Ferrispector JSONL events against the DLP rule fields (101110-101136, 102200-102249).

Frequency rules (101114, 101116, 101118, 101120) need wazuh-logtest; this harness checks the base and child
field matches and the most specific rule each event should reach.
"""

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

here = Path(__file__).resolve().parent
root = ET.parse(here.parent / "rules" / "b89_endpoint_rules.xml").getroot()


def fields(rule_id: str) -> dict:
    rule = root.find(f"rule[@id='{rule_id}']")
    if rule is None:
        raise SystemExit(f"Missing DLP rule {rule_id}")
    return {field.attrib["name"]: re.compile(field.text or "") for field in rule.findall("field")}


def matches(rule_id: str, event: dict) -> bool:
    return all(pattern.search(str(event.get(name, ""))) for name, pattern in fields(rule_id).items())


def telemetry(event: dict) -> str:
    """Scan summary and local storage health (101123-101125)."""
    if matches("101123", event):
        return "101124" if matches("101124", event) else "101123"
    return "101125" if matches("101125", event) else ""


def classify(event: dict) -> str:
    if telemetry(event):
        return telemetry(event)
    if matches("101110", event):
        if matches("101132", event):
            return "101132"
        if matches("101112", event):
            return "101128" if matches("101128", event) else "101112"
        if matches("101111", event):
            return "101111"
        return "101110"
    # Cifrado al salir del equipo (101133-101136): 101134 es el hijo «salió sin cifrar» de 101133.
    if matches("101133", event):
        return "101134" if matches("101134", event) else "101133"
    for rule_id in ("101113", "101115", "101117", "101119", "101121", "101122", "101126", "101127", "101129", "101130", "101131",
                    "101135", "101136",
                    "102200", "102201", "102202", "102203", "102204", "102205",
                    "102206", "102207", "102208", "102209", "102210", "102211", "102212", "102213",
                    "102214", "102215", "102216", "102217", "102218", "102219", "102220", "102221",
                    "102222", "102223", "102224", "102225"):
        if matches(rule_id, event):
            return rule_id
    return "-"


expected = [line.strip() for line in (here / "dlp-expected-rules.txt").read_text().splitlines() if line.strip()]
events = [json.loads(line) for line in (here / "dlp-cases.jsonl").read_text().splitlines() if line.strip()]
if len(events) != len(expected):
    raise SystemExit(f"Fixture count mismatch: {len(events)} events / {len(expected)} expectations")

failures = 0
for index, (event, wanted) in enumerate(zip(events, expected), start=1):
    got = classify(event)
    if got != wanted:
        failures += 1
        print(f"case {index:02d}: expected {wanted}, got {got}")
if failures:
    sys.exit(1)
print(f"PASS: {len(expected)} synthetic Ferrispector cases reach the expected DLP rule")
