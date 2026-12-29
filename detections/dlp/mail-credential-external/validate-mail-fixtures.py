#!/usr/bin/env python3
"""Evalúa fixtures JSONL de correo RabbitDLP contra las reglas 101160-101162, sin Wazuh."""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = ET.parse(HERE / "rule.xml").getroot()


def fields(rule_id: str) -> dict:
    rule = ROOT.find(f"rule[@id='{rule_id}']")
    if rule is None:
        raise SystemExit(f"falta la regla {rule_id}")
    return {field.attrib["name"]: re.compile(field.text or "") for field in rule.findall("field")}


def matches(rule_id: str, event: dict) -> bool:
    return all(pattern.search(str(event.get(name, ""))) for name, pattern in fields(rule_id).items())


def classify(event: dict) -> str:
    for rule_id in ("101161", "101160", "101162"):
        if matches(rule_id, event):
            return rule_id
    return "-"


def main() -> int:
    fixtures = HERE / "fixtures.jsonl"
    expected = HERE / "expected.txt"
    events = [json.loads(line) for line in fixtures.read_text(encoding="utf-8").splitlines() if line.strip()]
    wants = [line.strip() for line in expected.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(events) != len(wants):
        print(f"fixtures {len(events)} != expected {len(wants)}", file=sys.stderr)
        return 1
    failed = 0
    for index, (event, want) in enumerate(zip(events, wants), start=1):
        got = classify(event)
        if got != want:
            print(f"caso {index}: esperado {want}, obtuvo {got}", file=sys.stderr)
            failed += 1
        forbidden = {
            "subject", "body", "content", "path", "filepath", "file_path",
            "filename", "attachment", "attachments", "data",
        }
        leaked = forbidden & {str(key).lower() for key in event}
        if leaked:
            print(f"caso {index}: el fixture persistido lleva {sorted(leaked)}", file=sys.stderr)
            failed += 1
    if failed:
        return 1
    print(f"PASS {len(events)} casos de correo DLP")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
