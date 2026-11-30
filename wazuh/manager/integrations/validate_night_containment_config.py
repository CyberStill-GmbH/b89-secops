#!/usr/bin/env python3
"""Fail-closed validation for the dedicated Wazuh night-containment integration."""
from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

INTEGRATION_NAME = "custom-b89-night-containment"
API_PATH = "/api/soar/cloudflare/night-containment/dispatch"


def validate_hostname(hostname: str) -> None:
    if len(hostname) > 253 or not hostname or hostname != hostname.strip():
        raise ValueError("invalid SOC hostname")
    if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
               for label in hostname.rstrip(".").split(".")):
        raise ValueError("invalid SOC hostname")


def render_and_validate(template: Path, hostname: str) -> ET.Element:
    validate_hostname(hostname)
    rendered = template.read_text(encoding="utf-8").replace("${SOC_HOSTNAME}", hostname)
    if "${SOC_HOSTNAME}" in rendered:
        raise ValueError("unresolved template variable")
    root = ET.fromstring(rendered)
    items = [node for node in root.findall("integration") if node.findtext("name") == INTEGRATION_NAME]
    if len(items) != 1:
        raise ValueError("expected exactly one dedicated integration")
    item = items[0]
    if item.findtext("hook_url") != f"https://{hostname}{API_PATH}":
        raise ValueError("dispatch URL must use HTTPS and the exact endpoint")
    if item.findtext("api_key") != "B89_NIGHT_CONTAINMENT_V1":
        raise ValueError("fixed non-secret API marker is required")
    if item.findtext("rule_id") != "101517":
        raise ValueError("integration must filter exact rule 101517")
    if item.findtext("alert_format") != "json":
        raise ValueError("JSON alert format is required")
    if item.find("group") is not None or item.find("level") is not None:
        raise ValueError("broad group/level filters are prohibited")
    return item


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: validate_night_containment_config.py TEMPLATE SOC_HOSTNAME", file=sys.stderr)
        return 2
    try:
        render_and_validate(Path(argv[1]), argv[2])
    except (OSError, ValueError, ET.ParseError) as error:
        print(f"invalid night containment integration: {error}", file=sys.stderr)
        return 1
    print("night containment integration valid: exact rule 101517; HTTPS dispatch; no broad filters")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
