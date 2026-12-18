#!/usr/bin/env python3
"""Comprueba que la copia de endpoint RabbitDLP en b89-secops permanece congelada.

El código canónico vive en CyberStill-GmbH/ferrispector. Cualquier cambio bajo
``infra/wazuh/endpoint/ferrispector/`` debe fallar hasta levantar el freeze.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
FROZEN_TREE = ROOT / "infra" / "wazuh" / "endpoint" / "ferrispector"
LOCK_FILE = ROOT / "infra" / "wazuh" / "endpoint" / "ferrispector.frozen.sha256"


def tree_digest(directory: pathlib.Path) -> str:
    hasher = hashlib.sha256()
    files = sorted(
        path
        for path in directory.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    )
    if not files:
        raise SystemExit(f"Frozen tree is empty: {directory}")
    for path in files:
        relative = path.relative_to(directory).as_posix()
        hasher.update(relative.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(hashlib.sha256(path.read_bytes()).digest())
    return hasher.hexdigest()


def main() -> int:
    expected = LOCK_FILE.read_text(encoding="utf-8").strip().split()[0]
    actual = tree_digest(FROZEN_TREE)
    if actual != expected:
        print(
            "RabbitDLP endpoint copy is frozen. "
            f"{FROZEN_TREE.relative_to(ROOT)} digest {actual} does not match lock {expected}. "
            "Change the canonical tree in CyberStill-GmbH/ferrispector, or lift the freeze on purpose.",
            file=sys.stderr,
        )
        return 1
    print(f"RabbitDLP endpoint copy matches freeze lock {expected}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
