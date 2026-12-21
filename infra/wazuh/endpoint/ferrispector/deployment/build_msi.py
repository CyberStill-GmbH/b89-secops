#!/usr/bin/env python3
"""Construye el MSI de RabbitDLP con WiX. Si WiX no está, falla sin inventar un MSI."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
WXS = HERE / "wix" / "RabbitDLP.wxs"
ENDPOINT = HERE.parent
sys.path.insert(0, str(ENDPOINT))
import package_contract as contract  # noqa: E402

MISSING_WIX = (
    "WiX is required to build the RabbitDLP MSI. Install the WiX toolset "
    "(`dotnet tool install --global wix`) and retry. This builder will not "
    "write a substitute MSI."
)


def find_wix() -> list[str] | None:
    configured = os.environ.get("RABBITDLP_WIX", "").strip()
    if configured:
        return configured.split()
    wix = shutil.which("wix")
    if wix:
        return [wix]
    return None


def build_msi(package: Path, output: Path, *, version: str = contract.PRODUCT_VERSION) -> Path:
    wix = find_wix()
    if not wix:
        if output.exists():
            output.unlink()
        raise SystemExit(MISSING_WIX)
    if not WXS.is_file():
        raise SystemExit(f"WiX source is missing: {WXS}")
    if not package.is_file():
        raise SystemExit(f"package ZIP is missing: {package}")

    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()

    with tempfile.TemporaryDirectory(prefix="rabbitdlp-msi-") as temporary:
        payload = Path(temporary)
        shutil.copyfile(HERE / "silent-install-windows.ps1", payload / "silent-install-windows.ps1")
        shutil.copyfile(HERE / "silent_install.py", payload / "silent_install.py")
        shutil.copyfile(HERE / "enrollment_token.py", payload / "enrollment_token.py")
        shutil.copyfile(package, payload / "payload.zip")
        command = [
            *wix,
            "build",
            str(WXS),
            "-d",
            f"ProductVersion={version}",
            "-d",
            f"PayloadDir={payload}",
            "-o",
            str(output),
        ]
        completed = subprocess.run(command, check=False, capture_output=True, text=True)
        if completed.returncode != 0 or not output.is_file():
            if output.exists():
                output.unlink()
            detail = (completed.stderr or completed.stdout or "").strip()
            raise SystemExit(f"WiX failed to produce an MSI. {detail}".strip())
    magic = output.read_bytes()[:8]
    if magic != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        output.unlink()
        raise SystemExit("WiX output is not an MSI compound file")
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the RabbitDLP MSI with WiX")
    parser.add_argument("--package", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--version", default=contract.PRODUCT_VERSION)
    args = parser.parse_args(argv)
    try:
        built = build_msi(Path(args.package), Path(args.output), version=args.version)
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(f"built {built}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
