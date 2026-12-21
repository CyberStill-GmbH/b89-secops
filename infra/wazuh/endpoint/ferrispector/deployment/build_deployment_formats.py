#!/usr/bin/env python3
"""Orquesta los formatos de despliegue de la fase 4 sin publicar una release."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_linux_native  # noqa: E402
import build_msi  # noqa: E402
import generate_repo_metadata  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build RabbitDLP deployment formats")
    parser.add_argument("--linux-package", help="Linux ZIP used to build .deb and .rpm")
    parser.add_argument("--windows-package", help="Windows ZIP wrapped by the MSI")
    parser.add_argument("--output", required=True)
    parser.add_argument("--architecture", choices=("x64", "arm64"), default="x64")
    parser.add_argument("--skip-msi", action="store_true")
    args = parser.parse_args(argv)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)

    jamf_src = HERE / "jamf"
    jamf_dst = output / "jamf"
    if jamf_dst.exists():
        shutil.rmtree(jamf_dst)
    shutil.copytree(jamf_src, jamf_dst)

    native = output / "native"
    if args.linux_package:
        build_linux_native.build_deb(
            Path(args.linux_package), native, args.architecture, build_linux_native.contract.PRODUCT_VERSION
        )
        build_linux_native.build_rpm(
            Path(args.linux_package), native, args.architecture, build_linux_native.contract.PRODUCT_VERSION
        )
        generate_repo_metadata.generate(native, output / "repos")

    if args.windows_package and not args.skip_msi:
        build_msi.build_msi(Path(args.windows_package), output / "RabbitDLP.msi")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
