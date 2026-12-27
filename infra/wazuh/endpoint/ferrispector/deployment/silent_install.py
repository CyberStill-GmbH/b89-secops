#!/usr/bin/env python3
"""Instalación silenciosa para MDM: lee la clave de un archivo o del entorno.

No acepta la clave como argumento. El modo --dry-run resuelve la clave y
describe el plan sin tocar el equipo, para que CI pueda probar el contrato.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import enrollment_token as tokens  # noqa: E402

ENDPOINT = HERE.parent


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Silent RabbitDLP install for MDM. The enrollment token is never a flag."
    )
    parser.add_argument("--package", help="Verified RabbitDLP ZIP for this OS and architecture")
    parser.add_argument("--watch-root", action="append", default=[], dest="watch_roots")
    parser.add_argument("--control-plane-url")
    parser.add_argument("--wazuh-manager")
    parser.add_argument("--token-file", help="Path to the MDM-supplied enrollment token file")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--enrollment-token", help=argparse.SUPPRESS)
    return parser


def _https_url(url: str) -> str:
    value = url.strip().rstrip("/")
    if not value.startswith("https://") or "@" in value or "?" in value or "#" in value:
        raise ValueError("control plane URL must be HTTPS without user, query, or fragment")
    return value


def plan(args: argparse.Namespace) -> tuple[dict[str, str], str]:
    if args.enrollment_token:
        raise ValueError("enrollment token must not be passed on the command line")
    token, source = tokens.resolve_token(token_file=args.token_file)
    url = args.control_plane_url or os.environ.get("RABBITDLP_CONTROL_PLANE_URL", "")
    if not url:
        raise ValueError("control plane URL is required")
    url = _https_url(url)
    roots = list(args.watch_roots)
    env_root = os.environ.get("RABBITDLP_WATCH_ROOT", "").strip()
    if env_root:
        roots.append(env_root)
    if not roots:
        raise ValueError("at least one --watch-root is required")
    package = args.package or os.environ.get("RABBITDLP_PACKAGE", "")
    summary = {
        "token_source": source,
        "token_present": "true",
        "control_plane_url": url,
        "watch_roots": ",".join(roots),
        "package": package,
        "wazuh_manager": args.wazuh_manager or os.environ.get("RABBITDLP_WAZUH_MANAGER", ""),
    }
    return summary, token


def _unix_install(args: argparse.Namespace, token: str, url: str) -> int:
    installer = ENDPOINT / "install-unix-endpoint.sh"
    if args.package and Path(args.package).is_dir():
        installer = Path(args.package) / "install-unix-endpoint.sh"
    if not installer.is_file():
        raise ValueError("install-unix-endpoint.sh is missing")
    token_path = tokens.write_one_shot_token_file(token)
    tokens.consume_environment_token()
    command = ["sh", str(installer), "install"]
    for root in args.watch_roots:
        command.extend(["--watch-root", root])
    command.extend(["--control-plane-url", url])
    command.extend(["--enrollment-token-file", str(token_path)])
    try:
        completed = subprocess.run(command, check=False)
        return completed.returncode
    finally:
        if token_path.exists():
            token_path.unlink()


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    token = None
    try:
        summary, token = plan(args)
        if args.dry_run:
            for key in (
                "token_source",
                "token_present",
                "control_plane_url",
                "watch_roots",
                "package",
                "wazuh_manager",
            ):
                print(f"{key}={summary[key]}")
            return 0
        if os.name == "nt":
            raise ValueError("on Windows run silent-install-windows.ps1")
        if os.geteuid() != 0:
            raise ValueError("silent install requires root")
        return _unix_install(args, token, summary["control_plane_url"])
    except tokens.TokenError as exc:
        print(tokens.redact(str(exc), token), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(tokens.redact(str(exc), token), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
