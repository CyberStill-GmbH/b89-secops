#!/usr/bin/env python3
"""Descarga la release fijada de RabbitDLP y verifica SHA256SUMS y attestations.

La imagen de la API ya no construye paquetes. Este script obtiene
``rabbitdlp-v1.3.0`` de ``CyberStill-GmbH/ferrispector``, comprueba cada activo
contra ``SHA256SUMS`` y exige ``gh attestation verify``. Si falta la release,
un activo, un instalador o la attestation, termina con error.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any, Callable, Mapping
from urllib.parse import quote

PINNED_TAG = "rabbitdlp-v1.3.0"
PINNED_REPO = "CyberStill-GmbH/ferrispector"
GITHUB_API = "https://api.github.com"
USER_AGENT = "b89-secops-rabbitdlp-fetch"
SHA256SUMS = "SHA256SUMS"
RELEASE_MANIFEST = "release-manifest.json"
SBOM_FILE = "rabbitdlp-sbom.cdx.json"
INSTALLERS = (
    "RabbitDLP-Setup-windows-x64.exe",
    "RabbitDLP-Setup-windows-arm64.exe",
    "RabbitDLP-Setup-macos-x64.pkg",
    "RabbitDLP-Setup-macos-arm64.pkg",
    "RabbitDLP-Setup-linux-x64.run",
    "RabbitDLP-Setup-linux-arm64.run",
)
ATTESTED_NAMES = (RELEASE_MANIFEST, SBOM_FILE)
DOCKER_TOKEN_PATH = pathlib.Path("/run/secrets/github_token")

UrlOpen = Callable[..., Any]
AttestationVerifier = Callable[[pathlib.Path], None]


class ReleaseFetchError(RuntimeError):
    """Fallo claro al obtener o verificar la release fijada."""


def github_token() -> str | None:
    for key in ("GH_TOKEN", "GITHUB_TOKEN", "RABBITDLP_GITHUB_TOKEN"):
        value = os.environ.get(key, "").strip()
        if value:
            return value
    if DOCKER_TOKEN_PATH.is_file():
        value = DOCKER_TOKEN_PATH.read_text(encoding="utf-8").strip()
        if value:
            return value
    return None


def _headers(token: str | None, *, accept: str) -> dict[str, str]:
    headers = {
        "Accept": accept,
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _read_json(url: str, token: str | None, opener: UrlOpen) -> Any:
    request = urllib.request.Request(url, headers=_headers(token, accept="application/vnd.github+json"))
    try:
        with opener(request, timeout=60) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise ReleaseFetchError(
            f"GitHub API {error.code} for {url}: {error.reason}"
        ) from error
    except urllib.error.URLError as error:
        raise ReleaseFetchError(f"GitHub API request failed for {url}: {error.reason}") from error


def find_pinned_release(
    *,
    repo: str = PINNED_REPO,
    tag: str = PINNED_TAG,
    token: str | None = None,
    opener: UrlOpen = urllib.request.urlopen,
) -> dict[str, Any]:
    """Localiza la release fijada, incluida una draft si hay token."""
    tagged = f"{GITHUB_API}/repos/{repo}/releases/tags/{quote(tag)}"
    try:
        release = _read_json(tagged, token, opener)
        if isinstance(release, dict) and release.get("tag_name") == tag:
            return release
    except ReleaseFetchError as error:
        if "GitHub API 404" not in str(error):
            raise

    # Las drafts no aparecen en /releases/tags; hay que listarlas con token.
    if not token:
        raise ReleaseFetchError(
            f"RabbitDLP release {tag} was not found in {repo}. "
            "The API image cannot download packages until that release exists. "
            "Draft releases also need GH_TOKEN or GITHUB_TOKEN with contents:read on that repository."
        )

    page = 1
    while page <= 10:
        listing = _read_json(
            f"{GITHUB_API}/repos/{repo}/releases?per_page=100&page={page}",
            token,
            opener,
        )
        if not isinstance(listing, list) or not listing:
            break
        for item in listing:
            if isinstance(item, dict) and item.get("tag_name") == tag:
                return item
        if len(listing) < 100:
            break
        page += 1

    raise ReleaseFetchError(
        f"RabbitDLP release {tag} was not found in {repo}. "
        "The API image cannot download packages until that release exists."
    )


def _asset_download_url(asset: Mapping[str, Any]) -> str:
    url = asset.get("url") or asset.get("browser_download_url")
    if not isinstance(url, str) or not url:
        name = asset.get("name", "<unnamed>")
        raise ReleaseFetchError(f"Release asset {name} has no download URL.")
    return url


def download_release_assets(
    release: Mapping[str, Any],
    destination: pathlib.Path,
    *,
    token: str | None = None,
    opener: UrlOpen = urllib.request.urlopen,
) -> list[str]:
    assets = release.get("assets")
    if not isinstance(assets, list) or not assets:
        tag = release.get("tag_name", PINNED_TAG)
        raise ReleaseFetchError(f"RabbitDLP release {tag} has no downloadable assets.")

    destination.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    for asset in assets:
        if not isinstance(asset, Mapping):
            raise ReleaseFetchError("Release asset listing is malformed.")
        name = asset.get("name")
        if not isinstance(name, str) or not name or "/" in name or name in {".", ".."}:
            raise ReleaseFetchError(f"Release asset name is unsafe: {name!r}")
        target = destination / name
        request = urllib.request.Request(
            _asset_download_url(asset),
            headers=_headers(token, accept="application/octet-stream"),
        )
        try:
            with opener(request, timeout=120) as response, target.open("wb") as handle:
                shutil.copyfileobj(response, handle)
        except urllib.error.HTTPError as error:
            raise ReleaseFetchError(
                f"Failed to download release asset {name}: HTTP {error.code} {error.reason}"
            ) from error
        except urllib.error.URLError as error:
            raise ReleaseFetchError(
                f"Failed to download release asset {name}: {error.reason}"
            ) from error
        names.append(name)
    return names


def parse_sha256sums(text: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        digest, separator, name = line.partition(" ")
        name = name.lstrip(" *")
        if (
            not separator
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or not name
            or "/" in name
            or name in {".", ".."}
        ):
            raise ReleaseFetchError(f"SHA256SUMS contains an invalid line: {raw!r}")
        entries.append((digest, name))
    if not entries:
        raise ReleaseFetchError("SHA256SUMS is empty.")
    return entries


def verify_checksums(directory: pathlib.Path) -> None:
    sums_path = directory / SHA256SUMS
    if not sums_path.is_file():
        raise ReleaseFetchError(
            f"Missing asset: {SHA256SUMS}. The RabbitDLP release cannot be verified."
        )
    # PowerShell Set-Content puede escribir CRLF; sha256sum -c rechaza el \\r del nombre.
    normalized = sums_path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
    entries = parse_sha256sums(normalized)
    missing = [name for _, name in entries if not (directory / name).is_file()]
    if missing:
        raise ReleaseFetchError("Missing asset: " + ", ".join(missing))

    checksum_file = directory / ".SHA256SUMS.lf"
    checksum_file.write_text(normalized if normalized.endswith("\n") else normalized + "\n", encoding="ascii")
    try:
        completed = subprocess.run(
            ["sha256sum", "-c", "--strict", str(checksum_file.name)],
            cwd=directory,
            check=False,
            capture_output=True,
            text=True,
        )
    finally:
        checksum_file.unlink(missing_ok=True)
    if completed.returncode != 0:
        detail = (completed.stdout + completed.stderr).strip() or "sha256sum -c failed"
        raise ReleaseFetchError(f"SHA256SUMS checksum mismatch: {detail}")


def require_installers(directory: pathlib.Path) -> None:
    missing = [name for name in INSTALLERS if not (directory / name).is_file()]
    if missing:
        raise ReleaseFetchError(
            "Missing asset: graphical installers required by RABBITDLP_REQUIRE_INSTALLERS=1: "
            + ", ".join(missing)
        )
    if not (directory / RELEASE_MANIFEST).is_file():
        raise ReleaseFetchError(f"Missing asset: {RELEASE_MANIFEST}")


def attested_files(directory: pathlib.Path) -> list[pathlib.Path]:
    files = [path for path in sorted(directory.glob("RabbitDLP-*")) if path.is_file()]
    for name in ATTESTED_NAMES:
        path = directory / name
        if path.is_file():
            files.append(path)
    return files


def verify_attestations(
    directory: pathlib.Path,
    *,
    repo: str = PINNED_REPO,
    verifier: AttestationVerifier | None = None,
) -> None:
    files = attested_files(directory)
    if not files:
        raise ReleaseFetchError("No RabbitDLP assets available for attestation verification.")

    def default_verifier(path: pathlib.Path) -> None:
        if shutil.which("gh") is None:
            raise ReleaseFetchError(
                "gh is required to run attestation verify, and it is not installed."
            )
        if not github_token():
            raise ReleaseFetchError(
                "Attestation verification requires GH_TOKEN or GITHUB_TOKEN. "
                f"Cannot run gh attestation verify for {path.name}."
            )
        completed = subprocess.run(
            ["gh", "attestation", "verify", str(path), "-R", repo],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            detail = (completed.stdout + completed.stderr).strip() or "gh attestation verify failed"
            raise ReleaseFetchError(
                f"Attestation missing or invalid for {path.name}: {detail}"
            )

    check = verifier or default_verifier
    for path in files:
        check(path)


def fetch_release(
    destination: pathlib.Path,
    *,
    repo: str = PINNED_REPO,
    tag: str = PINNED_TAG,
    token: str | None = None,
    opener: UrlOpen = urllib.request.urlopen,
    attestation_verifier: AttestationVerifier | None = None,
    skip_download: bool = False,
) -> None:
    token = github_token() if token is None else token
    destination.mkdir(parents=True, exist_ok=True)
    if not skip_download:
        release = find_pinned_release(repo=repo, tag=tag, token=token, opener=opener)
        download_release_assets(release, destination, token=token, opener=opener)
    verify_checksums(destination)
    require_installers(destination)
    verify_attestations(destination, repo=repo, verifier=attestation_verifier)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: fetch-rabbitdlp-release.py DESTINATION", file=sys.stderr)
        return 2
    destination = pathlib.Path(argv[0])
    try:
        fetch_release(destination)
    except ReleaseFetchError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(f"RabbitDLP {PINNED_TAG} downloaded and verified into {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
