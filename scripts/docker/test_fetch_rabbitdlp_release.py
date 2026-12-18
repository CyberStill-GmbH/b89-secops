#!/usr/bin/env python3
"""Pruebas offline de la descarga de la release RabbitDLP.

Cubren checksum distinto, activo ausente y release inexistente. No publican
releases ni marcan ninguna como latest.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
import urllib.error
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "fetch_rabbitdlp_release", ROOT / "fetch-rabbitdlp-release.py"
)
assert SPEC and SPEC.loader
fetch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetch)

DOCKERFILE = pathlib.Path(__file__).resolve().parents[2] / "apps" / "api" / "Dockerfile"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_release(directory: pathlib.Path, *, omit: str | None = None, corrupt: str | None = None) -> None:
    files = {
        "release-manifest.json": b'{"releaseManifestSchema":"b89.rabbitdlp.release-manifest/1"}\n',
        "rabbitdlp-sbom.cdx.json": b'{"bomFormat":"CycloneDX"}\n',
    }
    for name in fetch.INSTALLERS:
        files[name] = f"installer:{name}\n".encode("ascii")
        files[f"RabbitDLP-{name.split('Setup-')[1].rsplit('.', 1)[0]}.zip"] = (
            f"package:{name}\n".encode("ascii")
        )
    lines = []
    for name, data in files.items():
        payload = b"tampered" if name == corrupt else data
        if name != omit:
            (directory / name).write_bytes(payload)
        lines.append(f"{_digest(data)}  {name}")
    (directory / fetch.SHA256SUMS).write_text("\n".join(lines) + "\n", encoding="ascii")


class FetchRabbitdlpReleaseTests(unittest.TestCase):
    def test_checksum_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            _write_release(directory, corrupt=fetch.INSTALLERS[0])
            with self.assertRaises(fetch.ReleaseFetchError) as raised:
                fetch.verify_checksums(directory)
            self.assertIn("checksum mismatch", str(raised.exception).lower())

    def test_missing_asset_listed_in_sha256sums_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            missing = fetch.INSTALLERS[2]
            _write_release(directory, omit=missing)
            with self.assertRaises(fetch.ReleaseFetchError) as raised:
                fetch.verify_checksums(directory)
            self.assertIn("Missing asset", str(raised.exception))
            self.assertIn(missing, str(raised.exception))

    def test_missing_installer_fails_require_installers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            _write_release(directory)
            (directory / fetch.INSTALLERS[0]).unlink()
            sums = directory / fetch.SHA256SUMS
            kept = [
                line
                for line in sums.read_text(encoding="ascii").splitlines()
                if not line.endswith("  " + fetch.INSTALLERS[0])
            ]
            sums.write_text("\n".join(kept) + "\n", encoding="ascii")
            fetch.verify_checksums(directory)
            with self.assertRaises(fetch.ReleaseFetchError) as raised:
                fetch.require_installers(directory)
            self.assertIn("Missing asset", str(raised.exception))
            self.assertIn(fetch.INSTALLERS[0], str(raised.exception))

    def test_missing_release_fails_clearly(self) -> None:
        def opener(request: Any, timeout: int = 0) -> Any:
            raise urllib.error.HTTPError(
                request.full_url, 404, "Not Found", hdrs=None, fp=io.BytesIO()
            )

        with self.assertRaises(fetch.ReleaseFetchError) as raised:
            fetch.find_pinned_release(token=None, opener=opener)
        message = str(raised.exception)
        self.assertIn("rabbitdlp-v1.3.0", message)
        self.assertIn("cannot download packages until that release exists", message)

    def test_missing_attestation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            _write_release(directory)

            def verifier(path: pathlib.Path) -> None:
                raise fetch.ReleaseFetchError(f"Attestation missing or invalid for {path.name}")

            with self.assertRaises(fetch.ReleaseFetchError) as raised:
                fetch.verify_attestations(directory, verifier=verifier)
            self.assertIn("Attestation missing", str(raised.exception))

    def test_dockerfile_downloads_instead_of_building(self) -> None:
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("fetch-rabbitdlp-release.py", dockerfile)
        self.assertIn("rabbitdlp-v1.3.0", dockerfile)
        self.assertNotIn("build-release-packages.py", dockerfile)
        self.assertNotIn("RABBITDLP_ISCC", dockerfile)

    def test_successful_offline_verify_accepts_matching_sums(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            _write_release(directory)
            fetch.verify_checksums(directory)
            fetch.require_installers(directory)
            seen: list[str] = []
            fetch.verify_attestations(directory, verifier=lambda path: seen.append(path.name))
            self.assertIn("release-manifest.json", seen)
            self.assertTrue(any(name.startswith("RabbitDLP-Setup-") for name in seen))


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class DraftReleaseLookupTests(unittest.TestCase):
    def test_draft_release_is_found_when_token_can_list_releases(self) -> None:
        draft = {
            "tag_name": fetch.PINNED_TAG,
            "draft": True,
            "assets": [{"name": "SHA256SUMS", "url": "https://example.invalid/SHA256SUMS"}],
        }

        def opener(request: Any, timeout: int = 0) -> Any:
            if request.full_url.endswith("/releases/tags/rabbitdlp-v1.3.0"):
                raise urllib.error.HTTPError(
                    request.full_url, 404, "Not Found", hdrs=None, fp=io.BytesIO()
                )
            if "/releases?" in request.full_url:
                return _FakeResponse(json.dumps([draft]).encode("utf-8"))
            raise AssertionError(request.full_url)

        found = fetch.find_pinned_release(token="test-token", opener=opener)
        self.assertEqual(found["tag_name"], fetch.PINNED_TAG)
        self.assertTrue(found["draft"])


if __name__ == "__main__":
    unittest.main()
