import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

source = Path(__file__).resolve().parents[1] / "ferrispector/update-unix-endpoint.py"
spec = importlib.util.spec_from_file_location("rabbitdlp_update", source)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class AgentUpdateTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.dest = self.root / "agent"
        self.dest.mkdir()
        self.installed = {"platform": "linux-x64", "productVersion": "1.3.0"}
        (self.dest / "manifest.json").write_text(json.dumps(self.installed))
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({"agent_credential": "test", "control_plane_url": "https://dlp.example"}))

    def check_release(self, version, corrupt=False):
        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as archive:
            archive.writestr("manifest.json", json.dumps(dict(self.installed, productVersion=version)))
            archive.writestr("bin/yr", "test")
            archive.writestr("install-unix-endpoint.sh", "test")
        data = blob.getvalue()
        digest = hashlib.sha256(data).hexdigest()
        catalog = json.dumps({"release": {"version": version, "sha256": digest}}).encode()
        with patch.object(updater.urllib.request, "build_opener") as opener, patch.object(updater.subprocess, "run") as run:
            fetch = opener.return_value.open
            fetch.side_effect = [io.BytesIO(catalog), io.BytesIO(b"damaged" if corrupt else data)]
            if corrupt:
                with self.assertRaisesRegex(ValueError, "integrity"):
                    updater.update(self.dest, self.config)
            else:
                updater.update(self.dest, self.config)
            return fetch, run

    def test_newer_version_applies_verified_package(self):
        fetch, run = self.check_release("1.10.0")
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(run.call_args.args[0][-1], "upgrade")

    def test_current_and_older_versions_skip_download(self):
        for version in ("1.3.0", "1.2.9"):
            fetch, run = self.check_release(version)
            self.assertEqual(fetch.call_count, 1)
            run.assert_not_called()

    def test_damaged_download_keeps_installed_version(self):
        _, run = self.check_release("1.3.1", corrupt=True)
        run.assert_not_called()
        self.assertEqual(json.loads((self.dest / "manifest.json").read_text()), self.installed)
