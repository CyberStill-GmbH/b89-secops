"""Phase 4 deployment formats: silent MDM install, MSI builder, deb/rpm metadata, Jamf template.

These tests do not claim a live Intune, GPO, or Jamf tenant, and they do not
claim code signing. The MSI builder must fail clearly when WiX is absent.

    python3 -m unittest discover -s infra/wazuh/endpoint/tests -p "test_*.py" -v
"""

from __future__ import annotations

import gzip
import hashlib
import os
import pathlib
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

FERRISPECTOR = pathlib.Path(__file__).resolve().parents[1] / "ferrispector"
DEPLOYMENT = FERRISPECTOR / "deployment"
sys.path.insert(0, str(DEPLOYMENT))
sys.path.insert(0, str(FERRISPECTOR))

import build_linux_native  # noqa: E402
import build_msi  # noqa: E402
import enrollment_token  # noqa: E402
import generate_repo_metadata  # noqa: E402
import package_contract as contract  # noqa: E402
import silent_install  # noqa: E402

TOKEN = "mdm-enrollment-token-do-not-log-7f3a"
REPO = pathlib.Path(__file__).resolve().parents[2]


def write_token(path: pathlib.Path, value: str = TOKEN) -> pathlib.Path:
    path.write_text(value + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def dummy_zip(path: pathlib.Path) -> pathlib.Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("manifest.json", "{}\n")
    return path


class EnrollmentTokenTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = pathlib.Path(temporary.name)

    def test_reads_token_from_file_and_environment_without_echoing_it(self):
        token_file = write_token(self.directory / "enrollment.token")
        value, source = enrollment_token.resolve_token(
            token_file=str(token_file), environ={}, default_files=()
        )
        self.assertEqual(TOKEN, value)
        self.assertEqual("file", source)
        value, source = enrollment_token.resolve_token(
            environ={enrollment_token.ENV_TOKEN: TOKEN}, default_files=()
        )
        self.assertEqual(TOKEN, value)
        self.assertEqual("environment", source)

    @unittest.skipUnless(os.name == "posix", "POSIX mode bits are required")
    def test_world_readable_token_file_is_rejected(self):
        token_file = self.directory / "open.token"
        token_file.write_text(TOKEN + "\n", encoding="utf-8")
        token_file.chmod(0o644)
        with self.assertRaises(enrollment_token.TokenError) as raised:
            enrollment_token.resolve_token(token_file=str(token_file), environ={}, default_files=())
        self.assertNotIn(TOKEN, str(raised.exception))

    def test_missing_token_error_does_not_include_a_secret(self):
        with self.assertRaises(enrollment_token.TokenError) as raised:
            enrollment_token.resolve_token(environ={}, default_files=())
        self.assertNotIn(TOKEN, str(raised.exception))


class SilentInstallTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = pathlib.Path(temporary.name)
        self.token_file = write_token(self.directory / "enrollment.token")

    def run_silent(self, *extra: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable,
            str(DEPLOYMENT / "silent_install.py"),
            "--dry-run",
            "--token-file",
            str(self.token_file),
            "--control-plane-url",
            "https://console.example.test",
            "--watch-root",
            str(self.directory),
            *extra,
        ]
        merged = os.environ.copy()
        if env:
            merged.update(env)
        return subprocess.run(command, capture_output=True, text=True, env=merged)

    def test_dry_run_reports_source_and_never_logs_the_token(self):
        result = self.run_silent()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("token_source=file", result.stdout)
        self.assertIn("token_present=true", result.stdout)
        self.assertNotIn(TOKEN, result.stdout)
        self.assertNotIn(TOKEN, result.stderr)

    def test_environment_token_is_accepted_and_not_logged(self):
        command = [
            sys.executable,
            str(DEPLOYMENT / "silent_install.py"),
            "--dry-run",
            "--control-plane-url",
            "https://console.example.test",
            "--watch-root",
            str(self.directory),
        ]
        env = os.environ.copy()
        env.pop(enrollment_token.ENV_TOKEN_FILE, None)
        env[enrollment_token.ENV_TOKEN] = TOKEN
        result = subprocess.run(command, capture_output=True, text=True, env=env)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("token_source=environment", result.stdout)
        self.assertNotIn(TOKEN, result.stdout + result.stderr)

    def test_command_line_token_is_rejected(self):
        result = self.run_silent("--enrollment-token", TOKEN)
        self.assertEqual(2, result.returncode)
        self.assertIn("command line", result.stderr)
        self.assertNotIn(TOKEN, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("sh"), "POSIX shell is required")
    def test_unix_wrapper_parses(self):
        script = DEPLOYMENT / "silent-install-unix.sh"
        result = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_windows_silent_script_reads_file_or_environment_and_hides_the_token(self):
        script = (DEPLOYMENT / "silent-install-windows.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("RABBITDLP_ENROLLMENT_TOKEN_FILE", script)
        self.assertIn("RABBITDLP_ENROLLMENT_TOKEN", script)
        self.assertIn("SetupConfigPath", script)
        self.assertNotIn("Write-Output $token", script)
        self.assertNotIn("Write-Host $token", script)
        self.assertIn("nunca incluye la clave", script)


class MsiBuilderTests(unittest.TestCase):
    def test_wix_source_has_no_token_property(self):
        text = (DEPLOYMENT / "wix" / "RabbitDLP.wxs").read_text(encoding="utf-8")
        self.assertIn("RABBITDLPTOKENFILE", text)
        self.assertNotIn("RABBITDLPENROLLMENTTOKEN", text)
        self.assertNotIn("ENROLLMENT_TOKEN", text)
        self.assertIn("unsigned", text.lower())

    def test_missing_wix_fails_clearly_and_writes_no_msi(self):
        if build_msi.find_wix():
            self.skipTest("WiX is installed; the Windows CI job builds the real MSI.")
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            package = dummy_zip(directory / "payload.zip")
            output = directory / "RabbitDLP.msi"
            with self.assertRaises(SystemExit) as raised:
                build_msi.build_msi(package, output)
            self.assertIn("WiX is required", str(raised.exception))
            self.assertIn("will not write a substitute MSI", str(raised.exception))
            self.assertFalse(output.exists())
            result = subprocess.run(
                [sys.executable, str(DEPLOYMENT / "build_msi.py"), "--package", str(package), "--output", str(output)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(2, result.returncode)
            self.assertIn("WiX is required", result.stderr)
            self.assertFalse(output.exists())

    @unittest.skipUnless(build_msi.find_wix(), "WiX is not installed")
    def test_wix_builds_a_real_msi(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            package = dummy_zip(directory / "payload.zip")
            output = directory / "RabbitDLP.msi"
            build_msi.build_msi(package, output)
            self.assertEqual(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", output.read_bytes()[:8])


class LinuxNativeAndRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = pathlib.Path(temporary.name)
        self.package = dummy_zip(self.directory / "RabbitDLP-linux-x64.zip")

    @unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb is required")
    def test_deb_contains_silent_install_and_not_the_token(self):
        deb = build_linux_native.build_deb(self.package, self.directory, "x64", contract.PRODUCT_VERSION)
        listing = subprocess.check_output(["dpkg-deb", "-c", str(deb)], text=True)
        self.assertIn("./usr/bin/rabbitdlp-silent-install", listing)
        self.assertIn("./opt/b89/rabbitdlp-mdm/silent_install.py", listing)
        extracted = subprocess.check_output(["dpkg-deb", "-f", str(deb), "Package"], text=True)
        self.assertEqual("rabbitdlp", extracted.strip())
        self.assertNotIn(TOKEN, listing)

    @unittest.skipUnless(shutil.which("rpmbuild") and shutil.which("rpm"), "rpmbuild is required")
    def test_rpm_contains_silent_install(self):
        rpm = build_linux_native.build_rpm(self.package, self.directory, "x64", contract.PRODUCT_VERSION)
        listing = subprocess.check_output(["rpm", "-qlp", str(rpm)], text=True)
        self.assertIn("/usr/bin/rabbitdlp-silent-install", listing)
        self.assertIn("/opt/b89/rabbitdlp-mdm/enrollment_token.py", listing)

    @unittest.skipUnless(
        shutil.which("dpkg-deb") and shutil.which("rpmbuild") and shutil.which("rpm"),
        "native package tools are required",
    )
    def test_apt_and_yum_repository_metadata(self):
        native = self.directory / "native"
        build_linux_native.build_deb(self.package, native, "x64", contract.PRODUCT_VERSION)
        build_linux_native.build_rpm(self.package, native, "x64", contract.PRODUCT_VERSION)
        repos = self.directory / "repos"
        generate_repo_metadata.generate(native, repos)

        packages = repos / "apt" / "dists" / "stable" / "main" / "binary-amd64" / "Packages"
        text = packages.read_text(encoding="utf-8")
        self.assertIn("Package: rabbitdlp", text)
        self.assertIn("SHA256:", text)
        self.assertTrue((packages.parent / "Packages.gz").is_file())
        with gzip.open(packages.parent / "Packages.gz", "rt", encoding="utf-8") as handle:
            self.assertEqual(text, handle.read())
        release = (repos / "apt" / "dists" / "stable" / "Release").read_text(encoding="utf-8")
        self.assertIn("unsigned apt metadata", release)
        self.assertNotIn("BEGIN PGP", release)

        repomd = ET.parse(repos / "yum" / "repodata" / "repomd.xml").getroot()
        ns = {"r": "http://linux.duke.edu/metadata/repo"}
        kinds = {node.get("type") for node in repomd.findall("r:data", ns)}
        self.assertEqual({"primary", "filelists", "other"}, kinds)
        primary_gz = repos / "yum" / "repodata" / "primary.xml.gz"
        with gzip.open(primary_gz, "rt", encoding="utf-8") as handle:
            primary = handle.read()
        self.assertIn("<name>rabbitdlp</name>", primary)
        digest = hashlib.sha256(primary_gz.read_bytes()).hexdigest()
        self.assertIn(digest, (repos / "yum" / "repodata" / "repomd.xml").read_text(encoding="utf-8"))


class JamfTemplateTests(unittest.TestCase):
    def test_profile_is_a_template_without_a_token_or_live_tenant_claim(self):
        path = DEPLOYMENT / "jamf" / "rabbitdlp-enrollment.mobileconfig.template"
        text = path.read_text(encoding="utf-8")
        self.assertIn("PLANTILLA", text)
        self.assertIn("{{ENROLLMENT_TOKEN_FILE}}", text)
        self.assertIn("{{CONTROL_PLANE_URL}}", text)
        self.assertNotIn(TOKEN, text)
        self.assertIn("No es un perfil exportado de un tenant Jamf real", text)
        filled = (
            text.replace("{{SETTINGS_PAYLOAD_UUID}}", "11111111-1111-1111-1111-111111111111")
            .replace("{{PROFILE_UUID}}", "22222222-2222-2222-2222-222222222222")
            .replace("{{CONTROL_PLANE_URL}}", "https://console.example.test")
            .replace("{{WATCH_ROOT}}", "/Users/Shared/watch")
            .replace("{{ENROLLMENT_TOKEN_FILE}}", "/Library/Application Support/RabbitDLP/enrollment.token")
            .replace("{{PACKAGE_PATH}}", "/Library/Application Support/RabbitDLP/package.zip")
        )
        parsed = plistlib.loads(filled.encode("utf-8"))
        self.assertEqual("Configuration", parsed["PayloadType"])
        settings = parsed["PayloadContent"][0]["PayloadContent"]["io.b89.rabbitdlp"]["Forced"][0][
            "mcx_preference_settings"
        ]
        self.assertEqual("/Library/Application Support/RabbitDLP/enrollment.token", settings["EnrollmentTokenFile"])
        self.assertNotIn("EnrollmentToken", settings)

    def test_jamf_script_reads_a_token_file(self):
        script = (DEPLOYMENT / "jamf" / "rabbitdlp-mdm-enroll.sh").read_text(encoding="utf-8")
        self.assertIn("RABBITDLP_ENROLLMENT_TOKEN_FILE", script)
        self.assertIn("--token-file", script)
        if not shutil.which("sh"):
            self.skipTest("POSIX shell is required")
        result = subprocess.run(
            ["sh", "-n", str(DEPLOYMENT / "jamf" / "rabbitdlp-mdm-enroll.sh")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, result.returncode, result.stderr)


class WorkflowAndConstraintTests(unittest.TestCase):
    def test_separate_workflow_does_not_replace_the_release_workflow(self):
        # Workflows del repositorio Ferrispector: b89-secops no los vendoriza.
        if not (REPO / ".github" / "workflows" / "rabbitdlp-deployment.yaml").is_file():
            self.skipTest("Ferrispector release workflows not vendored in b89-secops")
        workflow = (REPO / ".github" / "workflows" / "rabbitdlp-deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("rabbitdlp-deployment", workflow)
        self.assertIn("test_deployment_formats.py", workflow)
        self.assertNotIn("softprops/action-gh-release", workflow)
        release = (REPO / ".github" / "workflows" / "rabbitdlp-release.yaml").read_text(encoding="utf-8")
        self.assertIn("Draft GitHub Release", release)

    def test_agents_are_unchanged_entry_points(self):
        self.assertTrue((FERRISPECTOR / "ferrispector.ps1").is_file())
        self.assertTrue((FERRISPECTOR / "ferrispector.py").is_file())


if __name__ == "__main__":
    unittest.main()
