"""RabbitDLP graphical installers: every accepted package ships as a wizard, not a ZIP.

Offline, with synthetic engine and rules. The ``.run`` (Linux) and ``.pkg`` (macOS) files are read
back with parsers written here, independent of the writer in ``rabbitdlp_installers.py``. The
Windows ``.exe`` needs Inno Setup and is covered when ``RABBITDLP_ISCC`` is set.

    python3 -m unittest discover -s infra/wazuh/endpoint/tests -p 'test_*.py' -v
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_package_contract import CATALOG_SHA, POLICY_SHA, builder, contract, synthetic_inputs  # noqa: E402

import rabbitdlp_installers as installers  # noqa: E402  (on sys.path through test_package_contract)

IS_POSIX = os.name == "posix"


def read_run(path: pathlib.Path) -> tuple[str, bytes]:
    data = path.read_bytes()
    header = data[:4096].decode("ascii", errors="replace")
    offset = int(re.search(r"^OFFSET=(\d+)$", header, re.M).group(1))
    size = int(re.search(r"^SIZE=(\d+)$", header, re.M).group(1))
    digest = re.search(r"^EXPECTED=([0-9a-f]{64})$", header, re.M).group(1)
    payload = data[offset:offset + size]
    assert len(payload) == size and offset + size == len(data)
    assert hashlib.sha256(payload).hexdigest() == digest
    return data[:offset].decode("ascii"), payload


def read_xar(path: pathlib.Path) -> dict[str, bytes]:
    """Minimal xar reader: header, zlib TOC, SHA-1 TOC checksum and uncompressed file data."""
    data = path.read_bytes()
    magic, header_size, version, toc_compressed, toc_size, algorithm = struct.unpack(">4sHHQQI", data[:28])
    assert (magic, header_size, version, algorithm) == (b"xar!", 28, 1, 1)
    compressed = data[28:28 + toc_compressed]
    toc = zlib.decompress(compressed)
    assert len(toc) == toc_size
    heap = 28 + toc_compressed
    assert data[heap:heap + 20] == hashlib.sha1(compressed).digest(), "TOC checksum"
    files: dict[str, bytes] = {}

    def walk(element: ET.Element, prefix: str) -> None:
        for item in element.findall("file"):
            name = prefix + item.findtext("name")
            if item.findtext("type") == "directory":
                walk(item, name + "/")
                continue
            entry = item.find("data")
            offset, length = int(entry.findtext("offset")), int(entry.findtext("length"))
            content = data[heap + offset:heap + offset + length]
            assert hashlib.sha1(content).hexdigest() == entry.findtext("extracted-checksum")
            files[name] = content

    walk(ET.fromstring(toc).find("toc"), "")
    return files


def read_cpio_odc(data: bytes) -> dict[str, tuple[int, bytes]]:
    entries: dict[str, tuple[int, bytes]] = {}
    position = 0
    while True:
        header = data[position:position + 76]
        assert header[:6] == b"070707", header[:6]
        mode = int(header[18:24], 8)
        name_size = int(header[59:65], 8)
        file_size = int(header[65:76], 8)
        name = data[position + 76:position + 76 + name_size - 1].decode("utf-8")
        start = position + 76 + name_size
        if name == "TRAILER!!!":
            return entries
        entries[name] = (mode, data[start:start + file_size])
        position = start + file_size


class InstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = pathlib.Path(temporary.name)
        self.engines, self.rules = synthetic_inputs(self.directory)
        self.output = self.directory / "release"
        self.release = builder.build_release(self.output, self.engines, self.rules, POLICY_SHA, CATALOG_SHA)
        self.packages = {item["platform"]: item for item in self.release["packages"]}

    def test_unix_platforms_get_an_installer_recorded_in_the_release(self):
        for platform, kind in (("linux-x64", "run"), ("linux-arm64", "run"), ("macos-x64", "pkg"), ("macos-arm64", "pkg")):
            item = self.packages[platform]
            installer = item["installer"]
            self.assertIsNotNone(installer, platform)
            self.assertEqual(f"RabbitDLP-Setup-{platform}.{kind}", installer["file"])
            self.assertEqual(kind, installer["kind"])
            built = self.output / installer["file"]
            self.assertEqual(installer["sha256"], hashlib.sha256(built.read_bytes()).hexdigest())
            self.assertEqual(installer["size"], built.stat().st_size)
            self.assertEqual(item["sha256"], installer["payloadSha256"])
            self.assertTrue((self.output / (installer["file"] + ".sha256")).is_file())

    def test_windows_without_inno_setup_is_reported_not_silently_zip(self):
        if installers.iscc_command():
            self.skipTest("RABBITDLP_ISCC is set; the EXE test covers Windows.")
        for platform in ("windows-x64", "windows-arm64"):
            self.assertIsNone(self.packages[platform]["installer"])
            self.assertEqual("no-iscc", self.packages[platform]["installerUnavailableReason"])
            self.assertFalse((self.output / installers.installer_file_name(platform)).exists())

    def test_installers_are_deterministic(self):
        again = builder.build_release(self.directory / "again", self.engines, self.rules, POLICY_SHA, CATALOG_SHA)
        for item in again["packages"]:
            if item["installer"]:
                self.assertEqual(self.packages[item["platform"]]["installer"]["sha256"], item["installer"]["sha256"])

    def test_linux_run_carries_the_verified_package_and_the_wizard(self):
        stub, payload = read_run(self.output / "RabbitDLP-Setup-linux-x64.run")
        self.assertTrue(stub.startswith("#!/bin/sh\n"))
        self.assertIn("ARCH=x64", stub)
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            members = {member.name: member for member in archive.getmembers()}
            for name in ("bin/yr", "install-unix-endpoint.sh", "rabbitdlp-setup-wizard.sh", "rabbitdlp-setup-root.sh"):
                self.assertEqual(0o755, members[name].mode & 0o777, name)
            self.assertEqual(0o644, members["manifest.json"].mode & 0o777)
            manifest = json.loads(archive.extractfile("manifest.json").read())
        self.assertEqual(("linux", "x64"), (manifest["os"], manifest["architecture"]))

    @unittest.skipUnless(IS_POSIX and shutil.which("tar"), "needs a POSIX shell")
    def test_linux_run_refuses_a_tampered_payload_and_a_foreign_architecture(self):
        original = self.output / "RabbitDLP-Setup-linux-x64.run"
        tampered = self.directory / "tampered.run"
        data = bytearray(original.read_bytes())
        data[-40] ^= 0xFF
        tampered.write_bytes(bytes(data))
        environment = {**os.environ, "DISPLAY": "", "WAYLAND_DISPLAY": ""}
        result = subprocess.run(["sh", str(tampered)], capture_output=True, text=True, env=environment, stdin=subprocess.DEVNULL)
        host = "arm64" if os.uname().machine in ("aarch64", "arm64") else "x64"
        if host == "x64":
            self.assertEqual(1, result.returncode)
            self.assertIn("danado o fue modificado", result.stderr)
        foreign = self.output / f"RabbitDLP-Setup-linux-{'arm64' if host == 'x64' else 'x64'}.run"
        result = subprocess.run(["sh", str(foreign)], capture_output=True, text=True, env=environment, stdin=subprocess.DEVNULL)
        self.assertEqual(1, result.returncode)
        self.assertIn("Descarga el instalador de tu arquitectura", result.stderr)

    @unittest.skipUnless(IS_POSIX and os.uname().machine in ("x86_64", "amd64") and not os.path.isdir("/var/ossec"),
                         "needs an x64 Linux host without a Wazuh agent")
    def test_linux_run_opens_the_wizard_which_stops_before_changing_the_host_without_wazuh(self):
        environment = {**os.environ, "DISPLAY": "", "WAYLAND_DISPLAY": "", "RABBITDLP_UI": "text"}
        result = subprocess.run(["sh", str(self.output / "RabbitDLP-Setup-linux-x64.run")], capture_output=True,
                                text=True, env=environment, stdin=subprocess.DEVNULL, timeout=60)
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("no trae la autorización de tu organización", result.stderr)
        self.assertFalse(os.path.isdir("/var/ossec"))

    def test_macos_pkg_is_a_product_archive_with_a_payload_free_component(self):
        for platform, host in (("macos-x64", "x86_64"), ("macos-arm64", "arm64")):
            files = read_xar(self.output / f"RabbitDLP-Setup-{platform}.pkg")
            self.assertIn("Distribution", files)
            for language in ("es.lproj", "en.lproj"):
                for page in ("welcome.html", "readme.html", "license.txt", "conclusion.html"):
                    self.assertIn(f"Resources/{language}/{page}", files)
            distribution = ET.fromstring(files["Distribution"])
            self.assertEqual(host, distribution.find("options").get("hostArchitectures"))
            self.assertEqual("12.0", distribution.find("volume-check/allowed-os-versions/os-version").get("min"))
            self.assertEqual("#rabbitdlp.pkg", distribution.find("pkg-ref").text)
            info = ET.fromstring(files["rabbitdlp.pkg/PackageInfo"])
            self.assertEqual((installers.PKG_IDENTIFIER, "root"), (info.get("identifier"), info.get("auth")))
            self.assertEqual("./postinstall", info.find("scripts/postinstall").get("file"))
            self.assertNotIn("rabbitdlp.pkg/Payload", files)
            scripts = read_cpio_odc(gzip.decompress(files["rabbitdlp.pkg/Scripts"]))
            for name in ("./postinstall", "./rabbitdlp/rabbitdlp-setup-root.sh", "./rabbitdlp/install-unix-endpoint.sh", "./rabbitdlp/bin/yr"):
                self.assertEqual(0o100755, scripts[name][0], name)
            manifest = json.loads(scripts["./rabbitdlp/manifest.json"][1])
            self.assertEqual(("macos", platform.split("-")[1]), (manifest["os"], manifest["architecture"]))
            self.assertEqual(manifest["engineBinarySha256"], hashlib.sha256(scripts["./rabbitdlp/bin/yr"][1]).hexdigest())

    @unittest.skipUnless(shutil.which("bsdtar"), "bsdtar (libarchive) not installed")
    def test_macos_pkg_is_readable_by_libarchive(self):
        listing = subprocess.run(["bsdtar", "-tf", str(self.output / "RabbitDLP-Setup-macos-arm64.pkg")],
                                 capture_output=True, text=True, check=True).stdout.split()
        self.assertIn("rabbitdlp.pkg/Scripts", listing)

    @unittest.skipUnless(installers.iscc_command(), "RABBITDLP_ISCC not set")
    def test_windows_exe_is_built_when_inno_setup_is_available(self):
        for platform in ("windows-x64", "windows-arm64"):
            installer = self.packages[platform]["installer"]
            self.assertEqual(f"RabbitDLP-Setup-{platform}.exe", installer["file"])
            self.assertEqual(b"MZ", (self.output / installer["file"]).read_bytes()[:2])


class UnixInstallerScriptTests(unittest.TestCase):
    ferrispector = pathlib.Path(installers.__file__).resolve().parent

    def test_shell_scripts_parse(self):
        for path in (self.ferrispector / "install-unix-endpoint.sh",
                     self.ferrispector / "installers/unix/rabbitdlp-setup-wizard.sh",
                     self.ferrispector / "installers/unix/rabbitdlp-setup-root.sh",
                     self.ferrispector / "installers/macos/postinstall"):
            if not shutil.which("sh"):
                self.skipTest("no sh")
            result = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(0, result.returncode, f"{path.name}: {result.stderr}")

    def test_windows_wizard_mode_hands_the_package_to_the_real_parameter(self):
        # Regresión: el modo asistente rellenaba $FerrispectorPackage (solo un alias) y el
        # instalador fallaba con «The path is not of a legal form» para cualquier carpeta.
        script = (self.ferrispector / "install-windows-endpoint.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("$RabbitDlpPackage = [string]$setup.packagePath", script)
        self.assertNotRegex(script, r"\$FerrispectorPackage\b")

    def test_windows_installer_works_on_localized_windows_and_reads_the_exit_code(self):
        # Regresión: «BUILTIN\\Administrators» no existe en Windows en español (icacls 1332) y, sin leer
        # Handle, PowerShell 5.1 deja ExitCode vacío: un registro correcto se informaba como fallo.
        script = (self.ferrispector / "install-windows-endpoint.ps1").read_text(encoding="utf-8-sig")
        self.assertNotIn("BUILTIN\\Administrators", script)
        self.assertIn("*S-1-5-32-544", script)
        self.assertIn("$null = $process.Handle", script)

    @unittest.skipUnless(os.name == "nt", "needs Windows PowerShell")
    def test_windows_installer_functions(self):
        # A PSModulePath inherited from PowerShell 7 makes Windows PowerShell 5.1 fail to autoload Get-Acl.
        environment = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                                 str(pathlib.Path(__file__).with_name("test-windows-installer-connectivity.ps1"))],
                                capture_output=True, env=environment)
        self.assertEqual(0, result.returncode, result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace"))

    def test_windows_heartbeat_sends_a_user_agent(self):
        # Regresión: sin User-Agent, el WAF del balanceador de la consola responde 403 y el equipo
        # aparece «Sin conexión» con DLP_CREDENTIAL_REJECTED aunque la credencial es válida.
        agent = (self.ferrispector / "ferrispector.ps1").read_text(encoding="utf-8-sig")
        self.assertRegex(agent, r'request\.UserAgent = "RabbitDLP-Agent/')

    def test_unix_installer_offers_upgrade_and_token_file(self):
        script = (self.ferrispector / "install-unix-endpoint.sh").read_text(encoding="utf-8")
        self.assertIn('[ "$ACTION" = upgrade ]', script)
        self.assertIn("--enrollment-token-file", script)
        agent = (self.ferrispector / "ferrispector.py").read_text(encoding="utf-8")
        self.assertIn('add_argument("--enrollment-token-file")', agent)


class DiagnosticTests(unittest.TestCase):
    ferrispector = pathlib.Path(installers.__file__).resolve().parent

    def load_unix_diagnostic(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rabbitdlp_diagnose", self.ferrispector / "diagnose-unix-endpoint.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_unix_packages_ship_the_graphical_diagnostic(self):
        self.assertIn("diagnose-unix-endpoint.py", builder.UNIX_FILES)
        self.assertIn("diagnose-unix-endpoint.py", builder.EXECUTABLE_ENTRIES)
        self.assertIn("diagnose-unix-endpoint.py", installers.EXECUTABLE_NAMES)
        script = (self.ferrispector / "install-unix-endpoint.sh").read_text(encoding="utf-8")
        self.assertIn('diagnose-unix-endpoint.py --gui', script)
        self.assertIn('rm -f "$DIAG_DESKTOP"', script)

    def test_unix_agent_sends_a_user_agent(self):
        agent = (self.ferrispector / "ferrispector.py").read_text(encoding="utf-8")
        self.assertIn('"User-Agent": "RabbitDLP-Agent/', agent)

    def test_unix_startup_check_reports_a_bad_catalog_and_orders_problems_first(self):
        diagnose = self.load_unix_diagnostic()
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / "rules.yarc").write_bytes(b"rules")
            (root / "catalog").write_text("# header\nnot-a-hash\n", encoding="utf-8")
            config = {"rules_path": str(root / "rules.yarc"), "fingerprints_path": str(root / "catalog"),
                      "events_path": str(root / "events.jsonl")}
            result = diagnose.startup_check(config)
            self.assertEqual("fail", result["status"])
            self.assertIn("huella inválida", result["summary"])
            (root / "catalog").write_text("a" * 64 + "\n", encoding="utf-8")
            self.assertEqual("ok", diagnose.startup_check(config)["status"])
            (root / "fingerprints-text-v1.txt").write_text("# note\nnot-text-v1\n", encoding="utf-8")
            text_result = diagnose.startup_check(config)
            self.assertEqual("fail", text_result["status"])
            self.assertIn("huella de texto inválida", text_result["summary"])
            (root / "fingerprints-text-v1.txt").write_text("text-v1:" + "ab" * 32 + "\n", encoding="utf-8")
            self.assertEqual("ok", diagnose.startup_check(config)["status"])
        results = [diagnose.check("B", "ok", "bien"), diagnose.check("A", "fail", "mal", "arreglo")]
        lines = diagnose.report_lines(sorted(results, key=lambda item: diagnose.ORDER[item["status"]]))
        self.assertTrue(lines[3].startswith("[PROBLEMA] A: mal"))
        self.assertIn("Cómo resolverlo: arreglo", lines[4])
        self.assertEqual("fail", diagnose.summary_line(results)[0])

    def test_windows_diagnostic_has_a_window_and_the_start_menu_opens_it(self):
        diagnostic = (self.ferrispector / "diagnose-windows-endpoint.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("[switch] $Gui", diagnostic)
        self.assertIn("System.Windows.Forms", diagnostic)
        self.assertIn("-Mode Check", diagnostic)
        setup = (self.ferrispector / "rabbitdlp-setup.iss").read_text(encoding="utf-8")
        self.assertRegex(setup, r'Diagnosticar RabbitDLP.*diagnose-windows-endpoint\.ps1"" -Gui')

    def test_windows_installer_compression_fits_iscc_under_wine(self):
        # Regresión: lzma2/ultra64 abortaba la imagen del API con «Out of memory» en ISCC.
        setup = (self.ferrispector / "rabbitdlp-setup.iss").read_text(encoding="utf-8")
        self.assertRegex(setup, r"(?m)^Compression=lzma2/max\s*$")

    def test_windows_installer_checks_the_agent_before_starting_the_task(self):
        # Regresión: la tarea terminaba y el instalador solo decía «task result 0».
        script = (self.ferrispector / "install-windows-endpoint.ps1").read_text(encoding="utf-8-sig")
        self.assertLess(script.index("-Mode Check"), script.index("Start-ScheduledTask -TaskName 'RabbitDLP'"))
        agent = (self.ferrispector / "ferrispector.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("[ValidateSet('Watch', 'Scan', 'Check')]", agent)
        self.assertIn("RABBITDLP_CHECK_OK", agent)


if __name__ == "__main__":
    unittest.main()
