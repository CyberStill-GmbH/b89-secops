#!/usr/bin/env python3
"""RabbitDLP one-click install (docs/33): Unix scope (fixed volumes, explicit exclusions, resource
limits, coverage), device facts, provisioned installer names and the Windows wizard contract.
No root, no YARA-X, no network.

Run: python infra/wazuh/endpoint/tests/test_rabbitdlp_provisioning.py
"""

import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent / "ferrispector"
SPEC = importlib.util.spec_from_file_location("ferrispector", ROOT / "ferrispector.py")
ferrispector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ferrispector)
sys.path.insert(0, str(ROOT))
import rabbitdlp_installers as installers  # noqa: E402

TOKEN = "ab" * 32
SH = shutil.which("sh")


class FixedVolumesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_linux_volumes_are_local_block_file_systems_outside_system_paths(self):
        mounts = self.root / "mounts"
        mounts.write_text("\n".join([
            "/dev/nvme0n1p2 / ext4 rw,relatime 0 0",
            "proc /proc proc rw 0 0",
            "/dev/nvme0n1p1 /boot/efi vfat rw 0 0",
            "/dev/sda1 /home xfs rw 0 0",
            "/dev/sdb1 /media/ana/USB vfat rw 0 0",
            "/dev/sdc1 /srv/datos btrfs rw 0 0",
            "server:/export /mnt/nfs nfs4 rw 0 0",
            "tmpfs /run tmpfs rw 0 0",
            "/dev/loop3 /snap/core/1 squashfs ro 0 0",
            "/dev/sdd1 /datos\\040compartidos ext4 rw 0 0",
        ]), encoding="utf-8")
        original = ferrispector._removable
        ferrispector._removable = lambda device: device == "/dev/sdc1"
        try:
            volumes = ferrispector.fixed_volumes({}, str(mounts), system="linux")
            narrowed = ferrispector.fixed_volumes({"approved_volumes": ["/home/"]}, str(mounts), system="linux")
        finally:
            ferrispector._removable = original
        self.assertEqual(volumes, ["/", "/datos compartidos", "/home"])
        self.assertEqual(narrowed, ["/home"])
        self.assertEqual(ferrispector.fixed_volumes({}, system="macos"), ["/"])

    def test_exclusions_cover_system_and_agent_paths_and_explicit_additions(self):
        config = {"scope_mode": "fixed-volumes", "exclude_paths": ["/home/ana/vm", "relativa", "/x\x01"],
                  "events_path": "/var/lib/b89/ferrispector/events.jsonl",
                  "quarantine_path": "/srv/q/quarantine"}
        exclusions = ferrispector.scope_exclusions(config, system="linux")
        for path in ("/proc/1/environ", "/usr/bin/python3", "/var/lib/b89/ferrispector/state.json",
                     "/home/ana/vm/disk.qcow2", "/srv/q/quarantine/x", "/media/usb/a.txt"):
            self.assertTrue(ferrispector.excluded(path, exclusions), path)
        for path in ("/home/ana/Documentos/clientes.xlsx", "/srv/datos/a.csv", "/home/ana/vm2/a"):
            self.assertFalse(ferrispector.excluded(path, exclusions), path)
        folders = ferrispector.scope_exclusions({"scope_mode": "folders"}, system="linux")
        self.assertNotIn("/usr", folders)


class ScopedWalkTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.watch = self.root / "aprobada"
        (self.watch / "privado").mkdir(parents=True)
        (self.watch / "node_modules").mkdir()
        (self.data / "fingerprints.sha256").write_text("", encoding="utf-8")
        self.config = {
            "events_path": str(self.data / "events.jsonl"),
            "fingerprints_path": str(self.data / "fingerprints.sha256"),
            "quarantine_path": str(self.data / "quarantine"),
            "rules_path": str(self.data / "rules.yarc"),
            "yara_path": "yr",
            "watch_roots": [str(self.watch)],
            "scope_mode": "folders",
            "exclude_paths": [str(self.watch / "privado")],
            "max_file_bytes": 1024 * 1024,
            "max_files_per_cycle": 100,
        }
        self.state = {"files": {}, "revision": 2, "policy_sha256": "f" * 64, "remote_policy_ready": True,
                      "enabled_rule_ids": [], "policy_version": "1.0.0"}
        self.original_run = ferrispector.subprocess.run
        ferrispector.subprocess.run = lambda *args, **kwargs: types.SimpleNamespace(returncode=0, stdout="")

    def tearDown(self):
        ferrispector.subprocess.run = self.original_run
        self.temp.cleanup()

    def test_limits_exclusions_truncation_and_coverage_summary(self):
        for index in range(3):
            (self.watch / f"doc-{index}.txt").write_text("hola", encoding="utf-8")
        (self.watch / "privado" / "nomina.txt").write_text("no", encoding="utf-8")
        with open(self.watch / "grande.bin", "wb") as stream:
            stream.truncate(2 * 1024 * 1024)
        scan = ferrispector.walk(self.config, self.state)
        self.assertEqual(scan["files_examined"], 3)
        self.assertEqual(scan["skipped"]["too_large"], 1)
        first_event = ferrispector.scan_summary_event(self.config, scan, {"storage_status": "ok", "storage_code": None})
        self.assertEqual(ferrispector.api_scan_summary(first_event)["skippedByReason"]["tooLarge"], 1)
        self.assertEqual(scan["directories_excluded"], 1)
        self.assertFalse(scan["truncated"])

        for index in range(150):
            (self.watch / f"masivo-{index}.txt").write_text(str(index), encoding="utf-8")
        first = ferrispector.walk(self.config, self.state)
        self.assertTrue(first["truncated"])
        self.assertEqual(first["files_examined"], 100)
        event = ferrispector.scan_summary_event(self.config, first, {"storage_status": "ok", "storage_code": None})
        self.assertEqual((event["coverage_status"], event["coverage_reason"]), ("degraded", "cycle_limit"))
        summary = ferrispector.api_scan_summary(event)
        self.assertEqual(summary["scope"], {"mode": "folders", "volumes": 1, "exclusions": event["scope_exclusions"],
                                            "directoriesExcluded": 1, "truncated": True})
        self.assertNotIn(str(self.watch), repr(summary))
        second = ferrispector.walk(self.config, self.state)
        self.assertEqual((second["files_examined"], second["truncated"]), (50, False))

    def test_fixed_volume_mode_skips_dependency_trees_and_other_mounts(self):
        (self.watch / "node_modules" / "x.js").write_text("x", encoding="utf-8")
        (self.watch / "doc.txt").write_text("x", encoding="utf-8")
        config = dict(self.config, scope_mode="fixed-volumes", exclude_paths=[])
        # The temporary directory lives under /tmp on Linux, which fixed-volumes mode excludes on
        # purpose; keep only the agent's own exclusions for this walk.
        original = ferrispector.fixed_volumes
        original_exclusions = ferrispector.UNIX_SYSTEM_EXCLUSIONS
        ferrispector.fixed_volumes = lambda _config, *args, **kwargs: [str(self.watch)]
        ferrispector.UNIX_SYSTEM_EXCLUSIONS = {"linux": (), "macos": ()}
        try:
            scan = ferrispector.walk(config, self.state)
        finally:
            ferrispector.fixed_volumes = original
            ferrispector.UNIX_SYSTEM_EXCLUSIONS = original_exclusions
        self.assertEqual(scan["files_examined"], 1)
        self.assertGreaterEqual(scan["directories_excluded"], 1)
        self.assertEqual(scan["scope_mode"], "fixed-volumes")


class MatchEvidenceTest(unittest.TestCase):
    """docs/33: path, name and line, and a MASKED excerpt; never the secret in clear."""

    def test_excerpt_masks_the_match_and_long_tokens_in_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "config.env"
            secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"
            content = "APP=1\nSECRET=abcdefghijklmnopqrstu TOKEN=" + secret + " fin\n"
            path.write_text(content, encoding="utf-8")
            evidence = ferrispector.match_evidence(path, [{"identifier": "$classic", "offset": content.index("ghp_"), "match": secret}])
            self.assertEqual(evidence["match_line"], 2)
            self.assertEqual(evidence["match_pattern"], "classic")
            self.assertNotIn(secret, evidence["match_excerpt"])
            self.assertNotIn("abcdefghijklmnopqrstu", evidence["match_excerpt"])
            self.assertIn("[ghp_" + "\u2022" * 12 + "AB]", evidence["match_excerpt"])
            self.assertTrue(evidence["match_excerpt"].endswith(" fin"))
            facts = ferrispector.file_facts(path, path.stat())
            self.assertEqual((facts["file_name"], facts["file_path"]), ("config.env", str(path)))

    def test_short_matches_are_fully_masked(self):
        self.assertEqual(ferrispector.masked("12345"), "\u2022" * 5)
        self.assertTrue(ferrispector.masked("12345678").startswith("12"))


class DeviceFactsTest(unittest.TestCase):
    def test_linux_chassis_virtual_and_unknown(self):
        with tempfile.TemporaryDirectory() as temporary:
            dmi = Path(temporary)
            (dmi / "chassis_type").write_text("10\n")
            (dmi / "sys_vendor").write_text("LENOVO\n")
            (dmi / "product_name").write_text("ThinkPad\n")
            facts = ferrispector.device_facts("  Laptop <b>de Ana\x07 ", system="linux", dmi_root=str(dmi))
            self.assertEqual(facts["osFamily"], "linux")
            self.assertEqual(facts["chassisType"], "laptop")
            self.assertEqual(facts["displayName"], "Laptop bde Ana")
            self.assertIn(facts["architecture"], ("x64", "arm64", "x86", "unknown"))
            (dmi / "sys_vendor").write_text("QEMU\n")
            self.assertEqual(ferrispector.device_facts(system="linux", dmi_root=str(dmi))["chassisType"], "virtual")
            (dmi / "sys_vendor").write_text("Dell\n")
            (dmi / "chassis_type").write_text("2\n")
            facts = ferrispector.device_facts(system="linux", dmi_root=str(dmi))
            self.assertEqual(facts["chassisType"], "unknown")
            self.assertNotIn("displayName", facts)
            self.assertTrue(re.fullmatch(r"[A-Za-z0-9 ._()+-]{0,64}", facts.get("osVersion", "")))


def wizard_parser():
    """The name parser of the Linux wizard, extracted so it runs without a desktop."""
    text = (ROOT / "installers" / "unix" / "rabbitdlp-setup-wizard.sh").read_text(encoding="utf-8")
    start = text.index("parse_installer_name() {")
    end = text.index("\n}\n", start) + 3
    return text[start:end]


@unittest.skipUnless(SH, "sh no disponible")
class ProvisionedNameTest(unittest.TestCase):
    def parse(self, name):
        script = wizard_parser() + 'parse_installer_name "$1" && printf "%s|%s" "$PROVISION_URL" "$PROVISION_TOKEN"'
        result = subprocess.run([SH, "-c", script, "sh", name], capture_output=True, text=True, timeout=30)
        return result.stdout if result.returncode == 0 else None

    def test_linux_wizard_reads_server_and_authorization_from_the_file_name(self):
        self.assertEqual(self.parse(f"RabbitDLP-Setup_b89.example.com_{TOKEN}.run"), f"https://b89.example.com|{TOKEN}")
        self.assertEqual(self.parse(f"RabbitDLP-Setup_B89.Local~8443_{TOKEN.upper()} (2).run"),
                         f"https://b89.local:8443|{TOKEN}")
        self.assertIsNone(self.parse("RabbitDLP-Setup-linux-x64.run"))
        self.assertIsNone(self.parse(f"RabbitDLP-Setup_evil_host_{TOKEN}.run"))
        self.assertIsNone(self.parse(f"RabbitDLP-Setup_b89.example.com_{TOKEN}.run.sh"))

    def test_run_stub_hands_its_name_to_the_wizard(self):
        self.assertIn('[ -n "$TAG_NAME" ] || TAG_NAME="$(basename "$SELF")"', installers.RUN_STUB)
        self.assertIn('RABBITDLP_INSTALLER_NAME="$TAG_NAME"', installers.RUN_STUB)

    def test_macos_postinstall_reads_the_package_name(self):
        text = (ROOT / "installers" / "macos" / "postinstall").read_text(encoding="utf-8")
        self.assertIn('${PACKAGE_PATH:-${1:-}}', text)
        self.assertIn("--scope fixed-volumes", text)


class UnixSingleInstallerTest(unittest.TestCase):
    """One .run and one .pkg per system, each with the x64 and ARM64 payloads (docs/33)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.zips = {}
        for architecture in ("x64", "arm64"):
            path = self.root / f"{architecture}.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("manifest.json", '{"productVersion":"1.4.0","architecture":"%s"}' % architecture)
                archive.writestr("install-unix-endpoint.sh", "#!/bin/sh\necho %s\n" % architecture)
                archive.writestr("THIRD-PARTY-NOTICES.txt", "YARA-X Authors")
            self.zips[architecture] = path

    def tearDown(self):
        self.temp.cleanup()

    def test_linux_run_carries_both_payloads_and_selects_by_architecture(self):
        output = self.root / "RabbitDLP-Setup-linux.run"
        installers.build_linux_universal_run(self.zips, output, version="1.4.0")
        data = output.read_bytes()
        header = data[: data.index(b"\nexit \"$status\"\n") + 1].decode("ascii")
        values = dict(re.findall(r"^(X64_\w+|ARM64_\w+)=(\S+)$", header, re.M))
        for prefix in ("X64", "ARM64"):
            offset, size = int(values[f"{prefix}_OFFSET"]), int(values[f"{prefix}_SIZE"])
            payload = data[offset:offset + size]
            self.assertEqual(installers.sha256(payload), values[f"{prefix}_SHA256"])
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
                names = archive.getnames()
                self.assertIn("rabbitdlp-setup-wizard.sh", names)
                self.assertIn(prefix.lower() if prefix == "X64" else "arm64",
                              archive.extractfile("manifest.json").read().decode())
        self.assertEqual(int(values["ARM64_OFFSET"]), int(values["X64_OFFSET"]) + int(values["X64_SIZE"]))
        self.assertIn("aarch64|arm64) OFFSET=$ARM64_OFFSET", header)
        self.assertIn('grep -a \'^RABBITDLP-PROVISION=\'', header)
        self.assertIn('RABBITDLP_INSTALLER_NAME="$TAG_NAME"', header)
        self.assertEqual(output.read_bytes(), data)
        again = self.root / "again" / "RabbitDLP-Setup-linux.run"
        again.parent.mkdir()
        installers.build_linux_universal_run(self.zips, again, version="1.4.0")
        self.assertEqual(again.read_bytes(), data, "deterministic")

    def test_macos_pkg_carries_both_payloads_for_both_architectures(self):
        output = self.root / "RabbitDLP-Setup-macos.pkg"
        installers.build_macos_universal_pkg(self.zips, output, version="1.4.0")
        data = output.read_bytes()
        self.assertTrue(data.startswith(b"xar!"))
        self.assertIn(b'hostArchitectures="x86_64,arm64"', data)
        postinstall = (ROOT / "installers" / "macos" / "postinstall").read_text(encoding="utf-8")
        self.assertIn('PAYLOAD_DIR="$HERE/rabbitdlp-arm64"', postinstall)
        self.assertIn("hw.optional.arm64", postinstall)
        self.assertEqual(installers._mode("rabbitdlp-arm64/install-unix-endpoint.sh"), 0o755)
        self.assertEqual(installers.BOOTSTRAPPER_FILES["macos"], "RabbitDLP-Setup-macos.pkg")
        with self.assertRaises(ValueError):
            installers.build_macos_universal_pkg({"x64": self.zips["x64"]}, output, version="1.4.0")


class WindowsWizardContractTest(unittest.TestCase):
    """Static checks of the Inno Setup script (ISCC compiles it in the release image)."""

    def setUp(self):
        self.iss = (ROOT / "rabbitdlp-setup.iss").read_text(encoding="utf-8")
        self.install = (ROOT / "install-windows-endpoint.ps1").read_text(encoding="utf-8-sig")

    def test_one_click_wizard(self):
        self.assertIn("DisableDirPage=yes", self.iss)
        self.assertNotIn("[Run]", self.iss, "the wizard must not open the administration console")
        self.assertIn("ParseProvisionedName(ExtractFileName(ExpandConstant('{srcexe}'))", self.iss)
        self.assertIn("{param:PROVISION|}", self.iss)
        self.assertIn("(PageID = wpReady) and (Provisioned or KeepScope)", self.iss)
        self.assertIn('#define AllowedArchitectures "x64compatible or arm64"', self.iss)
        self.assertIn("WizardStyle=modern dark", self.iss)
        self.assertIn("WizardImageFile=branding\\rabbitdlp-wizard-100.png", self.iss)
        for percent in (100, 125, 150, 175, 200):
            self.assertTrue((ROOT / "branding" / f"rabbitdlp-wizard-{percent}.png").is_file())
            self.assertTrue((ROOT / "branding" / f"rabbitdlp-wizard-small-{percent}.png").is_file())
        self.assertIn("AppPublisher={#PublisherName}", self.iss)

    def test_repair_keeps_the_existing_endpoint(self):
        self.assertIn("if KeepScope then TokenValue := '';", self.iss)
        self.assertIn("[string]$setup.scopeMode -eq 'keep'", self.install)

    def test_installer_checks_the_authorization_before_changing_the_endpoint(self):
        check = self.install.index("Test-RabbitDlpProvisioning -ControlPlane")
        wazuh = self.install.index("Install-WazuhAgentIfMissing -AgentManager $WazuhManager")
        self.assertLess(check, wazuh)
        self.assertIn("device = (Get-RabbitDlpDeviceFacts -Architecture $architecture)", self.install)

    def test_provisioned_install_asks_only_for_the_device_name(self):
        # Wazuh: administrador y contraseña llegan de la consola; el alcance es siempre todo el equipo.
        # Wazuh nunca se pregunta; un instalador sin autorización no ofrece modo manual.
        self.assertIn("if (PageID = WazuhPage.ID) or (PageID = WazuhCredentialsPage.ID) then Result := True;", self.iss)
        self.assertIn("function InitializeSetup: Boolean;", self.iss)
        self.assertIn("ReadProvisioningTag(ProvisionedUrl, ProvisionedToken)", self.iss)
        self.assertIn("RABBITDLP-PROVISION=", self.iss)
        self.assertIn("provisioningCheckToken", self.install)
        # Reparar un equipo ya conectado no consume la autorización: el administrador Wazuh vacío no
        # debe frenar el instalador antes de consultarlo a la consola (fallo de 1.4.4).
        self.assertIn("if (-not [string]::IsNullOrWhiteSpace($WazuhManager) -and $WazuhManager -notmatch", self.install)
        early = self.install.index("throw 'WazuhManager must be a host name or IPv4 address.'")
        cloud = self.install.index("Test-RabbitDlpProvisioning -ControlPlane ([Uri]$DlpControlPlaneUrl) -Token $script:ProvisioningCheckToken")
        resolved = self.install.index("No se pudo obtener el administrador Wazuh de la consola B89")
        self.assertLess(early, cloud)
        self.assertLess(cloud, resolved)

    def test_windows_scripts_work_in_any_language(self):
        # Cuentas por SID: «Administrators» se llama «Administradores» en un Windows en español y
        # icacls fallaba al proteger authd.pass (fallo de 1.4.4).
        for name in ("install-windows-endpoint.ps1", "ferrispector.ps1", "rabbitdlp-quarantine.ps1",
                     "remove-windows-endpoint.ps1", "rabbitdlp-clipboard-guard.ps1"):
            text = (ROOT / name).read_text(encoding="utf-8-sig")
            code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
            for localized in ("BUILTIN\\Administrators", "'SYSTEM:", "NT AUTHORITY\\", "'Administrators"):
                self.assertNotIn(localized, code, f"{name} usa el nombre localizado {localized}")
        # DACL nueva por SID (Ferrispector cd8e0b8f): sin icacls /inheritance:r ni Set-Acl.
        self.assertIn("foreach ($sid in @('S-1-5-18', 'S-1-5-32-544'))", self.install)
        self.assertIn("SetAccessRuleProtection($true, $false)", self.install)
        # El mismo administrador escrito como IP o como nombre no se vuelve a registrar.
        self.assertIn("function Test-WazuhSameManager", self.install)

    def test_console_hands_out_the_wazuh_agents_address(self):
        # 1514/1515 no pasan por el ALB del nombre web: van a la EIP publicada como agents.<host>.
        deploy = (ROOT.parents[2] / "aws-poweruser" / "scripts" / "deploy-host.sh").read_text(encoding="utf-8")
        self.assertIn('wazuh_manager="agents.$SOC_HOSTNAME"', deploy)
        self.assertIn('wazuh_manager="${wazuh_manager:+$wazuh_manager,}$wazuh_public_ip"', deploy)
        self.assertNotIn("printf 'B89_DLP_WAZUH_MANAGER=%s\\n' \"$SOC_HOSTNAME\"", deploy)
        self.assertIn("if PageID = WatchPage.ID then Result := True;", self.iss)
        self.assertIn("else ScopeValue := 'fixed-volumes';", self.iss)
        self.assertIn("Use-RabbitDlpCloudWazuh -Answer $provisioning", self.install)
        self.assertIn("$version = '4.14.8'", self.install, "el agente no puede ser más nuevo que el administrador")
        unix = (ROOT / "install-unix-endpoint.sh").read_text(encoding="utf-8")
        self.assertIn("--wazuh-out", unix)
        self.assertIn("WAZUH_AGENT_VERSION=4.14.8", unix)
        self.assertIn("remove_wazuh_installed_now", unix)
        wizard = (ROOT / "installers" / "unix" / "rabbitdlp-setup-wizard.sh").read_text(encoding="utf-8")
        postinstall = (ROOT / "installers" / "macos" / "postinstall").read_text(encoding="utf-8")
        self.assertNotIn("'Elegir carpetas'", wizard)
        self.assertNotIn("'Elegir carpetas'", postinstall)

    def test_pe_authenticode_detection(self):
        self.assertFalse(installers.pe_has_authenticode(b"not a pe"))
        # Minimal PE32+ header with an empty certificate directory.
        image = bytearray(1024)
        image[0:2] = b"MZ"
        image[0x3C:0x40] = (0x80).to_bytes(4, "little")
        image[0x80:0x84] = b"PE\0\0"
        image[0x98:0x9A] = (0x20B).to_bytes(2, "little")
        self.assertFalse(installers.pe_has_authenticode(bytes(image)))
        security = 0x98 + 112 + 4 * 8
        image[security:security + 8] = (512).to_bytes(4, "little") + (256).to_bytes(4, "little")
        self.assertTrue(installers.pe_has_authenticode(bytes(image)))



class EgressContainmentTest(unittest.TestCase):
    """Zonas de salida (docs/33): un hallazgo que llega a un USB o a la nube queda en cuarentena."""

    def setUp(self):
        # /tmp está en las exclusiones de fixed-volumes: el USB de prueba tiene que vivir fuera.
        self.temp = tempfile.TemporaryDirectory(dir=str(Path.home()))
        root = Path(self.temp.name)
        self.usb = root / "usb"
        self.data = root / "data"
        self.usb.mkdir()
        self.data.mkdir()
        (self.data / "fingerprints.sha256").write_text("", encoding="utf-8")
        self.config = {
            "events_path": str(self.data / "events.jsonl"),
            "fingerprints_path": str(self.data / "fingerprints.sha256"),
            "quarantine_path": str(self.data / "quarantine"),
            "rules_path": str(self.data / "rules.yarc"),
            "yara_path": "yr",
            "watch_roots": [],
            "scope_mode": "fixed-volumes",
            "max_file_bytes": 1024 * 1024,
            "max_files_per_cycle": 100,
        }
        self.state = {"files": {}, "revision": 3, "policy_sha256": "f" * 64, "remote_policy_ready": True,
                      "enabled_rule_ids": ["B89_CRED_GITHUB_TOKEN"], "policy_version": "1.1.0",
                      "egress_control": {"enabled": True, "zones": ["usb"], "action": "quarantine"}}
        output = json.dumps({"path": "x", "rules": [{"identifier": "B89_CRED_GITHUB_TOKEN", "strings": []}]})
        self.saved = (ferrispector.subprocess.run, ferrispector.removable_mounts, ferrispector.cloud_roots)
        ferrispector.subprocess.run = lambda *args, **kwargs: types.SimpleNamespace(returncode=0, stdout=output)
        ferrispector.removable_mounts = lambda *args, **kwargs: [str(self.usb)]
        ferrispector.cloud_roots = lambda *args, **kwargs: []
        ferrispector.EGRESS_CACHE["at"] = float("-inf")

    def tearDown(self):
        ferrispector.subprocess.run, ferrispector.removable_mounts, ferrispector.cloud_roots = self.saved
        ferrispector.EGRESS_CACHE["at"] = float("-inf")
        self.temp.cleanup()

    def events(self):
        path = self.data / "events.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def test_credential_copied_to_usb_is_quarantined_with_owner(self):
        secret = self.usb / "claves.txt"
        secret.write_text("token=ghp_" + "a" * 36, encoding="utf-8")
        ferrispector.walk_egress(self.config, self.state)
        self.assertFalse(secret.exists(), "el archivo debe salir del USB")
        matches = [event for event in self.events() if event.get("event_type") == "match"]
        self.assertEqual(len(matches), 1)
        self.assertEqual((matches[0]["egress_zone"], matches[0]["egress_action"]), ("usb", "quarantined"))
        self.assertTrue(matches[0]["file_owner"])
        self.assertTrue(matches[0]["quarantine_id"])

    def test_alert_only_leaves_the_file(self):
        self.state["egress_control"]["action"] = "alert"
        secret = self.usb / "claves.txt"
        secret.write_text("token", encoding="utf-8")
        ferrispector.walk_egress(self.config, self.state)
        self.assertTrue(secret.exists())
        self.assertEqual(self.events()[0]["egress_action"], "alerted")

    def test_usb_under_a_system_mount_point_is_reviewed(self):
        # Los USB se montan en /media, /run/media o /Volumes, que el modo fixed-volumes excluye.
        system = ferrispector.host_os()
        saved = ferrispector.UNIX_SYSTEM_EXCLUSIONS
        ferrispector.UNIX_SYSTEM_EXCLUSIONS = {**saved, system: (str(self.usb.parent),)}
        try:
            secret = self.usb / "claves.txt"
            secret.write_text("token", encoding="utf-8")
            self.config["exclude_paths"] = [str(self.usb)]
            ferrispector.walk_egress(self.config, self.state)
            self.assertTrue(secret.exists(), "una exclusión del administrador se respeta")
            self.config["exclude_paths"] = []
            ferrispector.walk_egress(self.config, self.state)
            self.assertFalse(secret.exists(), "el archivo debe salir del USB")
        finally:
            ferrispector.UNIX_SYSTEM_EXCLUSIONS = saved

    def test_disabled_policy_walks_nothing(self):
        self.state["egress_control"]["enabled"] = False
        (self.usb / "claves.txt").write_text("token", encoding="utf-8")
        ferrispector.walk_egress(self.config, self.state)
        self.assertEqual(self.events(), [])

    def test_policy_parsing(self):
        self.assertEqual(ferrispector.parse_egress_control(None)["enabled"], False)
        self.assertEqual(ferrispector.parse_egress_control({"enabled": True, "zones": ["usb", "cloud"], "action": "alert"}),
                         {"enabled": True, "zones": ["cloud", "usb"], "action": "alert"})
        # Una zona que el agente no conoce (p. ej. «clipboard» en Linux) se ignora: no invalida la política.
        self.assertEqual(ferrispector.parse_egress_control({"enabled": True, "zones": ["usb", "clipboard"], "action": "alert"})["zones"], ["usb"])
        with self.assertRaises(ValueError):
            ferrispector.parse_egress_control({"enabled": True, "zones": [3], "action": "alert"})
        with self.assertRaises(ValueError):
            ferrispector.parse_egress_control({"enabled": True, "zones": ["usb"], "action": "delete"})

    def test_cloud_folder_names(self):
        for name in ("OneDrive", "OneDrive - Contoso", "Dropbox", "Google Drive", "iCloud Drive"):
            self.assertTrue(ferrispector.CLOUD_FOLDER.match(name), name)
        self.assertIsNone(ferrispector.CLOUD_FOLDER.match("Documentos"))


if __name__ == "__main__":
    unittest.main()
