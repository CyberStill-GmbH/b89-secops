"""RabbitDLP package contract: builders and installers agree on one manifest schema.

Runs offline with synthetic engine and rule files. Every package produced by
``build_package`` must be accepted by the installer contract of its own platform and
architecture and rejected for any other combination, before the installer touches the host.

    python3 -m unittest discover -s infra/wazuh/endpoint/tests -p 'test_*.py' -v
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

FERRISPECTOR = pathlib.Path(__file__).resolve().parents[1] / "ferrispector"
sys.path.insert(0, str(FERRISPECTOR))
import package_contract as contract  # noqa: E402

_spec = importlib.util.spec_from_file_location("build_release_packages", FERRISPECTOR / "build-release-packages.py")
assert _spec and _spec.loader
builder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(builder)

PLATFORMS = list(builder.ASSETS)
POLICY_SHA = "1" * 64
CATALOG_SHA = contract.sha256_bytes((FERRISPECTOR / "policy" / "fingerprints.sha256").read_bytes())
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")


def synthetic_inputs(directory: pathlib.Path) -> tuple[dict[str, pathlib.Path], pathlib.Path]:
    engines: dict[str, pathlib.Path] = {}
    for platform, (_, _, kind) in builder.ASSETS.items():
        engine = directory / f"{platform}-yr{'.exe' if kind == 'windows' else ''}"
        engine.write_bytes(f"synthetic yara-x engine for {platform}\n".encode("ascii"))
        engines[platform] = engine
    rules = directory / "dlp-rules.yarc"
    rules.write_bytes(b"synthetic compiled rules\n")
    return engines, rules


def build(platform: str, directory: pathlib.Path, engines, rules, **options) -> pathlib.Path:
    _, expected, kind = builder.ASSETS[platform]
    output = directory / f"RabbitDLP-{platform}.zip"
    builder.build_package(platform, expected, kind, engines[platform], rules, POLICY_SHA, CATALOG_SHA, output, **options)
    return output


def extract(package: pathlib.Path, directory: pathlib.Path) -> pathlib.Path:
    target = directory / (package.stem + "-extracted")
    with zipfile.ZipFile(package) as archive:
        archive.extractall(target)
    return target


def installer_check(extracted: pathlib.Path, os_name: str, architecture: str) -> subprocess.CompletedProcess[str]:
    """Exactly what install-unix-endpoint.sh runs, using the contract shipped in the package."""
    return subprocess.run(
        [sys.executable, "-I", str(extracted / "package_contract.py"), "check", str(extracted), os_name, architecture],
        capture_output=True, text=True, check=False,
    )


class PackageManifestContractTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = pathlib.Path(temporary.name)
        self.engines, self.rules = synthetic_inputs(self.directory)

    def test_every_package_is_accepted_only_by_its_own_platform_and_architecture(self):
        for platform in PLATFORMS:
            os_name, architecture = contract.split_platform(platform)
            extracted = extract(build(platform, self.directory, self.engines, self.rules), self.directory)
            manifest = json.loads((extracted / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(contract.MANIFEST_SCHEMA, manifest["manifestSchema"])
            self.assertEqual((platform, os_name, architecture), (manifest["platform"], manifest["os"], manifest["architecture"]))
            contract.check_extracted_package(extracted, os_name, architecture)
            for other_os in contract.OPERATING_SYSTEMS:
                for other_architecture in contract.ARCHITECTURES:
                    if (other_os, other_architecture) == (os_name, architecture):
                        continue
                    with self.subTest(package=platform, host=f"{other_os}-{other_architecture}"):
                        with self.assertRaisesRegex(contract.ContractError, "no corresponde a esta plataforma"):
                            contract.check_extracted_package(extracted, other_os, other_architecture)

    def test_unix_installer_command_accepts_matching_host_and_rejects_others(self):
        for platform in ("macos-x64", "macos-arm64", "linux-x64", "linux-arm64"):
            os_name, architecture = contract.split_platform(platform)
            extracted = extract(build(platform, self.directory, self.engines, self.rules), self.directory)
            with self.subTest(platform=platform):
                self.assertEqual(0, installer_check(extracted, os_name, architecture).returncode)
                wrong_architecture = "x64" if architecture == "arm64" else "arm64"
                wrong_os = "linux" if os_name == "macos" else "macos"
                for host in ((os_name, wrong_architecture), (wrong_os, architecture)):
                    result = installer_check(extracted, *host)
                    self.assertEqual(1, result.returncode, host)
                    self.assertIn("no corresponde a esta plataforma y arquitectura", result.stderr)

    def test_unix_installer_validates_through_the_shared_contract_before_changing_the_host(self):
        script = (FERRISPECTOR / "install-unix-endpoint.sh").read_text(encoding="utf-8")
        check = script.index('package_contract.py" check "$SCRIPT_DIR" "$OS" "$ARCH"')
        self.assertLess(check, script.index("install -d"))
        self.assertLess(check, script.index("--watch-root) ["))
        self.assertNotIn("apple-darwin", script)
        self.assertNotIn("unknown-linux-gnu", script)
        self.assertNotIn('"platform":target', (FERRISPECTOR / "build-unix-package.sh").read_text(encoding="utf-8"))

    def test_windows_installer_validates_through_the_shared_contract_before_changing_the_host(self):
        script = (FERRISPECTOR / "install-windows-endpoint.ps1").read_text(encoding="utf-8-sig")
        check = script.index("Assert-RabbitDlpPackageManifest -Manifest $manifest -Architecture $architecture")
        self.assertLess(check, script.index("Install-WazuhAgentIfMissing -AgentManager"))
        packaged = set(zipfile.ZipFile(build("windows-arm64", self.directory, self.engines, self.rules)).namelist())
        self.assertTrue({"rabbitdlp-package-contract.ps1", "remove-windows-endpoint.ps1", "install-windows-endpoint.ps1"} <= packaged)

    def test_legacy_and_tampered_packages_are_rejected(self):
        extracted = extract(build("linux-x64", self.directory, self.engines, self.rules), self.directory)
        manifest_path = extracted / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        legacy = {key: value for key, value in manifest.items() if key not in {"manifestSchema", "os"}}
        legacy["platform"] = "unknown-linux-gnu"
        with self.assertRaisesRegex(contract.ContractError, "esquema"):
            contract.validate_manifest(legacy, "linux", "x64")
        for mode in contract.ACCEPTED_INSTALL_MODES:
            contract.validate_manifest({**manifest, "installMode": mode}, "linux", "x64")
        with self.assertRaisesRegex(contract.ContractError, "modo de instalación"):
            contract.validate_manifest({**manifest, "installMode": "anything else"}, "linux", "x64")

        engine = extracted / "bin" / "yr"
        engine.write_bytes(engine.read_bytes() + b"x")
        with self.assertRaisesRegex(contract.ContractError, "bin/yr no coincide"):
            contract.check_extracted_package(extracted, "linux", "x64")
        self.assertEqual(1, installer_check(extracted, "linux", "x64").returncode)

    def test_unix_entries_keep_execute_permission_and_zip_is_deterministic(self):
        first = build("macos-arm64", self.directory, self.engines, self.rules)
        digest = contract.sha256_bytes(first.read_bytes())
        modes = {item.filename: (item.external_attr >> 16) & 0o777 for item in zipfile.ZipFile(first).infolist()}
        self.assertEqual(0o755, modes["bin/yr"])
        self.assertEqual(0o755, modes["install-unix-endpoint.sh"])
        self.assertEqual(0o644, modes["manifest.json"])
        again = build("macos-arm64", self.directory, self.engines, self.rules)
        self.assertEqual(digest, contract.sha256_bytes(again.read_bytes()))

    @unittest.skipUnless(POWERSHELL, "PowerShell is not available")
    def test_windows_contract_in_powershell(self):
        contract_script = FERRISPECTOR / "rabbitdlp-package-contract.ps1"
        cases = []
        for platform in ("windows-x64", "windows-arm64", "linux-x64"):
            extracted = extract(build(platform, self.directory, self.engines, self.rules), self.directory)
            for architecture in contract.ARCHITECTURES:
                expected = platform == f"windows-{architecture}"
                cases.append((extracted / "manifest.json", architecture, expected))
        lines = [f". '{contract_script}'"]
        for manifest, architecture, _ in cases:
            lines.append(
                f"$m = Get-Content -LiteralPath '{manifest}' -Raw | ConvertFrom-Json; "
                f"try {{ Assert-RabbitDlpPackageManifest -Manifest $m -Architecture '{architecture}'; 'ACCEPT' }} "
                f"catch {{ 'REJECT' }}"
            )
        result = subprocess.run(
            [POWERSHELL, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "\n".join(lines)],
            capture_output=True, text=True, check=True,
        )
        verdicts = [line.strip() for line in result.stdout.splitlines() if line.strip() in {"ACCEPT", "REJECT"}]
        self.assertEqual(["ACCEPT" if expected else "REJECT" for *_, expected in cases], verdicts)


class ReleaseTraceabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = pathlib.Path(temporary.name)
        self.engines, self.rules = synthetic_inputs(self.directory)

    def release(self, output: pathlib.Path, **options):
        return builder.build_release(output, self.engines, self.rules, POLICY_SHA, CATALOG_SHA, **options)

    def test_release_manifest_versioned_names_aliases_and_sbom(self):
        output = self.directory / "release"
        release = self.release(output)
        self.assertEqual(builder.RELEASE_MANIFEST_SCHEMA, release["releaseManifestSchema"])
        self.assertEqual(contract.PRODUCT_VERSION, release["productVersion"])
        self.assertEqual("1.24.0", release["engine"]["version"])
        self.assertEqual(POLICY_SHA, release["policy"]["sourceSha256"])
        self.assertTrue(release["source"]["commit"])
        self.assertEqual(sorted(PLATFORMS), sorted(item["platform"] for item in release["packages"]))
        for item in release["packages"]:
            versioned = output / item["file"]
            self.assertEqual(f"RabbitDLP-{contract.PRODUCT_VERSION}-{item['platform']}-{item['sha256'][:12]}.zip", item["file"])
            self.assertTrue(item["accepted"], item["contractErrors"])
            self.assertEqual(item["sha256"], contract.sha256_bytes(versioned.read_bytes()))
            self.assertEqual(item["size"], versioned.stat().st_size)
            self.assertEqual(versioned.read_bytes(), (output / item["alias"]).read_bytes())
            self.assertFalse(item["minimumOs"]["verified"])
            self.assertIn("manifest.json", item["components"])
        on_disk = json.loads((output / builder.RELEASE_MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual(release, on_disk)
        self.assertEqual({"signed": False, "method": None}, {k: on_disk["signing"][k] for k in ("signed", "method")})
        self.assertIn("unsigned", on_disk["signing"]["reason"])
        self.assertFalse((output / "release-manifest.json.sig").exists())

        sbom = json.loads((output / builder.SBOM_FILE).read_text(encoding="utf-8"))
        self.assertEqual(("CycloneDX", "1.5"), (sbom["bomFormat"], sbom["specVersion"]))
        engines = [c for c in sbom["components"] if c["name"] == "yara-x-cli"]
        self.assertEqual(6, len(engines))
        self.assertTrue(all(c["licenses"][0]["license"]["id"] == "BSD-3-Clause" for c in engines))
        self.assertEqual(release["sbom"]["sha256"], contract.sha256_bytes((output / builder.SBOM_FILE).read_bytes()))
        self.assertEqual([contract.STARTER_POLICY_SOURCE], [item["name"] for item in release["policy"]["policySources"]])
        self.assertFalse(set(contract.VALIDATED_RULE_IDS) & set(release["policy"]["compiledRuleIds"]))

        again = self.release(self.directory / "again")
        self.assertEqual([p["sha256"] for p in release["packages"]], [p["sha256"] for p in again["packages"]])

    def test_package_failing_the_contract_is_listed_unavailable_without_alias(self):
        output = self.directory / "partial"
        output.mkdir()
        (output / "RabbitDLP-macos-arm64.zip").write_bytes(b"stale alias from a previous build")
        original = builder.verify_package

        def broken_macos(path, platform):
            errors, components = original(path, platform)
            return (["El paquete no corresponde a esta plataforma y arquitectura."] if platform == "macos-arm64" else errors), components

        builder.verify_package = broken_macos
        self.addCleanup(setattr, builder, "verify_package", original)
        release = self.release(output)
        rejected = next(item for item in release["packages"] if item["platform"] == "macos-arm64")
        self.assertFalse(rejected["accepted"])
        self.assertIsNone(rejected["alias"])
        self.assertTrue(rejected["contractErrors"])
        self.assertFalse((output / "RabbitDLP-macos-arm64.zip").exists())
        self.assertTrue((output / rejected["file"]).exists())
        self.assertTrue(all(item["accepted"] for item in release["packages"] if item["platform"] != "macos-arm64"))

    def test_signing_hook_signs_windows_scripts_and_release_manifest(self):
        hook = self.directory / "fake_sign.py"
        hook.write_text(
            "import pathlib, sys\n"
            "mode, path = sys.argv[1], pathlib.Path(sys.argv[2])\n"
            "if mode == 'authenticode':\n"
            "    path.write_bytes(path.read_bytes() + b'\\r\\n# SIG # Begin signature block\\r\\n# test\\r\\n# SIG # End signature block\\r\\n')\n"
            "else:\n"
            "    path.with_name(path.name + '.sig').write_bytes(b'detached-test-signature')\n",
            encoding="utf-8",
        )
        output = self.directory / "signed"
        release = self.release(output, signing_hook=str(hook))
        self.assertTrue(release["signing"]["signed"])
        self.assertEqual(sorted(builder.windows_scripts()), release["signing"]["windowsScripts"])
        self.assertTrue((output / "release-manifest.json.sig").is_file())
        windows = next(item for item in release["packages"] if item["platform"] == "windows-x64")
        self.assertTrue(windows["accepted"])
        with zipfile.ZipFile(output / windows["file"]) as archive:
            self.assertIn(b"# SIG # Begin signature block", archive.read("install-windows-endpoint.ps1"))

        failing = self.directory / "failing_sign.py"
        failing.write_text("raise SystemExit(3)\n", encoding="utf-8")
        with self.assertRaises(subprocess.CalledProcessError):
            self.release(self.directory / "failed", signing_hook=str(failing))

    def test_fork_engine_release_pins_ferrispector_cli_and_its_commit(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        sources = {platform: builder.fork_engine(self.engines[platform], commit) for platform in PLATFORMS}
        starter = (FERRISPECTOR / "policy" / contract.STARTER_POLICY_SOURCE).read_text(encoding="utf-8")
        validated = (FERRISPECTOR / "policy" / contract.VALIDATED_POLICY_SOURCE).read_text(encoding="utf-8")
        described = [
            {"name": contract.STARTER_POLICY_SOURCE, "sha256": POLICY_SHA},
            {"name": contract.VALIDATED_POLICY_SOURCE, "sha256": "a" * 64},
        ]
        compiled = sorted(set(contract.rule_identifiers(starter)) | set(contract.VALIDATED_RULE_IDS))
        self.assertEqual(list(contract.VALIDATED_RULE_IDS), sorted(contract.rule_identifiers(validated)))
        output = self.directory / "fork"
        release = self.release(output, engine_sources=sources, policy_sources=described, compiled_rule_ids=compiled)
        self.assertEqual({"name": contract.FORK_ENGINE, "version": contract.FORK_ENGINE_VERSION}, release["engine"])
        for item in release["packages"]:
            self.assertTrue(item["accepted"], item["contractErrors"])
            with zipfile.ZipFile(output / item["file"]) as archive:
                manifest = json.loads(archive.read("manifest.json"))
            self.assertEqual(contract.FORK_ENGINE, manifest["engine"])
            self.assertEqual(described, manifest["policySources"])
            self.assertEqual(compiled, manifest["compiledRuleIds"])
            self.assertEqual(f"{builder.FORK_REPOSITORY}/tree/{commit}", manifest["sourceUrl"])
            self.assertEqual(manifest["engineBinarySha256"], manifest["sourceArchiveSha256"])
        sbom = json.loads((output / builder.SBOM_FILE).read_text(encoding="utf-8"))
        engines = [c for c in sbom["components"] if c["name"] == "ferrispector-cli"]
        self.assertEqual(6, len(engines))
        self.assertTrue(all(c["purl"].endswith("@" + commit) for c in engines))


class EngineIdentityTests(unittest.TestCase):
    def test_contract_rejects_an_engine_it_does_not_pin(self):
        with self.assertRaises(contract.ContractError):
            contract.package_manifest(
                os_name="linux", architecture="x64", policy_name="p", policy_version="1", policy_source_sha256="1" * 64,
                fingerprint_catalog_sha256="2" * 64, source_url="u", source_archive_sha256="3" * 64,
                engine_binary_sha256="4" * 64, rules_sha256="5" * 64, engine="YARA-X CLI", engine_version="9.9.9")

    def test_fork_engine_version_matches_the_cargo_workspace(self):
        # Only in the Ferrispector repository: b89-secops vendors the agent, not the engine workspace.
        workspace_toml = FERRISPECTOR.parents[1] / "Cargo.toml"
        if not workspace_toml.is_file() or "[workspace.package]" not in workspace_toml.read_text(encoding="utf-8"):
            self.skipTest("Ferrispector engine workspace not vendored in this repository")
        cargo = workspace_toml.read_text(encoding="utf-8")
        workspace = cargo.split("[workspace.package]", 1)[1].split("\n[", 1)[0]
        version = next(line.split("=", 1)[1].strip().strip('"') for line in workspace.splitlines()
                       if line.startswith("version"))
        self.assertEqual(version, contract.FORK_ENGINE_VERSION)
        bindings = (FERRISPECTOR.parents[1] / "py" / "Cargo.toml").read_text(encoding="utf-8")
        pep440 = version.replace("-", "+", 1)
        self.assertTrue(
            "version.workspace = true" in bindings
            or f'version = "{pep440}"' in bindings
        )

    def test_windows_contract_pins_the_same_engines(self):
        script = (FERRISPECTOR / "rabbitdlp-package-contract.ps1").read_text(encoding="utf-8-sig")
        for name, version in contract.ACCEPTED_ENGINES:
            self.assertIn(f"'{name} {version}'", script)
        self.assertIn(f"'{contract.STARTER_POLICY_SOURCE}'", script)
        self.assertIn(f"'{contract.VALIDATED_POLICY_SOURCE}'", script)
        for rule_id in contract.VALIDATED_RULE_IDS:
            self.assertIn(f"'{rule_id}'", script)


if __name__ == "__main__":
    unittest.main()
