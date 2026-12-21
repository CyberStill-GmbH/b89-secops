"""Validator rules: engine selection, manifest contract, and opt-in enablement.

Runs without a fork-built ``yr``. The scan that compiles ``import "dlp"`` is skipped unless
``RABBITDLP_FORK_YR`` points at that binary; CI sets it after ``cargo build --bin yr``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import Mock, patch

FERRISPECTOR = pathlib.Path(__file__).resolve().parents[1] / "ferrispector"
TESTS = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(FERRISPECTOR))
import package_contract as contract  # noqa: E402

_spec = importlib.util.spec_from_file_location("build_release_packages", FERRISPECTOR / "build-release-packages.py")
assert _spec and _spec.loader
builder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(builder)

_agent_spec = importlib.util.spec_from_file_location("ferrispector_agent", FERRISPECTOR / "ferrispector.py")
assert _agent_spec and _agent_spec.loader
agent = importlib.util.module_from_spec(_agent_spec)
_agent_spec.loader.exec_module(agent)

_runner_spec = importlib.util.spec_from_file_location("run_dlp_corpus", TESTS / "run-dlp-corpus.py")
assert _runner_spec and _runner_spec.loader
corpus_runner = importlib.util.module_from_spec(_runner_spec)
_runner_spec.loader.exec_module(corpus_runner)

POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")
FORK_YR = os.environ.get("RABBITDLP_FORK_YR", "").strip()
STARTER = FERRISPECTOR / "policy" / contract.STARTER_POLICY_SOURCE
VALIDATED = FERRISPECTOR / "policy" / contract.VALIDATED_POLICY_SOURCE
CARD = "B89_PII_PAYMENT_CARD_LUHN"
EIGHT = "B89_PII_EIGHT_DIGITS"


def starter_ids() -> list[str]:
    return sorted(contract.rule_identifiers(STARTER.read_text(encoding="utf-8")))


def manifest_for(engine_name: str, *, sources: list[dict[str, str]], rule_ids: list[str]) -> dict:
    version = contract.FORK_ENGINE_VERSION if engine_name == contract.FORK_ENGINE else contract.ENGINE_VERSION
    return contract.package_manifest(
        os_name="windows", architecture="x64", policy_name="approved-dlp-rules", policy_version="1.0.0",
        policy_source_sha256=sources[0]["sha256"], fingerprint_catalog_sha256="2" * 64,
        source_url="https://example.invalid/engine", source_archive_sha256="3" * 64,
        engine_binary_sha256="4" * 64, rules_sha256="5" * 64,
        engine=engine_name, engine_version=version,
        policy_sources=sources, compiled_rule_ids=rule_ids,
    )


class PolicySelectionTests(unittest.TestCase):
    def test_upstream_compiles_the_starter_file_only(self):
        names = [path.name for path in builder.policy_sources_for(contract.ENGINE)]
        self.assertEqual([contract.STARTER_POLICY_SOURCE], names)

    def test_fork_compiles_starter_and_validated_identifiers(self):
        names = [path.name for path in builder.policy_sources_for(contract.FORK_ENGINE)]
        self.assertEqual([contract.STARTER_POLICY_SOURCE, contract.VALIDATED_POLICY_SOURCE], names)
        described, rule_ids = builder.describe_policy(builder.policy_sources_for(contract.FORK_ENGINE))
        self.assertEqual(contract.sha256_bytes(STARTER.read_bytes()), described[0]["sha256"])
        self.assertEqual(contract.sha256_bytes(VALIDATED.read_bytes()), described[1]["sha256"])
        self.assertEqual(rule_ids, sorted(rule_ids))
        self.assertTrue(set(contract.VALIDATED_RULE_IDS) <= set(rule_ids))
        self.assertEqual(list(contract.VALIDATED_RULE_IDS), sorted(contract.rule_identifiers(VALIDATED.read_text(encoding="utf-8"))))

    def test_default_package_records_starter_rules_and_validates(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            binary = directory / "yr"
            binary.write_bytes(b"synthetic\n")
            rules = directory / "dlp-rules.yarc"
            rules.write_bytes(b"synthetic rules\n")
            output = directory / "package.zip"
            policy_sha = "1" * 64
            builder.build_package(
                "linux-x64", "a" * 64, "unix", binary, rules, policy_sha, "2" * 64, output,
            )
            with zipfile.ZipFile(output) as archive:
                manifest = json.loads(archive.read("manifest.json"))
        contract.validate_manifest(manifest, "linux", "x64")
        self.assertEqual(contract.ENGINE, manifest["engine"])
        self.assertEqual([{"name": contract.STARTER_POLICY_SOURCE, "sha256": policy_sha}], manifest["policySources"])
        self.assertEqual(starter_ids(), manifest["compiledRuleIds"])
        self.assertFalse(set(contract.VALIDATED_RULE_IDS) & set(manifest["compiledRuleIds"]))


class ManifestContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.starter = [{"name": contract.STARTER_POLICY_SOURCE, "sha256": "1" * 64}]
        self.both = self.starter + [{"name": contract.VALIDATED_POLICY_SOURCE, "sha256": "a" * 64}]
        self.starter_rules = starter_ids()
        self.fork_rules = sorted(set(self.starter_rules) | set(contract.VALIDATED_RULE_IDS))

    def test_legacy_manifest_without_the_new_fields_stays_valid(self):
        manifest = manifest_for(contract.ENGINE, sources=self.starter, rule_ids=self.starter_rules)
        del manifest["policySources"]
        del manifest["compiledRuleIds"]
        contract.validate_manifest(manifest, "windows", "x64")

    def test_fork_package_must_list_the_validated_source_and_rule_ids(self):
        contract.validate_manifest(
            manifest_for(contract.FORK_ENGINE, sources=self.both, rule_ids=self.fork_rules), "windows", "x64")
        with self.assertRaisesRegex(contract.ContractError, "reglas validadas"):
            contract.validate_manifest(
                manifest_for(contract.FORK_ENGINE, sources=self.starter, rule_ids=self.starter_rules), "windows", "x64")
        missing = [rule for rule in self.fork_rules if rule != CARD]
        with self.assertRaisesRegex(contract.ContractError, "no compiló una regla validada"):
            contract.validate_manifest(
                manifest_for(contract.FORK_ENGINE, sources=self.both, rule_ids=missing), "windows", "x64")

    def test_upstream_package_must_not_list_validator_rules(self):
        contract.validate_manifest(
            manifest_for(contract.ENGINE, sources=self.starter, rule_ids=self.starter_rules), "windows", "x64")
        with self.assertRaisesRegex(contract.ContractError, "módulo dlp"):
            contract.validate_manifest(
                manifest_for(contract.ENGINE, sources=self.both, rule_ids=self.fork_rules), "windows", "x64")
        with self.assertRaisesRegex(contract.ContractError, "solo compila el motor Ferrispector"):
            contract.validate_manifest(
                manifest_for(contract.ENGINE, sources=self.starter, rule_ids=self.fork_rules), "windows", "x64")

    def test_one_new_field_without_the_other_is_rejected(self):
        manifest = manifest_for(contract.ENGINE, sources=self.starter, rule_ids=self.starter_rules)
        del manifest["compiledRuleIds"]
        with self.assertRaisesRegex(contract.ContractError, "incompleta"):
            contract.validate_manifest(manifest, "windows", "x64")

    @unittest.skipUnless(POWERSHELL, "PowerShell is not available")
    def test_powershell_contract_accepts_the_same_shapes(self):
        cases = [
            ("legacy", self._without_new_fields(manifest_for(contract.ENGINE, sources=self.starter, rule_ids=self.starter_rules)), True),
            ("upstream", manifest_for(contract.ENGINE, sources=self.starter, rule_ids=self.starter_rules), True),
            ("fork", manifest_for(contract.FORK_ENGINE, sources=self.both, rule_ids=self.fork_rules), True),
            ("fork-without-validated", manifest_for(contract.FORK_ENGINE, sources=self.starter, rule_ids=self.starter_rules), False),
            ("upstream-with-validated", manifest_for(contract.ENGINE, sources=self.both, rule_ids=self.fork_rules), False),
        ]
        directory = pathlib.Path(tempfile.mkdtemp(prefix="b89-dlp-contract-"))
        self.addCleanup(shutil.rmtree, directory, True)
        script = FERRISPECTOR / "rabbitdlp-package-contract.ps1"
        lines = [f". '{script}'"]
        for name, manifest, _expected in cases:
            path = directory / f"{name}.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            lines.append(
                f"$m = Get-Content -LiteralPath '{path}' -Raw | ConvertFrom-Json; "
                "try { Assert-RabbitDlpPackageManifest -Manifest $m -Architecture 'x64'; 'ACCEPT' } "
                "catch { 'REJECT' }"
            )
        result = subprocess.run(
            [POWERSHELL, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "\n".join(lines)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        verdicts = [line.strip() for line in result.stdout.splitlines() if line.strip() in {"ACCEPT", "REJECT"}]
        self.assertEqual(["ACCEPT" if expected else "REJECT" for *_rest, expected in cases], verdicts)

    @staticmethod
    def _without_new_fields(manifest: dict) -> dict:
        copy = dict(manifest)
        copy.pop("policySources", None)
        copy.pop("compiledRuleIds", None)
        return copy


class AgentEnablementTests(unittest.TestCase):
    def test_rules_follow_pii_and_credential_metadata_and_stay_off_by_default(self):
        text = VALIDATED.read_text(encoding="utf-8")
        starter = STARTER.read_text(encoding="utf-8")
        self.assertIn('import "dlp"', text)
        self.assertNotIn('import "dlp"', starter)
        self.assertIn('policy_id = "B89-DLP-PII-004"', text)
        self.assertIn('policy_id = "B89-DLP-PII-005"', text)
        self.assertIn('policy_id = "B89-DLP-CRED-011"', text)
        self.assertEqual(text.count('privacy = "opt-in'), 2)
        self.assertTrue(set(contract.VALIDATED_RULE_IDS).isdisjoint(agent.DEFAULT_RULES))
        self.assertTrue(set(contract.VALIDATED_RULE_IDS) <= agent.EXTENDED_RULES)
        windows = (FERRISPECTOR / "ferrispector.ps1").read_text(encoding="utf-8-sig")
        default = windows.split("$script:EnabledRuleIds = @{", 1)[1].split("\n}", 1)[0]
        for rule_id in contract.VALIDATED_RULE_IDS:
            self.assertIn(f"'{rule_id}'", windows)
            self.assertNotIn(rule_id, default)
        catalog = corpus_runner.rule_ids(starter) + corpus_runner.rule_ids(text)
        corpus = json.loads((TESTS / "dlp-corpus" / "corpus.json").read_text(encoding="utf-8"))
        self.assertEqual([], corpus_runner.validate_corpus(corpus, catalog))
        self.assertEqual([], corpus_runner.manager_classification(starter + "\n" + text))

    def test_enabled_rule_missing_from_the_package_is_reported_unavailable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            config = self._config(root)
            state = {"revision": 1, "policy_version": "1.0.0", "enabled_rule_ids": [], "files": {"a": "old"}}
            request = Mock(side_effect=[self._policy(extended=[CARD]), {}])
            with patch.object(agent, "request_json", request):
                agent.sync_policy(config, state)
            self.assertEqual([], state["enabled_rule_ids"])
            self.assertEqual([CARD], state["unavailable_rule_ids"])
            self.assertEqual({}, state["files"])
            body = request.call_args.kwargs["body"]
            self.assertEqual([CARD], body["unavailableRuleIds"])
            self.assertNotIn("validatedAppliedRuleIds", body)
            self.assertNotIn("extendedAppliedRuleIds", body)
            self.assertIn("RULE_NOT_COMPILED", (root / "diagnostics.log").read_text(encoding="utf-8"))

    def test_eight_digit_acknowledgement_stays_a_single_id(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            config = self._config(root)
            state = {"revision": 3, "policy_version": "1.1.0", "enabled_rule_ids": [], "files": {"report.txt": "old"}}
            policy = self._policy(extended=[EIGHT])
            policy["revision"] = 3
            policy["policyVersion"] = "1.1.0"
            request = Mock(side_effect=[policy, {}])
            with patch.object(agent, "request_json", request):
                agent.sync_policy(config, state)
            self.assertEqual([EIGHT], state["enabled_rule_ids"])
            self.assertEqual({
                "revision": 3,
                "policyVersion": "1.1.0",
                "extendedAppliedRuleIds": [EIGHT],
                "usbControl": {"status": "not-applicable", "code": "NOT_WINDOWS"},
            }, request.call_args.kwargs["body"])

    def test_compiled_validator_rule_is_applied_and_acknowledged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            config = self._config(root)
            state = {"revision": 1, "policy_version": "1.0.0", "enabled_rule_ids": [], "files": {}}
            request = Mock(side_effect=[self._policy(extended=[EIGHT, CARD]), {}])
            compiled = set(agent.LEGACY_COMPILED_RULES) | {CARD}
            with patch.object(agent, "compiled_rule_ids", return_value=compiled), patch.object(agent, "request_json", request):
                agent.sync_policy(config, state)
            self.assertEqual(sorted([EIGHT, CARD]), state["enabled_rule_ids"])
            self.assertEqual([], state["unavailable_rule_ids"])
            body = request.call_args.kwargs["body"]
            self.assertEqual([EIGHT], body["extendedAppliedRuleIds"])
            self.assertEqual([CARD], body["validatedAppliedRuleIds"])
            self.assertNotIn("unavailableRuleIds", body)

    def test_manifest_compiled_ids_override_the_legacy_set(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "manifest.json"
            path.write_text(json.dumps({"compiledRuleIds": [CARD]}), encoding="utf-8")
            self.assertEqual({CARD}, agent.read_compiled_rule_ids(path))
            self.assertIn(EIGHT, agent.read_compiled_rule_ids(pathlib.Path(directory) / "missing.json"))
            self.assertNotIn(CARD, agent.read_compiled_rule_ids(pathlib.Path(directory) / "missing.json"))

    def _config(self, root: pathlib.Path) -> dict:
        return {
            "control_plane_url": "https://console.example.test",
            "agent_credential": "synthetic-token",
            "fingerprints_path": str(root / "fingerprints.sha256"),
            "rules_path": str(STARTER),
            "events_path": str(root / "events.jsonl"),
        }

    def _policy(self, extended: list[str]) -> dict:
        return {
            "revision": 4,
            "policyVersion": "1.3.0",
            "enabledRuleIds": [],
            "extendedEnabledRuleIds": extended,
            "fingerprintsSha256": [],
            "quarantineExactFingerprints": False,
            "usbControl": {"enabled": False, "allowedGroups": []},
        }


@unittest.skipUnless(
    FORK_YR,
    "RABBITDLP_FORK_YR is not set; skipping checks that need a fork-built yr "
    "(import \"dlp\" does not compile on upstream YARA-X)",
)
class ForkEngineScanTests(unittest.TestCase):
    def test_fork_yr_accepts_luhn_ruc_and_aws_and_rejects_near_misses(self):
        version = subprocess.run([FORK_YR, "--version"], capture_output=True, text=True, check=False)
        reported = (version.stdout + version.stderr).lower()
        self.assertIn(contract.FORK_ENGINE_VERSION.lower(), reported, version.stderr)
        ruc = "2010000001" + corpus_runner.ruc_check_digit("2010000001")
        bad = ruc[:-1] + str((int(ruc[-1]) + 1) % 10)
        samples = {
            "card-ok.txt": b"pago 4111111111111111\n",
            "card-spaced.txt": b"pago 4111 1111 1111 1111\n",
            "card-bad.txt": b"pago 4111111111111112\n",
            "ruc-ok.txt": f"Codigo {ruc}\n".encode("ascii"),
            "ruc-bad.txt": f"Codigo {bad}\n".encode("ascii"),
            "aws-ok.txt": b"acceso AKIAIOSFODNN7EXAMPLE\n",
            "aws-bad.txt": b"acceso AKIAIOSFODNN0EXAMPLE\n",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for name, data in samples.items():
                (root / name).write_bytes(data)
            result = subprocess.run(
                [FORK_YR, "scan", "--output-format=ndjson", str(VALIDATED), str(root)],
                capture_output=True, text=True, check=False,
            )
            self.assertIn(result.returncode, (0, 1), result.stderr)
            observed: dict[str, set[str]] = {name: set() for name in samples}
            for line in result.stdout.splitlines():
                if not line.startswith("{"):
                    continue
                record = json.loads(line)
                name = pathlib.Path(str(record.get("path", ""))).name
                for item in record.get("rules", []):
                    identifier = item.get("identifier") if isinstance(item, dict) else item
                    if identifier and name in observed:
                        observed[name].add(str(identifier))
            self.assertIn(CARD, observed["card-ok.txt"])
            self.assertIn(CARD, observed["card-spaced.txt"])
            self.assertNotIn(CARD, observed["card-bad.txt"])
            self.assertIn("B89_PII_PERU_RUC_VALID", observed["ruc-ok.txt"])
            self.assertNotIn("B89_PII_PERU_RUC_VALID", observed["ruc-bad.txt"])
            self.assertIn("B89_CRED_AWS_ACCESS_KEY_ID", observed["aws-ok.txt"])
            self.assertNotIn("B89_CRED_AWS_ACCESS_KEY_ID", observed["aws-bad.txt"])


if __name__ == "__main__":
    unittest.main()
