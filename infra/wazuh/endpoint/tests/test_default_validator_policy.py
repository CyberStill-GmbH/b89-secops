"""Política por defecto de validadores: Luhn, RUC y forma de clave AWS.

El paquete Ferrispector compila estas reglas. Los detectores de datos
personales siguen fuera de DEFAULT_RULES. El escaneo con `import "dlp"`
se omite si RABBITDLP_FORK_YR no apunta al yr del fork.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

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

FORK_YR = os.environ.get("RABBITDLP_FORK_YR", "").strip()
STARTER = FERRISPECTOR / "policy" / contract.STARTER_POLICY_SOURCE
VALIDATED = FERRISPECTOR / "policy" / contract.VALIDATED_POLICY_SOURCE
CARD = "B89_PII_PAYMENT_CARD_LUHN"
RUC = "B89_PII_PERU_RUC_VALID"
AWS = "B89_CRED_AWS_ACCESS_KEY_ID"
PII_VALIDATORS = {CARD, RUC}
PREVIOUS_FALSE_POSITIVES = {
    "card-luhn-invalid-neg",
    "card-spaced-luhn-invalid-neg",
    "card-dashed-luhn-invalid-neg",
    "card-amex-luhn-invalid-neg",
    "card-order-luhn-invalid-neg",
    "ruc-validated-bad-check-neg",
    "ruc-validated-prefix-20-bad-check-neg",
    "ruc-validated-phone-neg",
    "aws-key-id-bad-base32-neg",
    "aws-key-id-bad-one-neg",
    "aws-key-id-bad-eight-neg",
    "aws-key-id-bad-nine-neg",
}


class DefaultValidatorPolicyTests(unittest.TestCase):
    def test_ferrispector_default_policy_calls_the_three_validators(self):
        names = [path.name for path in builder.policy_sources_for(contract.FORK_ENGINE)]
        self.assertEqual([contract.STARTER_POLICY_SOURCE, contract.VALIDATED_POLICY_SOURCE], names)
        text = VALIDATED.read_text(encoding="utf-8")
        starter = STARTER.read_text(encoding="utf-8")
        self.assertIn('import "dlp"', text)
        self.assertNotIn('import "dlp"', starter)
        self.assertIn("dlp.luhn(", text)
        self.assertIn("dlp.ruc_valid(", text)
        self.assertIn("dlp.aws_key_id(", text)
        self.assertEqual(
            {CARD, RUC, AWS},
            set(corpus_runner.rule_ids(text)),
        )

    def test_personal_data_validators_stay_off_the_default_rule_list(self):
        text = VALIDATED.read_text(encoding="utf-8")
        self.assertEqual(text.count('privacy = "opt-in'), 2)
        self.assertTrue(PII_VALIDATORS.isdisjoint(agent.DEFAULT_RULES))
        self.assertNotIn(AWS, agent.DEFAULT_RULES)
        self.assertTrue({CARD, RUC, AWS} <= agent.EXTENDED_RULES)
        defaults = corpus_runner.policy_defaults()
        self.assertTrue(defaults["pii_disabled"], defaults["problems"])
        for enabled in defaults["sources"].values():
            self.assertTrue(PII_VALIDATORS.isdisjoint(enabled))

    def test_corpus_covers_each_validator_and_previous_false_positives(self):
        corpus = json.loads((TESTS / "dlp-corpus" / "corpus.json").read_text(encoding="utf-8"))
        catalog = corpus_runner.rule_ids(STARTER.read_text(encoding="utf-8")) + corpus_runner.rule_ids(
            VALIDATED.read_text(encoding="utf-8")
        )
        self.assertEqual([], corpus_runner.validate_corpus(corpus, catalog))
        by_id = {case["id"]: case for case in corpus["cases"]}
        for rule in (CARD, RUC, AWS):
            kinds = {case["kind"] for case in corpus["cases"] if case["rule"] == rule}
            self.assertIn("positive", kinds, rule)
            self.assertIn("hard_negative", kinds, rule)
        for case_id in PREVIOUS_FALSE_POSITIVES:
            case = by_id[case_id]
            self.assertEqual("hard_negative", case["kind"], case_id)
            self.assertEqual([], case["expected"], case_id)
            self.assertNotIn(case["rule"], case["expected"])


@unittest.skipUnless(
    FORK_YR,
    "RABBITDLP_FORK_YR is not set; skipping checks that need a fork-built yr",
)
class DefaultValidatorPolicyScanTests(unittest.TestCase):
    def test_previous_false_positives_do_not_match_the_validators(self):
        corpus = json.loads((TESTS / "dlp-corpus" / "corpus.json").read_text(encoding="utf-8"))
        selected = [case for case in corpus["cases"] if case["id"] in PREVIOUS_FALSE_POSITIVES]
        self.assertEqual(len(PREVIOUS_FALSE_POSITIVES), len(selected))
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            files = {}
            for case in selected:
                path = root / f"{case['id']}{case['ext']}"
                path.write_bytes(corpus_runner.build(case, corpus.get("fillers", {})))
                files[case["id"]] = path
            result = subprocess.run(
                [FORK_YR, "scan", "--output-format=ndjson", str(VALIDATED), str(root)],
                capture_output=True, text=True, check=False,
            )
            self.assertIn(result.returncode, (0, 1), result.stderr)
            observed = {case_id: set() for case_id in files}
            by_name = {path.name: case_id for case_id, path in files.items()}
            for line in result.stdout.splitlines():
                if not line.startswith("{"):
                    continue
                record = json.loads(line)
                case_id = by_name.get(pathlib.Path(str(record.get("path", ""))).name)
                if case_id is None:
                    continue
                for item in record.get("rules", []):
                    identifier = item.get("identifier") if isinstance(item, dict) else item
                    if identifier:
                        observed[case_id].add(str(identifier))
            for case_id, found in observed.items():
                self.assertEqual(set(), found, f"{case_id}: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
