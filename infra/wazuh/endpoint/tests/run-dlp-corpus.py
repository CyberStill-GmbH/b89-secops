#!/usr/bin/env python3
"""Escanea el corpus sintético de RabbitDLP con YARA-X y publica la matriz esperado/observado por regla.

    python infra/wazuh/endpoint/tests/run-dlp-corpus.py [--out DIR] [--engine auto|yr|python] [--yr RUTA]
                                                        [--require-engine]

Motor: el binario `yr` de YARA-X (`--yr`, variable B89_YR o PATH); si no está, el módulo de Python
`yara_x` (misma biblioteca). Sin motor, termina con código 0 y un aviso «SKIP» (código 2 con
--require-engine). La comprobación de valores por defecto de la política (DNI/RUC apagados) y la del
propio corpus no necesitan motor.

Salidas en --out (por defecto <tmp>/b89-dlp-corpus): matrix.json y matrix.md. El corpus se materializa
en un directorio temporal que se borra al terminar. Las cadenas con forma de credencial se arman aquí
a partir de partes, para que el repositorio nunca contenga un valor literal (secret scanning).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENDPOINT = HERE.parent
REPO = ENDPOINT.parents[2]
sys.path.insert(0, str(ENDPOINT / "ferrispector"))
import package_contract as contract  # noqa: E402

CORPUS = HERE / "dlp-corpus" / "corpus.json"
RULES = ENDPOINT / "ferrispector" / "policy" / contract.STARTER_POLICY_SOURCE
VALIDATED_RULES_PATH = ENDPOINT / "ferrispector" / "policy" / contract.VALIDATED_POLICY_SOURCE
XML = ENDPOINT / "rules" / "b89_endpoint_rules.xml"
FINGERPRINT = "B89_DLP_EXACT_FILE_FINGERPRINT"
VALIDATED_RULES = set(contract.VALIDATED_RULE_IDS)
PII_RULES = {
    "B89_PII_PERU_DNI_CONTEXTUAL",
    "B89_PII_PERU_RUC_CONTEXTUAL",
    "B89_PII_PAYMENT_CARD_LUHN",
    "B89_PII_PERU_RUC_VALID",
}
# Reglas de formato de alta confianza: el corpus guardado en git no debe coincidir con ninguna.
LITERAL_GUARD = re.compile(r"^B89_(CRED_|SECRET_DATABASE_CONNECTION$)")
RUC_WEIGHTS = (5, 4, 3, 2, 7, 6, 5, 4, 3, 2)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def text_sha256(path: Path) -> str:
    """Huella de un archivo de texto con fines de línea LF: igual en Windows (autocrlf) y Linux."""
    return sha256(path.read_bytes().replace(b"\r\n", b"\n"))


def ruc_check_digit(base: str) -> str:
    if not re.fullmatch(r"[0-9]{10}", base):
        raise ValueError(f"RUC base must have 10 digits: {base!r}")
    remainder = 11 - sum(int(d) * w for d, w in zip(base, RUC_WEIGHTS)) % 11
    return str({10: 0, 11: 1}.get(remainder, remainder))


def build(case: dict, fillers: dict) -> bytes:
    text = []
    for part in case["parts"]:
        if isinstance(part, str):
            text.append(part)
        elif "repeat" in part:
            text.append(part["repeat"] * int(part["times"]))
        elif "filler" in part:
            text.append(fillers[part["filler"]] * int(part.get("times", 1)))
        elif "ruc" in part:
            digit = ruc_check_digit(part["ruc"])
            if part.get("corrupt"):
                digit = str((int(digit) + 1) % 10)
            text.append(part["ruc"] + digit)
        else:
            raise SystemExit(f"{case['id']}: parte desconocida {part!r}")
    return "".join(text).encode(case.get("encoding", "utf-8"))


def rule_ids(source: str) -> list[str]:
    return re.findall(r"^rule\s+([A-Za-z0-9_]+)", source, flags=re.MULTILINE)


def manager_classification(source: str) -> list[str]:
    """Cada regla YARA debe llegar a la regla Wazuh que corresponde a su categoría y severidad.

    Credencial de severidad alta → 101111 (nivel 8); el resto (asignación genérica, DNI, RUC) → 101110
    (nivel 5). Detecta una regla nueva añadida al catálogo sin revisar la lista de 101111.
    """
    import xml.etree.ElementTree as ET

    root = ET.fromstring("<root>" + XML.read_text(encoding="utf-8").split("?>", 1)[-1] + "</root>")
    credential = None
    for rule in root.iter("rule"):
        if rule.attrib.get("id") == "101111":
            field = rule.find("field[@name='yara_rule_id']")
            credential = re.compile(field.text or "") if field is not None else None
    if credential is None:
        return ["no se encontró el campo yara_rule_id de la regla 101111"]
    problems = []
    for name, body in re.findall(r"^rule\s+([A-Za-z0-9_]+)\s*\{(.*?)^\}", source, flags=re.M | re.S):
        category = re.search(r'category\s*=\s*"([^"]+)"', body)
        severity = re.search(r'severity\s*=\s*"([^"]+)"', body)
        want = "101111" if category and category.group(1) == "credential" and severity and severity.group(1) == "high" else "101110"
        got = "101111" if credential.search(name) else "101110"
        if want != got:
            problems.append(f"{name}: llega a {got} y por categoría/severidad debería llegar a {want}")
    return problems


# ----------------------------------------------------------------------------- valores por defecto
def policy_defaults() -> dict:
    """Las reglas activas por defecto deben coincidir en API, agente Python y agente Windows, sin PII."""
    sources = {}
    api = (REPO / "apps/api/src/soc/dlp-policy.controller.ts").read_text(encoding="utf-8")
    block = re.search(r"DLP_RULE_IDS = Object\.freeze\(\[(.*?)\]", api, re.S)
    count = re.search(r"DEFAULT_ENABLED_RULE_IDS = DLP_RULE_IDS\.slice\(0, (\d+)\)", api)
    if block and count:
        sources["api"] = sorted(re.findall(r"'([A-Z0-9_]+)'", block.group(1))[: int(count.group(1))])
    agent_py = (ENDPOINT / "ferrispector/ferrispector.py").read_text(encoding="utf-8")
    block = re.search(r"^DEFAULT_RULES = \{(.*?)\}", agent_py, re.S | re.M)
    if block:
        sources["agent_python"] = sorted(re.findall(r'"([A-Z0-9_]+)"', block.group(1)))
    agent_ps = (ENDPOINT / "ferrispector/ferrispector.ps1").read_text(encoding="utf-8-sig")
    block = re.search(r"^\$script:EnabledRuleIds = @\{(.*?)^\}", agent_ps, re.S | re.M)
    if block:
        sources["agent_windows"] = sorted(re.findall(r"'([A-Z0-9_]+)' = \$true", block.group(1)))
    problems = []
    for name in ("api", "agent_python", "agent_windows"):
        if name not in sources:
            problems.append(f"no se pudo leer la lista por defecto de {name}")
    values = {tuple(v) for v in sources.values()}
    if len(values) > 1:
        problems.append("las listas por defecto no coinciden entre API y agentes")
    for name, enabled in sources.items():
        if PII_RULES & set(enabled):
            problems.append(f"{name} activa DNI/RUC u otro dato personal por defecto")
    return {"sources": sources, "pii_disabled": not any("DNI/RUC" in p for p in problems), "problems": problems}


# ----------------------------------------------------------------------------- motores
class Engine:
    name = ""
    version = ""

    def scan(self, rules_path: Path, files: dict[str, Path]) -> dict[str, set[str]]:
        raise NotImplementedError


class YrEngine(Engine):
    name = "yr"

    def __init__(self, binary: str):
        self.binary = binary
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, check=False)
        self.version = (out.stdout or out.stderr).strip() or "desconocida"

    def scan(self, rules_path, files):
        directory = next(iter(files.values())).parent
        result = subprocess.run(
            [self.binary, "scan", "--output-format=ndjson", str(rules_path), str(directory)],
            capture_output=True, text=True, check=False,
        )
        if result.returncode not in (0, 1) and not result.stdout:
            raise SystemExit(f"yr scan falló ({result.returncode}): {result.stderr.strip()[:500]}")
        by_name = {path.name: case_id for case_id, path in files.items()}
        observed = {case_id: set() for case_id in files}
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            record = json.loads(line)
            case_id = by_name.get(Path(str(record.get("path", ""))).name)
            if case_id is None:
                continue
            for item in record.get("rules", []):
                identifier = item.get("identifier") if isinstance(item, dict) else item
                if identifier:
                    observed[case_id].add(str(identifier))
        return observed


class PythonEngine(Engine):
    name = "yara-x-python"

    def __init__(self, module):
        self.module = module
        try:
            from importlib.metadata import version
            self.version = version("yara-x")
        except Exception:  # pragma: no cover - metadata ausente
            self.version = getattr(module, "__version__", "") or "desconocida"

    def scan(self, rules_path, files):
        rules = self.module.compile(rules_path.read_text(encoding="utf-8"))
        return {
            case_id: {rule.identifier for rule in rules.scan(path.read_bytes()).matching_rules}
            for case_id, path in files.items()
        }


def supports_validators(engine: Engine) -> bool:
    """True when this engine is the Ferrispector fork and can compile ``import \"dlp\"``."""
    version = f"{engine.name} {getattr(engine, 'version', '')}".lower()
    if "b89" in version or "ferrispector" in version:
        return True
    marker = os.environ.get("RABBITDLP_FORK_YR")
    binary = getattr(engine, "binary", None)
    if marker and binary:
        try:
            return Path(marker).resolve() == Path(binary).resolve()
        except OSError:
            return False
    return False


def find_engine(kind: str, yr_path: str | None) -> Engine | None:
    if kind in ("auto", "yr"):
        binary = yr_path or os.environ.get("B89_YR") or shutil.which("yr") or shutil.which("yr.exe")
        if binary and (Path(binary).is_file() or shutil.which(binary)):
            return YrEngine(binary)
        if kind == "yr":
            return None
    if kind in ("auto", "python"):
        try:
            import yara_x  # type: ignore
        except ImportError:
            return None
        return PythonEngine(yara_x)
    return None


# ----------------------------------------------------------------------------- matriz
def matrix_of(corpus: dict, observed: dict[str, set[str]], catalog_rules: list[str], engine: Engine,
              defaults: dict, guard: list[str], corpus_bytes: bytes) -> dict:
    default_on = set((defaults["sources"].get("api") or []))
    cases = {}
    for case in corpus["cases"]:
        expected = sorted(case["expected"])
        seen = sorted(observed.get(case["id"], set()))
        cases[case["id"]] = {
            "rule": case["rule"],
            "kind": case["kind"],
            "expected": expected,
            "observed": seen,
            "status": "pass" if expected == seen else "fail",
            "known_gap": case.get("known_gap"),
        }
    rules = {}
    for rule in catalog_rules + [FINGERPRINT]:
        row = {"default_enabled": rule in default_on or rule == FINGERPRINT, "cases": 0,
               "tp": 0, "fn": 0, "fp": 0, "tn": 0, "failing": [], "known_gaps": []}
        for case_id, case in cases.items():
            want, got = rule in case["expected"], rule in case["observed"]
            if not (want or got or case["rule"] == rule):
                continue
            row["cases"] += 1
            key = "tp" if want and got else "fn" if want else "fp" if got else "tn"
            row[key] += 1
            if want != got:
                (row["known_gaps"] if case["known_gap"] else row["failing"]).append(case_id)
        rules[rule] = row
    failing = [cid for cid, c in cases.items() if c["status"] == "fail"]
    return {
        "schema": 1,
        "generated_at": utc_now(),
        "corpus_version": corpus["version"],
        "corpus_sha256": text_sha256(CORPUS),
        "rules_sha256": text_sha256(RULES),
        "engine": {"name": engine.name, "version": engine.version},
        "platform": {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()},
        "policy_defaults": defaults,
        "literal_guard": guard,
        "summary": {
            "cases": len(cases),
            "pass": len(cases) - len(failing),
            "fail": len(failing),
            "known_gaps": sum(1 for cid in failing if cases[cid]["known_gap"]),
            "unexpected": [cid for cid in failing if not cases[cid]["known_gap"]],
        },
        "rules": rules,
        "cases": cases,
    }


def markdown(matrix: dict) -> str:
    s = matrix["summary"]
    lines = [
        "# Matriz esperado/observado del corpus RabbitDLP",
        "",
        f"Corpus `{matrix['corpus_version']}` · motor {matrix['engine']['name']} {matrix['engine']['version']} · "
        f"{matrix['platform']['system']} {matrix['platform']['machine']} · {matrix['generated_at']}",
        f"Reglas `{matrix['rules_sha256'][:12]}` · corpus `{matrix['corpus_sha256'][:12]}` · "
        f"{s['pass']}/{s['cases']} casos coinciden · {s['known_gaps']} brechas conocidas · "
        f"{len(s['unexpected'])} inesperados",
        "",
        "| Regla | Por defecto | Casos | VP | FN | FP | VN | Inesperados | Brechas conocidas |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for rule, row in matrix["rules"].items():
        lines.append(
            f"| `{rule}` | {'activa' if row['default_enabled'] else 'apagada'} | {row['cases']} | {row['tp']} | "
            f"{row['fn']} | {row['fp']} | {row['tn']} | {', '.join(row['failing']) or '—'} | "
            f"{', '.join(row['known_gaps']) or '—'} |"
        )
    lines += ["", "| Caso | Regla | Tipo | Esperado | Observado | Resultado |", "|---|---|---|---|---|---|"]
    for case_id, case in matrix["cases"].items():
        result = "coincide" if case["status"] == "pass" else ("brecha conocida" if case["known_gap"] else "**inesperado**")
        lines.append(
            f"| {case_id} | {case['rule']} | {case['kind']} | {', '.join(case['expected']) or '—'} | "
            f"{', '.join(case['observed']) or '—'} | {result} |"
        )
    return "\n".join(lines) + "\n"


def validate_corpus(corpus: dict, catalog_rules: list[str]) -> list[str]:
    known = set(catalog_rules) | {FINGERPRINT}
    problems, seen = [], set()
    for case in corpus["cases"]:
        cid = case.get("id", "")
        if not re.fullmatch(r"[a-z0-9-]{3,64}", cid) or cid in seen:
            problems.append(f"id inválido o repetido: {cid!r}")
        seen.add(cid)
        if case.get("rule") not in known | {"none"}:
            problems.append(f"{cid}: regla desconocida {case.get('rule')}")
        if case.get("kind") not in {"positive", "allowed", "hard_negative", "boundary"}:
            problems.append(f"{cid}: tipo desconocido {case.get('kind')}")
        for rule in case.get("expected", []):
            if rule not in known:
                problems.append(f"{cid}: regla esperada desconocida {rule}")
        if not re.fullmatch(r"\.[a-z0-9]{1,8}", case.get("ext", "")):
            problems.append(f"{cid}: extensión inválida")
    covered = {case["rule"] for case in corpus["cases"]}
    for rule in known:
        kinds = {case["kind"] for case in corpus["cases"] if case["rule"] == rule}
        if rule not in covered or "positive" not in kinds or "hard_negative" not in kinds:
            problems.append(f"{rule}: el corpus necesita al menos un positivo y un negativo difícil")
    return problems


def active_cases(corpus: dict, validators: bool) -> list[dict]:
    """Cases the current engine can score.

    Without the Ferrispector ``dlp`` module the validator rules are not compiled.
    Those cases are omitted, and validator ids are dropped from the expected set of
    the starter cases so an upstream engine still matches the accepted matrix.
    """
    selected = []
    for case in corpus["cases"]:
        if not validators and case.get("rule") in VALIDATED_RULES:
            continue
        expected = list(case.get("expected", []))
        if not validators:
            expected = [rule for rule in expected if rule not in VALIDATED_RULES]
        selected.append({**case, "expected": expected})
    return selected


def scan_sources(engine: Engine, sources: list[Path], files: dict[str, Path]) -> dict[str, set[str]]:
    observed = {case_id: set() for case_id in files}
    for rules_path in sources:
        for case_id, rules in engine.scan(rules_path, files).items():
            observed.setdefault(case_id, set()).update(rules)
    return observed


def run(args) -> int:
    corpus_bytes = CORPUS.read_bytes()
    corpus = json.loads(corpus_bytes.decode("utf-8"))
    starter_rules = rule_ids(RULES.read_text(encoding="utf-8"))
    validated_rules = rule_ids(VALIDATED_RULES_PATH.read_text(encoding="utf-8"))
    if set(validated_rules) != VALIDATED_RULES:
        print(f"FAIL  {VALIDATED_RULES_PATH.name} no declara exactamente {sorted(VALIDATED_RULES)}")
        return 1
    catalog_rules = starter_rules + validated_rules
    problems = validate_corpus(corpus, catalog_rules)
    defaults = policy_defaults()
    problems += [f"política por defecto: {p}" for p in defaults["problems"]]
    policy_source = RULES.read_text(encoding="utf-8") + "\n" + VALIDATED_RULES_PATH.read_text(encoding="utf-8")
    problems += [f"clasificación en el manager: {p}" for p in manager_classification(policy_source)]
    if problems:
        for problem in problems:
            print(f"FAIL  {problem}")
        return 1
    print(f"OK    corpus {corpus['version']}: {len(corpus['cases'])} casos, {len(catalog_rules) + 1} reglas cubiertas")
    print("OK    clasificación YARA→Wazuh: credenciales de severidad alta en 101111, el resto en 101110")
    print(f"OK    política por defecto: {len(defaults['sources']['api'])} reglas activas, DNI/RUC apagados en API, "
          "agente Python y agente Windows")
    engine = find_engine(args.engine, args.yr)
    if engine is None:
        print("SKIP  motor YARA-X no disponible: instala `yr` (https://virustotal.github.io/yara-x/) y pásalo con "
              "--yr o B89_YR, o `pip install yara-x`. No se generó la matriz.")
        return 2 if args.require_engine else 0
    validators = supports_validators(engine)
    scored = active_cases(corpus, validators)
    if not validators:
        print("SKIP  reglas validadas (import \"dlp\"): el motor no es Ferrispector CLI; "
              f"no se evaluaron {len(corpus['cases']) - len(scored)} casos. "
              "Pasa un yr del fork con --yr o RABBITDLP_FORK_YR.")
    sources = [RULES, VALIDATED_RULES_PATH] if validators else [RULES]
    work = Path(tempfile.mkdtemp(prefix="b89-dlp-corpus-"))
    try:
        files = {}
        for case in scored:
            path = work / f"{case['id']}{case['ext']}"
            path.write_bytes(build(case, corpus.get("fillers", {})))
            files[case["id"]] = path
        observed = scan_sources(engine, sources, files)
        catalog = {sha256(files[c["id"]].read_bytes()) for c in scored if c.get("catalog")}
        for case_id, path in files.items():
            if sha256(path.read_bytes()) in catalog:
                observed.setdefault(case_id, set()).add(FINGERPRINT)
        guard_path = work / "corpus-as-stored.json"
        guard_path.write_bytes(corpus_bytes)
        guard_hits = scan_sources(engine, sources, {"corpus": guard_path}).get("corpus", set())
        guard = sorted(rule for rule in guard_hits if LITERAL_GUARD.match(rule))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    scored_corpus = {**corpus, "cases": scored}
    matrix_rules = catalog_rules if validators else starter_rules
    matrix = matrix_of(scored_corpus, observed, matrix_rules, engine, defaults, guard, corpus_bytes)
    out = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "b89-dlp-corpus"
    out.mkdir(parents=True, exist_ok=True)
    (out / "matrix.json").write_text(json.dumps(matrix, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    (out / "matrix.md").write_text(markdown(matrix), encoding="utf-8", newline="\n")
    s = matrix["summary"]
    print(f"OK    motor {engine.name} {engine.version}: {s['pass']}/{s['cases']} casos coinciden, "
          f"{s['known_gaps']} brechas conocidas, {len(s['unexpected'])} inesperados")
    for case_id in s["unexpected"]:
        case = matrix["cases"][case_id]
        print(f"FAIL  {case_id}: esperado {case['expected']} observado {case['observed']}")
    if guard:
        print(f"FAIL  corpus.json guardado contiene un valor literal que coincide con {guard}: pártelo en partes")
    print(f"      matriz: {out / 'matrix.json'} y {out / 'matrix.md'}")
    return 1 if s["unexpected"] or guard else 0


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", help="directorio de salida para matrix.json y matrix.md")
    parser.add_argument("--engine", choices=("auto", "yr", "python"), default="auto")
    parser.add_argument("--yr", help="ruta del binario yr de YARA-X")
    parser.add_argument("--require-engine", action="store_true", help="falla (código 2) si no hay motor")
    return run(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
