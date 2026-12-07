#!/usr/bin/env python3
"""Puerta de promoción de la política RabbitDLP: falla si el corpus empeora frente a la última matriz aceptada.

    python infra/wazuh/endpoint/tests/dlp-promotion-gate.py                 # ejecuta el corpus y compara
    python infra/wazuh/endpoint/tests/dlp-promotion-gate.py --matrix M.json # compara una matriz ya generada
    python infra/wazuh/endpoint/tests/dlp-promotion-gate.py --accept        # registra la matriz actual como aceptada

Regresión (código 1), por caso y regla:
- un par caso/regla que coincidía con lo esperado en la matriz aceptada y ahora no coincide;
- un caso nuevo que no coincide y no declara `known_gap`;
- un caso de la matriz aceptada que desapareció del corpus;
- la matriz actual tiene valores literales con forma de credencial en corpus.json o la política por
  defecto activa DNI/RUC.
Una mejora (un par que antes fallaba y ahora coincide) no falla: se informa y se acepta con --accept.
Sin motor YARA-X termina con «SKIP» y código 0 (2 con --require-engine). La matriz aceptada vive en
dlp-corpus/accepted-matrix.json (y su versión legible accepted-matrix.md); aceptarla es una decisión
del SOC que se registra en el commit.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACCEPTED = HERE / "dlp-corpus" / "accepted-matrix.json"
RUNNER = HERE / "run-dlp-corpus.py"


def errors(case: dict) -> set[str]:
    """Reglas en las que lo observado difiere de lo esperado para el caso."""
    return set(case["expected"]) ^ set(case["observed"])


def compare(accepted: dict, current: dict) -> tuple[list[str], list[str]]:
    regressions, improvements = [], []
    for case_id, before in accepted["cases"].items():
        now = current["cases"].get(case_id)
        if now is None:
            regressions.append(f"{case_id}: el caso aceptado ya no está en el corpus")
            continue
        # Se compara contra lo esperado HOY: cambiar la expectativa de un caso no oculta un error.
        before_errors = set(now["expected"]) ^ set(before["observed"])
        new_errors = errors(now) - before_errors
        fixed = before_errors - errors(now)
        if new_errors:
            regressions.append(f"{case_id}: ahora falla en {sorted(new_errors)} "
                               f"(esperado {now['expected']}, observado {now['observed']})")
        if fixed:
            improvements.append(f"{case_id}: ahora coincide en {sorted(fixed)}")
    for case_id, now in current["cases"].items():
        if case_id in accepted["cases"]:
            continue
        if errors(now) and not now.get("known_gap"):
            regressions.append(f"{case_id}: caso nuevo que no coincide (esperado {now['expected']}, "
                               f"observado {now['observed']}) y no declara known_gap")
        elif errors(now):
            improvements.append(f"{case_id}: caso nuevo con brecha conocida declarada")
    if current.get("literal_guard"):
        regressions.append(f"corpus.json contiene valores literales que coinciden con {current['literal_guard']}")
    if not current.get("policy_defaults", {}).get("pii_disabled", False):
        regressions.append("la política por defecto activa DNI/RUC")
    return regressions, improvements


def run_corpus(args, out: Path) -> int:
    command = [sys.executable, str(RUNNER), "--out", str(out), "--engine", args.engine]
    if args.yr:
        command += ["--yr", args.yr]
    if args.require_engine:
        command.append("--require-engine")
    return subprocess.run(command, check=False).returncode


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--matrix", help="matriz generada por run-dlp-corpus.py (si falta, se ejecuta)")
    parser.add_argument("--accepted", default=str(ACCEPTED), help="matriz aceptada de referencia")
    parser.add_argument("--accept", action="store_true", help="registrar la matriz actual como aceptada si no hay regresiones")
    parser.add_argument("--engine", choices=("auto", "yr", "python"), default="auto")
    parser.add_argument("--yr", help="ruta del binario yr de YARA-X")
    parser.add_argument("--require-engine", action="store_true")
    args = parser.parse_args()

    work = None
    try:
        if args.matrix:
            matrix_path = Path(args.matrix)
        else:
            work = Path(tempfile.mkdtemp(prefix="b89-dlp-gate-"))
            code = run_corpus(args, work)
            matrix_path = work / "matrix.json"
            if not matrix_path.exists():
                if code in (0, 2):
                    print("SKIP  puerta de promoción sin evaluar: no hay motor YARA-X")
                return code
        current = json.loads(matrix_path.read_text(encoding="utf-8"))
        accepted_path = Path(args.accepted)
        if not accepted_path.exists():
            print(f"FAIL  no hay matriz aceptada en {accepted_path}; genera una y regístrala con --accept")
            if args.accept:
                return accept(current, matrix_path, accepted_path)
            return 1
        accepted = json.loads(accepted_path.read_text(encoding="utf-8"))
        regressions, improvements = compare(accepted, current)
        print(f"      aceptada: corpus {accepted['corpus_version']} · reglas {accepted['rules_sha256'][:12]} · "
              f"{accepted['engine']['name']} {accepted['engine']['version']} · {accepted['generated_at']}")
        print(f"      actual:   corpus {current['corpus_version']} · reglas {current['rules_sha256'][:12]} · "
              f"{current['engine']['name']} {current['engine']['version']} · {current['generated_at']}")
        for line in improvements:
            print(f"MEJORA {line}")
        for line in regressions:
            print(f"FAIL  {line}")
        if regressions:
            print(f"FAIL  {len(regressions)} regresión(es): promoción bloqueada; última matriz aceptada: {accepted_path}")
            return 1
        print(f"OK    sin regresiones frente a la matriz aceptada ({len(improvements)} mejora(s))")
        if args.accept:
            return accept(current, matrix_path, accepted_path)
        return 0
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)


def accept(current: dict, matrix_path: Path, accepted_path: Path) -> int:
    accepted_path.parent.mkdir(parents=True, exist_ok=True)
    accepted_path.write_text(json.dumps(current, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    markdown = matrix_path.with_suffix(".md")
    if markdown.exists():
        shutil.copyfile(markdown, accepted_path.with_suffix(".md"))
    print(f"OK    matriz aceptada actualizada: {accepted_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
