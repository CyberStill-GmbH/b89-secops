#!/usr/bin/env python3
"""Shared RabbitDLP package manifest contract (schema ``b89.rabbitdlp.package-manifest/1``).

Both builders (``build-release-packages.py`` and ``build-unix-package.sh``) write
``manifest.json`` with :func:`package_manifest`, and the Unix installer validates the
extracted package with ``python3 package_contract.py check`` before it changes the host.
The Windows installer applies the same rules in ``rabbitdlp-package-contract.ps1``.

Canonical identifiers (they are also the ``:platform`` segment of the API download route):

* ``os``: ``windows`` | ``macos`` | ``linux``
* ``architecture``: ``x64`` | ``arm64``
* ``platform``: ``<os>-<architecture>``, e.g. ``linux-arm64``

Upstream target triples (``apple-darwin``, ``unknown-linux-gnu``, ``pc-windows-msvc``) only
name the YARA-X source archive and never appear in the identity fields.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
from typing import Any, Mapping

MANIFEST_SCHEMA = "b89.rabbitdlp.package-manifest/1"
PRODUCT = "RabbitDLP"
PRODUCT_VERSION = "1.5.3"
ENGINE = "YARA-X CLI"
ENGINE_VERSION = "1.25.0"
# `yr` built from this repository (YARA-X 1.25.0 plus the `dlp` module and `--scan-archives`).
# Must equal [workspace.package].version in the root Cargo.toml; CI checks it.
FORK_ENGINE = "Ferrispector CLI"
FORK_ENGINE_VERSION = "1.25.0"
ACCEPTED_ENGINES = ((ENGINE, ENGINE_VERSION), (FORK_ENGINE, FORK_ENGINE_VERSION))
INSTALL_MODE = (
    "detection, exact-fingerprint quarantine and optional removable-storage control "
    "(local Windows policy or Defender); monitored roots are operator supplied"
)
# Descriptions written by earlier builders of this same schema; still accepted.
ACCEPTED_INSTALL_MODES = (
    INSTALL_MODE,
    "detection, exact-fingerprint quarantine and optional Defender device control; "
    "monitored roots are operator supplied",
)
# Scripts that ferrispector.ps1 needs and that updaters up to 1.5.2 do not copy; also shipped in bin/.
WINDOWS_COMPANION_SCRIPTS = ("rabbitdlp-protect.ps1", "rabbitdlp-clipboard-guard.ps1")
OPERATING_SYSTEMS = ("windows", "macos", "linux")
ARCHITECTURES = ("x64", "arm64")
UPSTREAM_TARGET = {
    ("windows", "x64"): "x86_64-pc-windows-msvc",
    ("windows", "arm64"): "aarch64-pc-windows-msvc",
    ("macos", "x64"): "x86_64-apple-darwin",
    ("macos", "arm64"): "aarch64-apple-darwin",
    ("linux", "x64"): "x86_64-unknown-linux-gnu",
    ("linux", "arm64"): "aarch64-unknown-linux-gnu",
}
# Declared support floor. Not yet proven by pilot evidence: the release manifest marks it
# ``verified: false`` until Plataforma records an installation on that floor.
MINIMUM_OS = {
    "windows": "Windows 10 22H2 / Windows Server 2019 o posterior, PowerShell 5.1",
    "macos": "macOS 12 o posterior con Python 3 y agente Wazuh",
    "linux": "Distribución glibc con systemd, Python 3 y agente Wazuh",
}
# Fuentes de política que el builder puede compilar. ``validated-identifiers.yar``
# es la política por defecto de validadores e importa el módulo ``dlp``; solo
# entra en paquetes Ferrispector CLI.
STARTER_POLICY_SOURCE = "starter-credentials.yar"
VALIDATED_POLICY_SOURCE = "validated-identifiers.yar"
POLICY_SOURCES = (STARTER_POLICY_SOURCE, VALIDATED_POLICY_SOURCE)
# Rule identifiers that exist only in the validated source. Sorted, so manifests and
# agents can compare them without reordering.
VALIDATED_RULE_IDS = (
    "B89_CRED_AWS_ACCESS_KEY_ID",
    "B89_PII_PAYMENT_CARD_LUHN",
    "B89_PII_PERU_RUC_VALID",
)
_RULE_ID = re.compile(r"^rule\s+([A-Za-z0-9_]+)", re.MULTILINE)
_RULE_ID_VALUE = re.compile(r"^B89_[A-Z0-9_]+$")
# Files whose SHA-256 the manifest pins; the installer re-hashes them before installing.
PINNED_FILES = {
    "engineBinarySha256": {"windows": "bin/yr.exe", "unix": "bin/yr"},
    "rulesSha256": {"windows": "policy/dlp-rules.yarc", "unix": "policy/dlp-rules.yarc"},
    "fingerprintCatalogSha256": {"windows": "policy/fingerprints.sha256", "unix": "policy/fingerprints.sha256"},
}


class ContractError(ValueError):
    """The package does not satisfy the manifest contract for this endpoint."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rule_identifiers(source: str) -> list[str]:
    """YARA rule names declared in ``source``, in file order."""
    return _RULE_ID.findall(source)


def platform_id(os_name: str, architecture: str) -> str:
    if os_name not in OPERATING_SYSTEMS or architecture not in ARCHITECTURES:
        raise ContractError(f"Unsupported platform {os_name}-{architecture}.")
    return f"{os_name}-{architecture}"


def split_platform(value: str) -> tuple[str, str]:
    os_name, _, architecture = value.partition("-")
    platform_id(os_name, architecture)
    return os_name, architecture


def package_manifest(*, os_name: str, architecture: str, policy_name: str, policy_version: str,
                     policy_source_sha256: str, fingerprint_catalog_sha256: str,
                     source_url: str, source_archive_sha256: str, engine_binary_sha256: str,
                     rules_sha256: str, product_version: str = PRODUCT_VERSION,
                     engine: str = ENGINE, engine_version: str = ENGINE_VERSION,
                     policy_sources: list[Mapping[str, str]] | None = None,
                     compiled_rule_ids: list[str] | None = None) -> dict[str, Any]:
    """The one manifest shape every builder writes into ``manifest.json``.

    ``policy_sources`` and ``compiled_rule_ids`` are additive. Manifests written before
    validator rules existed omit both and stay valid.
    """
    if (engine, engine_version) not in ACCEPTED_ENGINES:
        raise ContractError(f"Unsupported engine {engine} {engine_version}.")
    manifest: dict[str, Any] = {
        "manifestSchema": MANIFEST_SCHEMA,
        "product": PRODUCT,
        "productVersion": product_version,
        "platform": platform_id(os_name, architecture),
        "os": os_name,
        "architecture": architecture,
        "minimumOs": MINIMUM_OS[os_name],
        "engine": engine,
        "engineVersion": engine_version,
        "policyName": policy_name,
        "policyVersion": policy_version,
        "policySourceSha256": policy_source_sha256,
    }
    if policy_sources is not None:
        manifest["policySources"] = [dict(item) for item in policy_sources]
    if compiled_rule_ids is not None:
        manifest["compiledRuleIds"] = list(compiled_rule_ids)
    manifest.update({
        "fingerprintCatalogSha256": fingerprint_catalog_sha256,
        "sourceUrl": source_url,
        "sourceArchiveSha256": source_archive_sha256,
        "engineBinarySha256": engine_binary_sha256,
        "rulesSha256": rules_sha256,
        "licenseNotice": "THIRD-PARTY-NOTICES.txt",
        "installMode": INSTALL_MODE,
    })
    return manifest


def _sha256_ok(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _validate_compiled_rules(manifest: Mapping[str, Any]) -> None:
    """Check additive ``policySources`` / ``compiledRuleIds`` when a builder wrote them.

    Field agents installed before validator rules have neither field. A manifest that
    records one must record both, and the set must match the engine that compiled it.
    """
    sources = manifest.get("policySources", None)
    compiled = manifest.get("compiledRuleIds", None)
    if sources is None and compiled is None:
        return
    if not isinstance(sources, list) or not isinstance(compiled, list) or not sources or not compiled:
        raise ContractError("El manifiesto declara las reglas compiladas de forma incompleta.")
    names: list[str] = []
    for item in sources:
        if not isinstance(item, Mapping):
            raise ContractError("El manifiesto no describe un origen de reglas admitido.")
        name = item.get("name")
        digest = item.get("sha256")
        if name not in POLICY_SOURCES or not _sha256_ok(digest):
            raise ContractError("El manifiesto no describe un origen de reglas admitido.")
        names.append(str(name))
    if names[0] != STARTER_POLICY_SOURCE or len(names) != len(set(names)):
        raise ContractError(
            "El manifiesto no incluye la política base de RabbitDLP."
            if names[0] != STARTER_POLICY_SOURCE
            else "El manifiesto repite un origen de reglas."
        )
    if not _sha256_ok(manifest.get("policySourceSha256")) or manifest.get("policySourceSha256") != sources[0].get("sha256"):
        raise ContractError("La huella de la política base no coincide con policySourceSha256.")
    rule_ids = [item if isinstance(item, str) else "" for item in compiled]
    if any(not _RULE_ID_VALUE.fullmatch(item) for item in rule_ids) or rule_ids != sorted(rule_ids):
        raise ContractError(
            "El manifiesto incluye un identificador de regla no admitido."
            if any(not _RULE_ID_VALUE.fullmatch(item) for item in rule_ids)
            else "El manifiesto no ordena los identificadores de reglas compiladas."
        )
    has_validated = VALIDATED_POLICY_SOURCE in names
    fork = manifest.get("engine") == FORK_ENGINE
    present = set(rule_ids)
    if fork and not has_validated:
        raise ContractError("El paquete del motor Ferrispector no incluye las reglas validadas.")
    if not fork and has_validated:
        raise ContractError("El paquete del motor YARA-X no puede incluir reglas que importan el módulo dlp.")
    missing = [rule for rule in VALIDATED_RULE_IDS if (rule in present) != has_validated]
    if missing and has_validated:
        raise ContractError("El paquete Ferrispector no compiló una regla validada.")
    if missing:
        raise ContractError("El paquete YARA-X declara una regla que solo compila el motor Ferrispector.")


def validate_manifest(manifest: Mapping[str, Any], os_name: str, architecture: str) -> None:
    """Raise :class:`ContractError` unless the manifest targets exactly this endpoint."""
    if manifest.get("manifestSchema") != MANIFEST_SCHEMA:
        raise ContractError("El manifiesto del paquete no usa el esquema admitido por este instalador.")
    if manifest.get("product") != PRODUCT \
            or (manifest.get("engine"), manifest.get("engineVersion")) not in ACCEPTED_ENGINES:
        raise ContractError("El paquete no es un paquete oficial de RabbitDLP con el motor fijado.")
    if manifest.get("installMode") not in ACCEPTED_INSTALL_MODES:
        raise ContractError("El modo de instalación del paquete no es reconocido.")
    expected = platform_id(os_name, architecture)
    if manifest.get("os") != os_name or manifest.get("architecture") != architecture \
            or manifest.get("platform") != expected:
        raise ContractError("El paquete no corresponde a esta plataforma y arquitectura.")
    for field in PINNED_FILES:
        value = manifest.get(field)
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ContractError(f"El manifiesto no fija un SHA-256 válido en {field}.")
    _validate_compiled_rules(manifest)


def verify_package_files(manifest: Mapping[str, Any], root: pathlib.Path) -> None:
    """Re-hash the pinned files of an extracted package against its manifest."""
    kind = "windows" if manifest.get("os") == "windows" else "unix"
    for field, paths in PINNED_FILES.items():
        path = root / paths[kind]
        if not path.is_file():
            raise ContractError(f"Falta {paths[kind]} en el paquete.")
        if sha256_bytes(path.read_bytes()) != manifest[field]:
            raise ContractError(f"{paths[kind]} no coincide con el manifiesto del paquete.")
    # Optional module: present only in packages built with the encryption binary.
    protect = root / "bin" / ("rabbitdlp-protect.exe" if kind == "windows" else "rabbitdlp-protect")
    if protect.is_file() != ("protectBinarySha256" in manifest) or (
            protect.is_file() and sha256_bytes(protect.read_bytes()) != manifest["protectBinarySha256"]):
        raise ContractError("El módulo de cifrado no coincide con el manifiesto del paquete.")


def check_extracted_package(directory: pathlib.Path, os_name: str, architecture: str) -> dict[str, Any]:
    manifest_path = directory / "manifest.json"
    if not manifest_path.is_file():
        raise ContractError("Falta manifest.json; verifica que el paquete sea oficial para esta plataforma.")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise ContractError("manifest.json no es un JSON válido.") from error
    if not isinstance(manifest, dict):
        raise ContractError("manifest.json no es un objeto JSON.")
    validate_manifest(manifest, os_name, architecture)
    verify_package_files(manifest, directory)
    return manifest


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[0] != "check":
        print("usage: package_contract.py check PACKAGE_DIRECTORY OS ARCHITECTURE", file=sys.stderr)
        return 2
    try:
        check_extracted_package(pathlib.Path(argv[1]), argv[2], argv[3])
    except ContractError as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
