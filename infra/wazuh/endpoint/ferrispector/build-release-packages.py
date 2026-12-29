#!/usr/bin/env python3
"""Build reproducible, integrity-checked RabbitDLP endpoint ZIPs for supported platforms.

Every package carries a ``manifest.json`` in the shared schema of ``package_contract.py``
and is checked with the installer's own contract before it is published. The output
directory then holds, per platform:

* ``RabbitDLP-<version>-<os>-<arch>-<sha12>.zip`` (+ ``.sha256``): immutable name bound to
  the package digest;
* ``RabbitDLP-<os>-<arch>.zip`` (+ ``.sha256``): stable alias of the package, only for packages
  that passed the contract (input of the installers and of unattended deployments);
* ``RabbitDLP-Setup-<os>-<arch>.{exe,pkg,run}`` (+ ``.sha256``): the graphical installer the console
  downloads, built by ``rabbitdlp_installers.py`` from that same ZIP. Windows needs Inno Setup
  (``RABBITDLP_ISCC``); ``RABBITDLP_REQUIRE_INSTALLERS=1`` fails the build if one is missing;
* ``RabbitDLP-Setup-{windows.exe,macos.pkg,linux.run}`` (+ ``.sha256``): one installer per operating
  system with its x64 and ARM64 payloads, served by the one-click download (docs/33) and recorded
  under ``bootstrappers``;

and, for the whole release, ``release-manifest.json`` (commit, builder, versions, minimum
OS, per-component hashes, contract result and signing state) and ``rabbitdlp-sbom.cdx.json``
(CycloneDX 1.5).

Signing: when ``RABBITDLP_SIGNING_HOOK`` names an executable (``.py`` runs with this Python),
it is called as ``HOOK authenticode FILE`` for each B89 Windows script and each Windows installer
(sign in place) and ``HOOK detached FILE`` for the release manifest (write ``FILE.sig``). An
installer counts as signed only if its PE image then carries a certificate table. The hook reads its own
certificate configuration (for example ``RABBITDLP_SIGNING_CERT``) from the environment.
Without a hook the release manifest records ``"signed": false``; a failing hook fails the build.

Engine: by default each package pins the upstream YARA-X CLI release asset (downloaded and
checked against ``ASSETS``). With ``RABBITDLP_ENGINE_DIR`` holding ``<platform>/yr[.exe]`` built
from this repository, packages pin the Ferrispector CLI instead (``contract.FORK_ENGINE``) and
record the build commit as their source. The policy is then compiled with the engine for the
build host, so the host platform must be present in that directory.

``starter-credentials.yar`` is always compiled. ``validated-identifiers.yar`` (``import "dlp"``)
is compiled only with the Ferrispector CLI; upstream YARA-X cannot load that module. The
manifest records ``policySources`` and ``compiledRuleIds`` for whichever set was compiled.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import platform as host_platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import uuid
import zipfile
from typing import Any, Mapping

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import package_contract as contract  # noqa: E402
import rabbitdlp_installers as installers  # noqa: E402

VERSION = contract.ENGINE_VERSION
RELEASE_MANIFEST_SCHEMA = "b89.rabbitdlp.release-manifest/1"
RELEASE_MANIFEST = "release-manifest.json"
SBOM_FILE = "rabbitdlp-sbom.cdx.json"
POLICY_NAME = "approved-dlp-rules"
POLICY_VERSION = "1.0.0"
MINIMUM_MACOS = "12.0"  # Same floor as package_contract.MINIMUM_OS["macos"].
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
ASSETS = {
    "windows-x64": ("yara-x-v1.25.0-x86_64-pc-windows-msvc.zip", "9798c3bcb81652df005f00b9b72e92732c998e925a2973dbd2558ad6f5ccc0ea", "windows"),
    "windows-arm64": ("yara-x-v1.25.0-aarch64-pc-windows-msvc.zip", "63f477a6e462ef96a32950adf1beb6ca428eb261e458318ac067fc61191e997c", "windows"),
    "macos-x64": ("yara-x-v1.25.0-x86_64-apple-darwin.tar.gz", "a18674b2412a332a86fd3821a63a99f067d84ecb73d39a4d7965d9b6d86d8b08", "unix"),
    "macos-arm64": ("yara-x-v1.25.0-aarch64-apple-darwin.tar.gz", "67d44ab94d746a1f493315764a60b1c17f5aeb2bd0bc2ad7848545a572a3f099", "unix"),
    "linux-x64": ("yara-x-v1.25.0-x86_64-unknown-linux-gnu.tar.gz", "d41f47bf8f22fd68c70ca4d72c1d26276a81b247b23afb48acc19944ac2a3cd8", "unix"),
    "linux-arm64": ("yara-x-v1.25.0-aarch64-unknown-linux-gnu.tar.gz", "06d73202cfccaa842c883083988812fe1e484241f563f41a2c0bfcd2d33a51c4", "unix"),
}
# B89-authored Windows scripts shipped in the ZIP; these are what the signing hook signs.
WINDOWS_SCRIPTS = (
    "ferrispector.ps1",
    "install-windows-endpoint.ps1",
    "rabbitdlp-device-control.ps1",
    "rabbitdlp-quarantine.ps1",
    "rabbitdlp-clipboard-guard.ps1",
    "rabbitdlp-protect.ps1",
    "restore-quarantined-file.ps1",
    "rabbitdlp-package-contract.ps1",
    "remove-windows-endpoint.ps1",
)
# Shipped (and signed) when present in the checkout: added by the agent-health work.
OPTIONAL_WINDOWS_SCRIPTS = ("diagnose-windows-endpoint.ps1",)
UNIX_FILES = ("README.md", "policy/README.md", "ferrispector.py", "linux_prewrite.py", "macos_prewrite.py",
              "install-unix-endpoint.sh", "package_contract.py", "diagnose-unix-endpoint.py")
# Optional encryption module (protect/), built outside this script. RABBITDLP_PROTECT_DIR holds
# <platform>/rabbitdlp-protect[.exe] for Windows and Linux; without it the packages detect but
# cannot encrypt. macOS has no build yet.
EXECUTABLE_ENTRIES = {"bin/yr", "bin/rabbitdlp-protect", "install-unix-endpoint.sh", "diagnose-unix-endpoint.py"}


FORK_REPOSITORY = "https://github.com/CyberStill-GmbH/ferrispector"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def upstream_engine(platform: str) -> dict[str, str]:
    name, archive_sha, _ = ASSETS[platform]
    return {
        "name": contract.ENGINE,
        "version": VERSION,
        "component": "yara-x-cli",
        "supplier": "The YARA-X Authors (VirusTotal)",
        "purl": f"pkg:github/VirusTotal/yara-x@v{VERSION}",
        "sourceUrl": f"https://github.com/VirusTotal/yara-x/releases/download/v{VERSION}/{name}",
        "sourceSha256": archive_sha,
    }


def fork_engine(binary: pathlib.Path, commit: str) -> dict[str, str]:
    return {
        "name": contract.FORK_ENGINE,
        "version": contract.FORK_ENGINE_VERSION,
        "component": "ferrispector-cli",
        "supplier": "Ferrispector (fork of YARA-X by VirusTotal)",
        "purl": f"pkg:github/CyberStill-GmbH/ferrispector@{commit}",
        "sourceUrl": f"{FORK_REPOSITORY}/tree/{commit}",
        "sourceSha256": sha256(binary.read_bytes()),
    }


def host_platform_id() -> str:
    system = {"Windows": "windows", "Darwin": "macos", "Linux": "linux"}.get(host_platform.system(), "")
    machine = host_platform.machine().lower()
    architecture = "arm64" if machine in ("arm64", "aarch64") else "x64" if machine in ("x86_64", "amd64") else ""
    return contract.platform_id(system, architecture)


def fetch_verified(name: str, expected: str, directory: pathlib.Path) -> bytes:
    path = directory / name
    url = f"https://github.com/VirusTotal/yara-x/releases/download/v{VERSION}/{name}"
    request = urllib.request.Request(url, headers={"User-Agent": "B89-Ferrispector-Builder/1"})
    with urllib.request.urlopen(request, timeout=120) as response, path.open("wb") as output:
        shutil.copyfileobj(response, output)
    data = path.read_bytes()
    actual = sha256(data)
    if actual != expected:
        raise RuntimeError(f"SHA-256 mismatch for {name}: expected {expected}, got {actual}")
    return data


def binary_from_archive(name: str, data: bytes, platform: str, target: pathlib.Path) -> None:
    member_name = "yr.exe" if platform == "windows" else "yr"
    if platform == "windows":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            matches = [item for item in archive.infolist() if pathlib.PurePosixPath(item.filename).name == member_name]
            if len(matches) != 1:
                raise RuntimeError(f"Expected one {member_name} in {name}")
            target.write_bytes(archive.read(matches[0]))
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            matches = [item for item in archive.getmembers() if pathlib.PurePosixPath(item.name).name == member_name and item.isfile()]
            if len(matches) != 1:
                raise RuntimeError(f"Expected one executable {member_name} in {name}")
            stream = archive.extractfile(matches[0])
            if stream is None:
                raise RuntimeError(f"Could not read {member_name} in {name}")
            target.write_bytes(stream.read())
        target.chmod(0o755)


def policy_sources_for(engine_name: str) -> list[pathlib.Path]:
    """Starter rules always; validator rules only when the package engine can compile them."""
    sources = [ROOT / "policy" / contract.STARTER_POLICY_SOURCE]
    if engine_name == contract.FORK_ENGINE:
        sources.append(ROOT / "policy" / contract.VALIDATED_POLICY_SOURCE)
    return sources


def describe_policy(sources: list[pathlib.Path]) -> tuple[list[dict[str, str]], list[str]]:
    """Manifest records for the files that will be compiled, plus their sorted rule ids."""
    described: list[dict[str, str]] = []
    rule_ids: list[str] = []
    for path in sources:
        data = path.read_bytes()
        described.append({"name": path.name, "sha256": sha256(data)})
        rule_ids.extend(contract.rule_identifiers(data.decode("utf-8")))
    if len(rule_ids) != len(set(rule_ids)):
        raise RuntimeError("Duplicate YARA rule identifiers across policy sources.")
    return described, sorted(rule_ids)


def implicit_policy(policy_sha: str) -> tuple[list[dict[str, str]], list[str]]:
    """Starter-only record used by tests and any caller that does not pass sources.

    The SHA-256 is the one the caller already pinned (``policySourceSha256``), not a
    re-read of the file, so synthetic manifests stay internally consistent.
    """
    text = (ROOT / "policy" / contract.STARTER_POLICY_SOURCE).read_text(encoding="utf-8")
    return [{"name": contract.STARTER_POLICY_SOURCE, "sha256": policy_sha}], sorted(contract.rule_identifiers(text))


def compile_policy(sources: list[pathlib.Path], compiler: pathlib.Path, output: pathlib.Path) -> None:
    subprocess.run([str(compiler), "compile", *(str(path) for path in sources), "--output", str(output)], check=True)


def windows_scripts() -> tuple[str, ...]:
    return WINDOWS_SCRIPTS + tuple(name for name in OPTIONAL_WINDOWS_SCRIPTS if (ROOT / name).is_file())


def protect_binary(platform: str) -> pathlib.Path | None:
    directory = os.environ.get("RABBITDLP_PROTECT_DIR", "").strip()
    if not directory or platform.startswith("macos-"):
        return None
    name = "rabbitdlp-protect.exe" if platform.startswith("windows-") else "rabbitdlp-protect"
    return pathlib.Path(directory) / platform / name


def package_files(kind: str, binary: pathlib.Path, compiled_policy: pathlib.Path,
                  sources: Mapping[str, pathlib.Path] | None = None) -> dict[str, pathlib.Path]:
    """Archive path -> source file. ``sources`` replaces repository files (e.g. signed scripts)."""
    is_windows = kind == "windows"
    files: dict[str, pathlib.Path] = {
        "bin/yr.exe" if is_windows else "bin/yr": binary,
        "policy/dlp-rules.yarc": compiled_policy,
        "policy/fingerprints.sha256": ROOT / "policy" / "fingerprints.sha256",
        "THIRD-PARTY-NOTICES.txt": ROOT / "THIRD-PARTY-NOTICES.txt",
    }
    for name in windows_scripts() if is_windows else UNIX_FILES:
        files[name] = ROOT / name
    for name, path in (sources or {}).items():
        if name in files:
            files[name] = path
    if is_windows:
        # Agents up to 1.5.2 update themselves by copying bin/, policy/ and a fixed list of scripts
        # that lacks these two. The second copy travels in bin/ and ferrispector.ps1 restores it.
        for name in contract.WINDOWS_COMPANION_SCRIPTS:
            files["bin/" + name] = files[name]
    return files


def build_package(platform: str, expected: str, kind: str,
                  binary: pathlib.Path, compiled_policy: pathlib.Path,
                  policy_sha: str, catalog_sha: str, output: pathlib.Path, *,
                  product_version: str = contract.PRODUCT_VERSION,
                  sources: Mapping[str, pathlib.Path] | None = None,
                  engine: Mapping[str, str] | None = None,
                  policy_sources: list[Mapping[str, str]] | None = None,
                  compiled_rule_ids: list[str] | None = None) -> dict[str, Any]:
    """Write one deterministic ZIP (fixed timestamps and modes) and return its manifest."""
    os_name, architecture = contract.split_platform(platform)
    files = package_files(kind, binary, compiled_policy, sources)
    protect = protect_binary(platform)
    if protect:
        files["bin/" + protect.name] = protect
    engine = engine or {**upstream_engine(platform), "sourceSha256": expected}
    if policy_sources is None or compiled_rule_ids is None:
        policy_sources, compiled_rule_ids = implicit_policy(policy_sha)
    manifest = contract.package_manifest(
        os_name=os_name,
        architecture=architecture,
        policy_name=POLICY_NAME,
        policy_version=POLICY_VERSION,
        policy_source_sha256=policy_sha,
        fingerprint_catalog_sha256=catalog_sha,
        source_url=engine["sourceUrl"],
        source_archive_sha256=engine["sourceSha256"],
        engine_binary_sha256=sha256(binary.read_bytes()),
        rules_sha256=sha256(compiled_policy.read_bytes()),
        product_version=product_version,
        engine=engine["name"],
        engine_version=engine["version"],
        policy_sources=policy_sources,
        compiled_rule_ids=compiled_rule_ids,
    )
    if protect:
        manifest["protectBinarySha256"] = sha256(protect.read_bytes())
    entries: list[tuple[str, bytes]] = []
    for archive_name, path in sorted(files.items()):
        if not path.is_file():
            raise RuntimeError(f"Missing package input: {path}")
        entries.append((archive_name, path.read_bytes()))
    entries.append(("manifest.json", (json.dumps(manifest, indent=2) + "\n").encode("utf-8")))
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for archive_name, data in entries:
            info = zipfile.ZipInfo(archive_name, ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix, so unzip honours the mode bits below.
            mode = 0o755 if archive_name in EXECUTABLE_ENTRIES else 0o644
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)
    write_checksum(output)
    return manifest


def write_checksum(path: pathlib.Path) -> str:
    digest = sha256(path.read_bytes())
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    return digest


def verify_package(path: pathlib.Path, platform: str) -> tuple[list[str], dict[str, str]]:
    """Apply the installer's contract to the built ZIP; return (errors, component hashes)."""
    os_name, architecture = contract.split_platform(platform)
    components: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="b89-rabbitdlp-verify-") as temporary:
        directory = pathlib.Path(temporary)
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                components[item.filename] = sha256(archive.read(item))
            archive.extractall(directory)
        try:
            contract.check_extracted_package(directory, os_name, architecture)
        except contract.ContractError as error:
            return [str(error)], components
    return [], components


def source_commit() -> str:
    explicit = os.environ.get("B89_BUILD_COMMIT", "").strip()
    if explicit:
        return explicit
    try:
        result = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                capture_output=True, text=True, check=True, timeout=10)
        return result.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def run_signing_hook(hook: str, mode: str, path: pathlib.Path) -> None:
    command = [sys.executable, hook] if hook.endswith(".py") else [hook]
    subprocess.run([*command, mode, str(path)], check=True, timeout=300)


def sign_windows_scripts(hook: str | None, directory: pathlib.Path) -> dict[str, pathlib.Path]:
    """Copy and Authenticode-sign the Windows scripts through the hook; {} when unsigned."""
    if not hook:
        return {}
    directory.mkdir(parents=True, exist_ok=True)
    signed: dict[str, pathlib.Path] = {}
    for name in windows_scripts():
        target = directory / name
        shutil.copyfile(ROOT / name, target)
        run_signing_hook(hook, "authenticode", target)
        if b"# SIG # Begin signature block" not in target.read_bytes():
            raise RuntimeError(f"The signing hook did not add an Authenticode block to {name}.")
        signed[name] = target
    return signed


def build_sbom(product_version: str, release_digest: str, packages: list[dict[str, Any]]) -> dict[str, Any]:
    components: list[dict[str, Any]] = []
    for package in packages:
        engine = package["engine"]
        components.append({
            "type": "application",
            "bom-ref": f"{engine['component']}@{engine['version']}:{package['platform']}",
            "name": engine["component"],
            "version": engine["version"],
            "supplier": {"name": engine["supplier"]},
            "licenses": [{"license": {"id": "BSD-3-Clause"}}],
            "purl": engine["purl"],
            "hashes": [{"alg": "SHA-256", "content": engine["sourceSha256"]}],
            "externalReferences": [{"type": "distribution", "url": engine["sourceUrl"]}],
            "properties": [
                {"name": "b89:platform", "value": package["platform"]},
                {"name": "b89:engineBinarySha256", "value": package["manifest"]["engineBinarySha256"]},
            ],
        })
    own: dict[str, str] = {}
    for package in packages:
        for archive_name, digest in package["components"].items():
            if archive_name.startswith("bin/") or archive_name == "manifest.json":
                continue
            own.setdefault(archive_name, digest)
    for archive_name, digest in sorted(own.items()):
        entry: dict[str, Any] = {
            "type": "file",
            "bom-ref": f"rabbitdlp:{archive_name}",
            "name": archive_name,
            "supplier": {"name": "B89"},
            "hashes": [{"alg": "SHA-256", "content": digest}],
        }
        if archive_name.endswith((".ps1", ".py", ".sh", ".md")):
            entry["licenses"] = [{"license": {"id": "MIT"}}]
        components.append(entry)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'b89-rabbitdlp:' + release_digest)}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "rabbitdlp",
                "name": "RabbitDLP",
                "version": product_version,
                "supplier": {"name": "B89"},
            },
            "tools": {"components": [{
                "type": "application",
                "name": "build-release-packages.py",
                "hashes": [{"alg": "SHA-256", "content": sha256(pathlib.Path(__file__).read_bytes())}],
            }]},
        },
        "components": components,
    }


def link_or_copy(source: pathlib.Path, target: pathlib.Path) -> None:
    if target.exists():
        target.unlink()
    try:
        os.link(source, target)
    except OSError:
        shutil.copyfile(source, target)


def sign_installer(hook: str, path: pathlib.Path) -> bool:
    """Authenticode-sign an installer in place through the hook and check the result."""
    run_signing_hook(hook, "authenticode", path)
    if not installers.pe_has_authenticode(path.read_bytes()):
        raise RuntimeError(f"The signing hook did not embed an Authenticode signature in {path.name}.")
    return True


def build_bootstrappers(output: pathlib.Path, packages: list[dict[str, Any]], product_version: str,
                        signing_hook: str | None) -> list[dict[str, Any]]:
    """One installer per operating system (docs/33) from its two accepted packages (x64 + ARM64):
    ``RabbitDLP-Setup-windows.exe`` (needs Inno Setup), ``RabbitDLP-Setup-macos.pkg`` and
    ``RabbitDLP-Setup-linux.run``."""
    built: list[dict[str, Any]] = []
    for os_name in ("windows", "macos", "linux"):
        target = output / installers.BOOTSTRAPPER_FILES[os_name]
        checksum = target.with_name(target.name + ".sha256")
        accepted = {item["architecture"]: item for item in packages if item["os"] == os_name and item["accepted"]}
        iscc = installers.iscc_command() if os_name == "windows" else None
        if set(accepted) != {"x64", "arm64"} or (os_name == "windows" and not iscc):
            # Never leave a stale installer that the one-click download would keep serving.
            for stale in (target, checksum):
                if stale.exists():
                    stale.unlink()
            continue
        payloads = {architecture: output / item["file"] for architecture, item in accepted.items()}
        if os_name == "windows":
            style = "wine" if os.environ.get("RABBITDLP_ISCC_PATHS", "").strip() == "wine" else "native"
            installers.build_windows_bootstrapper(payloads, target, version=product_version, iscc=iscc, path_style=style)
        elif os_name == "macos":
            installers.build_macos_universal_pkg(payloads, target, version=product_version, minimum_os=MINIMUM_MACOS)
        else:
            installers.build_linux_universal_run(payloads, target, version=product_version)
        signed = sign_installer(signing_hook, target) if signing_hook and os_name == "windows" else False
        digest = write_checksum(target)
        kind = installers.INSTALLER_KIND[os_name]
        print(f"Built {target.name} sha256={digest} signed={signed}")
        built.append({
            "target": os_name,
            "file": target.name,
            "kind": kind,
            "mediaType": installers.INSTALLER_MEDIA_TYPE[kind],
            "sha256": digest,
            "size": target.stat().st_size,
            "signed": signed,
            "payloads": [{"platform": f"{os_name}-{architecture}", "sha256": accepted[architecture]["sha256"]}
                         for architecture in ("x64", "arm64")],
        })
    return built


def build_release(output: pathlib.Path, engines: Mapping[str, pathlib.Path], compiled_policy: pathlib.Path,
                  policy_sha: str, catalog_sha: str, *, product_version: str = contract.PRODUCT_VERSION,
                  signing_hook: str | None = None,
                  engine_sources: Mapping[str, Mapping[str, str]] | None = None,
                  policy_sources: list[Mapping[str, str]] | None = None,
                  compiled_rule_ids: list[str] | None = None) -> dict[str, Any]:
    """Build every platform in ``engines`` and write the release manifest and SBOM.

    ``engine_sources`` maps a platform to the engine it pins; upstream YARA-X by default."""
    output.mkdir(parents=True, exist_ok=True)
    packages: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="b89-rabbitdlp-release-") as temporary:
        scratch = pathlib.Path(temporary)
        signed_scripts = sign_windows_scripts(signing_hook, scratch / "signed")
        for platform, (_, expected, kind) in ASSETS.items():
            if platform not in engines:
                continue
            staging = scratch / f"RabbitDLP-{platform}.zip"
            engine = dict((engine_sources or {}).get(platform) or upstream_engine(platform))
            manifest = build_package(platform, expected, kind, engines[platform], compiled_policy,
                                     policy_sha, catalog_sha, staging, product_version=product_version,
                                     sources=signed_scripts if kind == "windows" else None, engine=engine,
                                     policy_sources=policy_sources, compiled_rule_ids=compiled_rule_ids)
            digest = sha256(staging.read_bytes())
            versioned = output / f"RabbitDLP-{product_version}-{platform}-{digest[:12]}.zip"
            shutil.copyfile(staging, versioned)
            write_checksum(versioned)
            errors, components = verify_package(versioned, platform)
            alias = output / f"RabbitDLP-{platform}.zip"
            installer_path = output / installers.installer_file_name(platform)
            installer: dict[str, Any] | None = None
            installer_reason: str | None = None
            if errors:
                # Never leave a stale alias or installer that the download route would keep serving.
                for stale in (alias, alias.with_name(alias.name + ".sha256"),
                              installer_path, installer_path.with_name(installer_path.name + ".sha256")):
                    if stale.exists():
                        stale.unlink()
                installer_reason = "package-contract-failed"
            else:
                link_or_copy(versioned, alias)
                write_checksum(alias)
                built = installers.build_installer(versioned, output, platform=platform, version=product_version,
                                                   minimum_macos=MINIMUM_MACOS)
                if built is None:
                    installer_reason = "no-iscc"  # Windows wizard needs Inno Setup (RABBITDLP_ISCC).
                    for stale in (installer_path, installer_path.with_name(installer_path.name + ".sha256")):
                        if stale.exists():
                            stale.unlink()
                else:
                    signed = False
                    if signing_hook and kind == "windows":
                        signed = sign_installer(signing_hook, built)
                    installer_digest = write_checksum(built)
                    installer = {
                        "file": built.name,
                        "kind": installers.INSTALLER_KIND[manifest["os"]],
                        "mediaType": installers.INSTALLER_MEDIA_TYPE[installers.INSTALLER_KIND[manifest["os"]]],
                        "sha256": installer_digest,
                        "size": built.stat().st_size,
                        "payloadSha256": digest,
                        "signed": signed,
                    }
                    print(f"Built {built.name} sha256={installer_digest}")
            packages.append({
                "platform": platform,
                "os": manifest["os"],
                "architecture": manifest["architecture"],
                "file": versioned.name,
                "alias": None if errors else alias.name,
                "sha256": digest,
                "size": versioned.stat().st_size,
                "buildId": digest[:12],
                "minimumOs": {"description": manifest["minimumOs"], "verified": False},
                "accepted": not errors,
                "contractErrors": errors,
                "manifestSha256": components["manifest.json"],
                "windowsScriptsSigned": bool(signed_scripts) if kind == "windows" else None,
                "installer": installer,
                "installerUnavailableReason": installer_reason,
                "components": components,
                "manifest": manifest,
                "engine": engine,
            })
            print(f"Built {versioned.name} sha256={digest} accepted={not errors}")

    bootstrappers = build_bootstrappers(output, packages, product_version, signing_hook)
    release_digest = sha256("".join(f"{item['platform']} {item['sha256']}\n" for item in packages).encode("ascii"))
    sbom_path = output / SBOM_FILE
    sbom_path.write_text(json.dumps(build_sbom(product_version, release_digest, packages), indent=2) + "\n", encoding="utf-8")
    commit = source_commit()
    release = {
        "releaseManifestSchema": RELEASE_MANIFEST_SCHEMA,
        "packageManifestSchema": contract.MANIFEST_SCHEMA,
        "product": contract.PRODUCT,
        "productVersion": product_version,
        "releaseId": f"{product_version}+{commit[:12] if commit != 'unknown' else 'nocommit'}.{release_digest[:12]}",
        "releaseDigest": release_digest,
        "source": {"repository": "b89-secops", "commit": commit},
        "builder": {
            "name": "infra/wazuh/endpoint/ferrispector/build-release-packages.py",
            "sha256": sha256(pathlib.Path(__file__).read_bytes()),
            "contractSha256": sha256((ROOT / "package_contract.py").read_bytes()),
            "python": host_platform.python_version(),
            "host": f"{host_platform.system()}-{host_platform.machine()}",
        },
        "engine": ({"name": packages[0]["engine"]["name"], "version": packages[0]["engine"]["version"]}
                   if packages else {"name": contract.ENGINE, "version": VERSION}),
        "policy": {
            "name": POLICY_NAME,
            "version": POLICY_VERSION,
            "sourceSha256": policy_sha,
            "fingerprintCatalogSha256": catalog_sha,
            "rulesSha256": sha256(compiled_policy.read_bytes()),
            "policySources": (packages[0]["manifest"].get("policySources") if packages else None),
            "compiledRuleIds": (packages[0]["manifest"].get("compiledRuleIds") if packages else None),
        },
        "sbom": {"file": SBOM_FILE, "format": "CycloneDX 1.5", "sha256": sha256(sbom_path.read_bytes())},
        "packages": [{key: value for key, value in item.items() if key not in ("manifest", "engine")}
                     for item in packages],
        "bootstrappers": bootstrappers,
        "signing": {
            "signed": bool(signing_hook),
            "method": "hook" if signing_hook else None,
            "windowsScripts": sorted(signed_scripts) if signing_hook else [],
            "releaseManifestSignature": f"{RELEASE_MANIFEST}.sig" if signing_hook else None,
            "reason": None if signing_hook else
            "No signing identity configured (RABBITDLP_SIGNING_HOOK unset); scripts and manifest are unsigned.",
        },
    }
    release_path = output / RELEASE_MANIFEST
    release_path.write_text(json.dumps(release, indent=2) + "\n", encoding="utf-8")
    write_checksum(release_path)
    if signing_hook:
        signature = release_path.with_name(release_path.name + ".sig")
        if signature.exists():
            signature.unlink()
        run_signing_hook(signing_hook, "detached", release_path)
        if not signature.is_file() or signature.stat().st_size == 0:
            raise RuntimeError("The signing hook did not produce release-manifest.json.sig.")
    return release


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: build-release-packages.py OUTPUT_DIRECTORY")
    output = pathlib.Path(sys.argv[1]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    fingerprints = ROOT / "policy" / "fingerprints.sha256"
    catalog_sha = sha256(fingerprints.read_bytes())
    product_version = os.environ.get("RABBITDLP_VERSION", "").strip() or contract.PRODUCT_VERSION
    signing_hook = os.environ.get("RABBITDLP_SIGNING_HOOK", "").strip() or None
    engine_dir = os.environ.get("RABBITDLP_ENGINE_DIR", "").strip()
    selected = policy_sources_for(contract.FORK_ENGINE if engine_dir else contract.ENGINE)
    described, compiled_ids = describe_policy(selected)
    policy_sha = described[0]["sha256"]
    with tempfile.TemporaryDirectory(prefix="b89-ferrispector-") as temporary:
        work = pathlib.Path(temporary)
        engines: dict[str, pathlib.Path] = {}
        engine_sources: dict[str, dict[str, str]] = {}
        compiled_policy = work / "dlp-rules.yarc"
        if engine_dir:
            commit = source_commit()
            for platform, (_, _, kind) in ASSETS.items():
                binary = pathlib.Path(engine_dir) / platform / ("yr.exe" if kind == "windows" else "yr")
                if binary.is_file():
                    engines[platform] = binary
                    engine_sources[platform] = fork_engine(binary, commit)
            host = host_platform_id()
            if host not in engines:
                raise SystemExit(f"RABBITDLP_ENGINE_DIR has no engine for the build host ({host}) to compile the policy.")
            compile_policy(selected, engines[host], compiled_policy)
        else:
            downloaded: dict[str, bytes] = {}
            for platform, (name, expected, _) in ASSETS.items():
                downloaded[platform] = fetch_verified(name, expected, work)

            compiler = work / "yr-compile"
            binary_from_archive(ASSETS["linux-x64"][0], downloaded["linux-x64"], "unix", compiler)
            compile_policy(selected, compiler, compiled_policy)

            for platform, (name, _, kind) in ASSETS.items():
                suffix = ".exe" if kind == "windows" else ""
                binary = work / f"{platform}-yr{suffix}"
                binary_from_archive(name, downloaded[platform], kind, binary)
                engines[platform] = binary
        release = build_release(output, engines, compiled_policy, policy_sha, catalog_sha,
                                product_version=product_version, signing_hook=signing_hook,
                                engine_sources=engine_sources or None,
                                policy_sources=described, compiled_rule_ids=compiled_ids)
    accepted = [item["platform"] for item in release["packages"] if item["accepted"]]
    rejected = [item["platform"] for item in release["packages"] if not item["accepted"]]
    print(f"Release {release['releaseId']}: accepted={','.join(accepted) or '-'} "
          f"rejected={','.join(rejected) or '-'} signed={release['signing']['signed']}")
    if not accepted:
        raise SystemExit("No RabbitDLP package satisfied the manifest contract.")
    missing = [item["platform"] for item in release["packages"] if item["accepted"] and not item["installer"]]
    for os_name in ("windows", "macos", "linux"):
        accepted = {item["architecture"] for item in release["packages"] if item["os"] == os_name and item["accepted"]}
        if accepted == {"x64", "arm64"} and not any(entry["target"] == os_name for entry in release["bootstrappers"]):
            missing.append(f"{os_name} (instalador único)")
    if missing and os.environ.get("RABBITDLP_REQUIRE_INSTALLERS", "").strip() == "1":
        raise SystemExit("Graphical installers missing for: " + ", ".join(missing))


if __name__ == "__main__":
    main()
