#!/usr/bin/env python3
"""Genera metadatos de repositorio apt y yum a partir de .deb y .rpm ya construidos.

Los metadatos no van firmados: no hay clave GPG en este repositorio y no se
afirma lo contrario.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

FIXED_TIME = 315532800  # 1980-01-01, igual que el resto de constructores.


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def md5_file(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_deb(path: Path) -> dict[str, str]:
    output = subprocess.check_output(["dpkg-deb", "-f", str(path)], text=True)
    fields: dict[str, str] = {}
    current = None
    for line in output.splitlines():
        if line[:1].isspace() and current:
            fields[current] += "\n" + line.strip()
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        current = key
        fields[key] = value.strip()
    return fields


def write_apt_repo(debs: list[Path], output: Path) -> None:
    pool = output / "pool" / "main" / "r" / "rabbitdlp"
    pool.mkdir(parents=True, exist_ok=True)
    by_arch: dict[str, list[tuple[Path, dict[str, str]]]] = {}
    for deb in debs:
        fields = parse_deb(deb)
        arch = fields["Architecture"]
        target = pool / deb.name
        shutil.copyfile(deb, target)
        by_arch.setdefault(arch, []).append((target, fields))

    release_sha = []
    architectures = sorted(by_arch)
    for arch, items in by_arch.items():
        binary = output / "dists" / "stable" / "main" / f"binary-{arch}"
        binary.mkdir(parents=True, exist_ok=True)
        blocks = []
        for target, fields in items:
            rel = target.relative_to(output).as_posix()
            blocks.append(
                "\n".join(
                    [
                        f"Package: {fields['Package']}",
                        f"Version: {fields['Version']}",
                        f"Architecture: {arch}",
                        f"Maintainer: {fields.get('Maintainer', 'B89')}",
                        f"Filename: {rel}",
                        f"Size: {target.stat().st_size}",
                        f"MD5sum: {md5_file(target)}",
                        f"SHA256: {sha256_file(target)}",
                        f"Description: {fields.get('Description', 'RabbitDLP')}",
                        "",
                    ]
                )
            )
        packages = binary / "Packages"
        packages.write_text("".join(blocks), encoding="utf-8")
        gz_path = binary / "Packages.gz"
        with gz_path.open("wb") as raw:
            with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as handle:
                handle.write(packages.read_bytes())
        for artifact in (packages, gz_path):
            relative = artifact.relative_to(output / "dists" / "stable").as_posix()
            release_sha.append(
                f" {sha256_file(artifact)} {artifact.stat().st_size:16d} {relative}"
            )

    release = output / "dists" / "stable" / "Release"
    release.write_text(
        "\n".join(
            [
                "Origin: B89",
                "Label: RabbitDLP",
                "Suite: stable",
                "Codename: stable",
                f"Architectures: {' '.join(architectures)}",
                "Components: main",
                "Description: RabbitDLP unsigned apt metadata; not a signed repository",
                "SHA256:",
                *release_sha,
                "",
            ]
        ),
        encoding="utf-8",
    )


def _rpm_header(path: Path) -> dict[str, str]:
    query = subprocess.check_output(
        ["rpm", "-qp", "--qf", "%{NAME}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n%{SUMMARY}\\n", str(path)],
        text=True,
    )
    name, version, release, arch, summary = query.splitlines()[:5]
    return {
        "name": name,
        "version": version,
        "release": release,
        "arch": arch,
        "summary": summary,
    }


def write_yum_repo(rpms: list[Path], output: Path) -> None:
    packages_dir = output / "rpm"
    packages_dir.mkdir(parents=True, exist_ok=True)
    primary_pkgs = []
    filelists_pkgs = []
    other_pkgs = []
    for rpm in rpms:
        target = packages_dir / rpm.name
        shutil.copyfile(rpm, target)
        header = _rpm_header(target)
        checksum = sha256_file(target)
        size = target.stat().st_size
        href = f"rpm/{target.name}"
        primary_pkgs.append(
            f"""  <package type="rpm">
    <name>{escape(header['name'])}</name>
    <arch>{escape(header['arch'])}</arch>
    <version epoch="0" ver="{escape(header['version'])}" rel="{escape(header['release'])}"/>
    <checksum type="sha256" pkgid="YES">{checksum}</checksum>
    <summary>{escape(header['summary'])}</summary>
    <description>Unsigned RabbitDLP RPM for MDM deployment</description>
    <packager>B89</packager>
    <url>https://github.com/CyberStill-GmbH/ferrispector</url>
    <time file="{FIXED_TIME}" build="{FIXED_TIME}"/>
    <size package="{size}" installed="{size}" archive="{size}"/>
    <location href="{escape(href)}"/>
    <format>
      <rpm:license>MIT</rpm:license>
      <rpm:vendor>B89</rpm:vendor>
      <rpm:group>Applications/System</rpm:group>
      <rpm:buildhost>localhost</rpm:buildhost>
      <rpm:sourcerpm>{escape(header['name'])}-{escape(header['version'])}-{escape(header['release'])}.src.rpm</rpm:sourcerpm>
      <rpm:header-range start="0" end="0"/>
    </format>
  </package>"""
        )
        filelists_pkgs.append(
            f"""  <package pkgid="{checksum}" name="{escape(header['name'])}" arch="{escape(header['arch'])}">
    <version epoch="0" ver="{escape(header['version'])}" rel="{escape(header['release'])}"/>
    <file>/usr/bin/rabbitdlp-silent-install</file>
  </package>"""
        )
        other_pkgs.append(
            f"""  <package pkgid="{checksum}" name="{escape(header['name'])}" arch="{escape(header['arch'])}">
    <version epoch="0" ver="{escape(header['version'])}" rel="{escape(header['release'])}"/>
  </package>"""
        )

    repodata = output / "repodata"
    repodata.mkdir(parents=True, exist_ok=True)
    documents = {
        "primary": (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<metadata xmlns="http://linux.duke.edu/metadata/common" '
            'xmlns:rpm="http://linux.duke.edu/metadata/rpm" '
            f'packages="{len(rpms)}">\n' + "\n".join(primary_pkgs) + "\n</metadata>\n"
        ),
        "filelists": (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<filelists xmlns="http://linux.duke.edu/metadata/filelists" '
            f'packages="{len(rpms)}">\n' + "\n".join(filelists_pkgs) + "\n</filelists>\n"
        ),
        "other": (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<otherdata xmlns="http://linux.duke.edu/metadata/other" '
            f'packages="{len(rpms)}">\n' + "\n".join(other_pkgs) + "\n</otherdata>\n"
        ),
    }
    entries = []
    for kind, body in documents.items():
        raw = body.encode("utf-8")
        xml_path = repodata / f"{kind}.xml"
        xml_path.write_bytes(raw)
        gz_path = repodata / f"{kind}.xml.gz"
        with gz_path.open("wb") as compressed:
            with gzip.GzipFile(fileobj=compressed, mode="wb", mtime=0) as handle:
                handle.write(raw)
        entries.append(
            "\n".join(
                [
                    f'  <data type="{kind}">',
                    f'    <checksum type="sha256">{sha256_file(gz_path)}</checksum>',
                    f'    <open-checksum type="sha256">{sha256_file(xml_path)}</open-checksum>',
                    f'    <location href="repodata/{kind}.xml.gz"/>',
                    f"    <timestamp>{FIXED_TIME}</timestamp>",
                    f"    <size>{gz_path.stat().st_size}</size>",
                    f"    <open-size>{xml_path.stat().st_size}</open-size>",
                    "  </data>",
                ]
            )
        )
        xml_path.unlink()
    (repodata / "repomd.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<repomd xmlns="http://linux.duke.edu/metadata/repo">\n'
        + "\n".join(entries)
        + "\n</repomd>\n",
        encoding="utf-8",
    )


def generate(packages: Path, output: Path) -> None:
    debs = sorted(packages.glob("*.deb"))
    rpms = sorted(packages.glob("*.rpm"))
    if not debs and not rpms:
        raise SystemExit("no .deb or .rpm packages found")
    output.mkdir(parents=True, exist_ok=True)
    if debs:
        if not shutil.which("dpkg-deb"):
            raise SystemExit("dpkg-deb is required to write apt metadata")
        write_apt_repo(debs, output / "apt")
    if rpms:
        if not shutil.which("rpm"):
            raise SystemExit("rpm is required to write yum metadata")
        write_yum_repo(rpms, output / "yum")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate unsigned apt and yum repository metadata")
    parser.add_argument("--packages", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        generate(Path(args.packages), Path(args.output))
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(f"metadata written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
