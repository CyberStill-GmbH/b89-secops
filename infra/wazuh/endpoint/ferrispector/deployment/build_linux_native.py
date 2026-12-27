#!/usr/bin/env python3
"""Empaqueta el ZIP de Linux como .deb y .rpm. No firma los paquetes."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENDPOINT = HERE.parent
sys.path.insert(0, str(ENDPOINT))
import package_contract as contract  # noqa: E402

DEB_ARCH = {"x64": "amd64", "arm64": "arm64"}
RPM_ARCH = {"x64": "x86_64", "arm64": "aarch64"}


def _stage_payload(root: Path, package: Path, architecture: str) -> None:
    mdm = root / "opt" / "b89" / "rabbitdlp-mdm"
    share = root / "usr" / "share" / "rabbitdlp"
    bindir = root / "usr" / "bin"
    mdm.mkdir(parents=True)
    share.mkdir(parents=True)
    bindir.mkdir(parents=True)
    for name in (
        "enrollment_token.py",
        "silent_install.py",
        "silent-install-unix.sh",
    ):
        shutil.copyfile(HERE / name, mdm / name)
    os.chmod(mdm / "silent-install-unix.sh", 0o755)
    os.chmod(mdm / "silent_install.py", 0o755)
    shutil.copyfile(package, share / f"RabbitDLP-linux-{architecture}.zip")
    wrapper = bindir / "rabbitdlp-silent-install"
    wrapper.write_text(
        "#!/bin/sh\nexec /opt/b89/rabbitdlp-mdm/silent-install-unix.sh \"$@\"\n",
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)


def build_deb(package: Path, output_dir: Path, architecture: str, version: str) -> Path:
    dpkg = shutil.which("dpkg-deb")
    if not dpkg:
        raise SystemExit("dpkg-deb is required to build the RabbitDLP .deb")
    deb_arch = DEB_ARCH[architecture]
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / f"rabbitdlp_{version}_{deb_arch}.deb"
    with tempfile.TemporaryDirectory(prefix="rabbitdlp-deb-") as temporary:
        root = Path(temporary) / "root"
        debian = root / "DEBIAN"
        debian.mkdir(parents=True)
        _stage_payload(root, package, architecture)
        (debian / "control").write_text(
            "\n".join(
                [
                    "Package: rabbitdlp",
                    f"Version: {version}",
                    f"Architecture: {deb_arch}",
                    "Maintainer: B89 <rabbitdlp@localhost>",
                    "Depends: python3",
                    "Section: admin",
                    "Priority: optional",
                    "Description: RabbitDLP endpoint DLP payload for MDM silent install",
                    " Unsigned package. Enrollment reads a token file or environment from MDM.",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (debian / "postinst").write_text(
            "#!/bin/sh\n"
            "# El paquete deja los archivos. La inscripción silenciosa la lanza el MDM\n"
            "# cuando el archivo o el entorno de la clave ya están en el equipo.\n"
            "exit 0\n",
            encoding="utf-8",
        )
        os.chmod(debian / "postinst", 0o755)
        subprocess.run([dpkg, "--root-owner-group", "-b", str(root), str(target)], check=True)
    return target


def build_rpm(package: Path, output_dir: Path, architecture: str, version: str) -> Path:
    rpmbuild = shutil.which("rpmbuild")
    if not rpmbuild:
        raise SystemExit("rpmbuild is required to build the RabbitDLP .rpm")
    rpm_arch = RPM_ARCH[architecture]
    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rabbitdlp-rpm-") as temporary:
        top = Path(temporary)
        for name in ("BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS", "BUILDROOT"):
            (top / name).mkdir()
        stage = top / "stage"
        _stage_payload(stage, package, architecture)
        spec = top / "SPECS" / "rabbitdlp.spec"
        spec.write_text(
            "\n".join(
                [
                    "Name: rabbitdlp",
                    f"Version: {version}",
                    "Release: 1",
                    "Summary: RabbitDLP endpoint DLP payload for MDM silent install",
                    "License: MIT",
                    f"BuildArch: {rpm_arch}",
                    "Requires: python3",
                    "%description",
                    "Unsigned RPM. Silent install reads the enrollment token from a file or the environment.",
                    "%install",
                    f"mkdir -p %{{buildroot}}",
                    f"cp -a {stage}/. %{{buildroot}}/",
                    "%files",
                    "/opt/b89/rabbitdlp-mdm",
                    "/usr/share/rabbitdlp",
                    "/usr/bin/rabbitdlp-silent-install",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        subprocess.run(
            [rpmbuild, "-bb", "--define", f"_topdir {top}", str(spec)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        produced = list((top / "RPMS").rglob("*.rpm"))
        if len(produced) != 1:
            raise SystemExit("rpmbuild did not produce exactly one RPM")
        target = output_dir / produced[0].name
        shutil.copyfile(produced[0], target)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build RabbitDLP .deb and .rpm packages")
    parser.add_argument("--package", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--architecture", choices=("x64", "arm64"), default="x64")
    parser.add_argument("--version", default=contract.PRODUCT_VERSION)
    parser.add_argument("--format", choices=("deb", "rpm", "both"), default="both")
    args = parser.parse_args(argv)
    package = Path(args.package)
    output = Path(args.output)
    try:
        if args.format in ("deb", "both"):
            print(build_deb(package, output, args.architecture, args.version))
        if args.format in ("rpm", "both"):
            print(build_rpm(package, output, args.architecture, args.version))
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        print(f"native package build failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
