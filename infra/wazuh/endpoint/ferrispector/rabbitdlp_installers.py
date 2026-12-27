"""Graphical installers for RabbitDLP, built from a package ZIP that already passed the contract.

One installer per platform, so nobody has to extract a ZIP or type a command:

* Windows: ``RabbitDLP-Setup-windows.exe``, one Inno Setup wizard for x64 and ARM64 that extracts
  only the native payload (docs/33), plus ``RabbitDLP-Setup-windows-<arch>.exe`` per architecture
  (``rabbitdlp-setup.iss`` compiled with ``ISCC`` around the verified ZIPs). Needs ``RABBITDLP_ISCC``: the command (the path
  of ISCC.exe, or ``wine <ISCC.exe>``), plus ``RABBITDLP_ISCC_PATHS=wine`` so file paths are
  passed as ``Z:\\...``. The API image compiles it this way in its own stage.
* macOS: ``RabbitDLP-Setup-macos-<arch>.pkg``, a product archive the macOS Installer opens with
  welcome, read-me, licence and summary pages. It is payload-free: the endpoint package travels in
  the Scripts archive and ``postinstall`` asks for folders, console URL and key with native dialogs.
* Linux: ``RabbitDLP-Setup-linux-<arch>.run``, a self-extracting shell installer that checks its
  own payload SHA-256 and opens a zenity/kdialog wizard (whiptail or text in a terminal).

Everything here is pure Python and deterministic (fixed timestamps, owners and modes), so the
same ZIP always yields the same ``.run`` and ``.pkg`` bytes.
"""

from __future__ import annotations

import gzip
import hashlib
import html
import io
import os
import pathlib
import shlex
import struct
import subprocess
import tarfile
import tempfile
import zipfile
import zlib
from typing import Iterable
from xml.sax.saxutils import escape

ROOT = pathlib.Path(__file__).resolve().parent
UNIX_DIR = ROOT / "installers" / "unix"
MACOS_DIR = ROOT / "installers" / "macos"
FIXED_MTIME = 315532800  # 1980-01-01T00:00:00Z, same epoch as the ZIP entries.
PKG_IDENTIFIER = "io.b89.rabbitdlp.setup"
EXECUTABLE_NAMES = {"bin/yr", "linux_prewrite.py", "install-unix-endpoint.sh", "rabbitdlp-setup-wizard.sh", "rabbitdlp-setup-root.sh", "postinstall",
                    "diagnose-unix-endpoint.py"}

INSTALLER_KIND = {"windows": "exe", "macos": "pkg", "linux": "run"}
INSTALLER_MEDIA_TYPE = {
    "exe": "application/vnd.microsoft.portable-executable",
    "pkg": "application/octet-stream",
    "run": "application/x-sh",
}


WINDOWS_BOOTSTRAPPER_FILE = "RabbitDLP-Setup-windows.exe"
# Single installer per operating system (docs/33): every supported architecture inside, the
# native payload chosen on the endpoint.
BOOTSTRAPPER_FILES = {"windows": WINDOWS_BOOTSTRAPPER_FILE, "macos": "RabbitDLP-Setup-macos.pkg",
                      "linux": "RabbitDLP-Setup-linux.run"}


def pe_has_authenticode(data: bytes) -> bool:
    """True when a PE image carries a certificate table (IMAGE_DIRECTORY_ENTRY_SECURITY), i.e. an
    Authenticode signature was embedded. Structural check only: the chain is verified on Windows
    (Get-AuthenticodeSignature) by the signing pipeline, never inferred here."""
    try:
        if data[:2] != b"MZ":
            return False
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return False
        optional = pe + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        directories = optional + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
        if directories < optional:
            return False
        address, size = struct.unpack_from("<II", data, directories + 4 * 8)
        return address > 0 and size > 8 and address + size <= len(data)
    except struct.error:
        return False


def installer_file_name(platform: str) -> str:
    """Stable download name per platform (the API route serves this file)."""
    os_name = platform.split("-", 1)[0]
    return f"RabbitDLP-Setup-{platform}.{INSTALLER_KIND[os_name]}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def zip_entries(zip_path: pathlib.Path) -> list[tuple[str, bytes]]:
    with zipfile.ZipFile(zip_path) as archive:
        entries = []
        for item in sorted(archive.infolist(), key=lambda entry: entry.filename):
            if item.is_dir():
                continue
            name = item.filename
            if name.startswith("/") or ".." in pathlib.PurePosixPath(name).parts:
                raise RuntimeError(f"Unsafe entry in package ZIP: {name}")
            entries.append((name, archive.read(item)))
        return entries


def _mode(name: str) -> int:
    """0755 for the engine and the scripts, also inside the ``rabbitdlp*/`` folders of the .pkg."""
    inner = name.split("/", 1)[1] if name.startswith("rabbitdlp") and "/" in name else name
    return 0o755 if inner in EXECUTABLE_NAMES else 0o644


def _directories(names: Iterable[str]) -> list[str]:
    found: set[str] = set()
    for name in names:
        parent = pathlib.PurePosixPath(name).parent
        while str(parent) not in (".", ""):
            found.add(str(parent))
            parent = parent.parent
    return sorted(found)


# --------------------------------------------------------------------------------------- Linux

RUN_STUB = """#!/bin/sh
# RabbitDLP {version} - instalador para Linux {architecture}.
# Abrelo con doble clic ("Ejecutar") o desde una terminal: sh ./{file_name}
# Comprueba su propio contenido (SHA-256) antes de abrir el asistente de instalacion.
set -eu
OFFSET={offset:d}
SIZE={size:d}
EXPECTED={digest}
ARCH={architecture}

message() {{
  if [ -n "${{DISPLAY:-}}${{WAYLAND_DISPLAY:-}}" ] && command -v zenity >/dev/null 2>&1; then
    zenity --error --title="Instalacion de RabbitDLP" --width=480 --text="$1" 2>/dev/null || true
  elif [ -n "${{DISPLAY:-}}${{WAYLAND_DISPLAY:-}}" ] && command -v kdialog >/dev/null 2>&1; then
    kdialog --title "Instalacion de RabbitDLP" --error "$1" 2>/dev/null || true
  fi
  echo "RabbitDLP: $1" >&2
  exit 1
}}

[ "$(uname -s)" = Linux ] || message "Este instalador es para Linux."
case "$(uname -m)" in
  x86_64|amd64) HOST=x64 ;;
  aarch64|arm64) HOST=arm64 ;;
  *) HOST="$(uname -m)" ;;
esac
[ "$HOST" = "$ARCH" ] || message "Este instalador es para Linux $ARCH y este equipo es $HOST. Descarga el instalador de tu arquitectura en la consola B89."

case "$0" in /*) SELF="$0" ;; *) SELF="$(pwd)/$0" ;; esac
WORK="$(mktemp -d "${{TMPDIR:-/tmp}}/rabbitdlp-setup.XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
tail -c +"$((OFFSET + 1))" "$SELF" | head -c "$SIZE" > "$WORK/payload.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$WORK/payload.tar.gz" | cut -d ' ' -f 1)"
else
  ACTUAL="$(shasum -a 256 "$WORK/payload.tar.gz" | cut -d ' ' -f 1)"
fi
[ "$ACTUAL" = "$EXPECTED" ] || message "El instalador esta danado o fue modificado. Descargalo de nuevo desde la consola B89."
mkdir "$WORK/rabbitdlp"
tar -xzf "$WORK/payload.tar.gz" -C "$WORK/rabbitdlp"
rm -f "$WORK/payload.tar.gz"
chmod 0755 "$WORK" "$WORK/rabbitdlp"
status=0
# El nombre del archivo puede llevar la autorizacion de un solo uso de la descarga de un clic
# (RabbitDLP-Setup_<servidor>_<autorizacion>.run); el asistente lo interpreta.
# La consola tambien graba la autorizacion al final del archivo (RABBITDLP-PROVISION=<nombre>),
# asi un instalador renombrado sigue conectandose solo. El paquete se lee por OFFSET y SIZE.
TAG_NAME="$(tail -c 1024 "$SELF" | tr '\\000' '\\n' | grep -a '^RABBITDLP-PROVISION=' | tail -n 1 | cut -d= -f2-)"
[ -n "$TAG_NAME" ] || TAG_NAME="$(basename "$SELF")"
RABBITDLP_INSTALLER_NAME="$TAG_NAME" sh "$WORK/rabbitdlp/rabbitdlp-setup-wizard.sh" "$@" || status=$?
exit "$status"
"""


def _tar_gz(entries: list[tuple[str, bytes]]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for directory in _directories(name for name, _ in entries):
            info = tarfile.TarInfo(directory)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.mtime = FIXED_MTIME
            info.uname = info.gname = "root"
            archive.addfile(info)
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = _mode(name)
            info.mtime = FIXED_MTIME
            info.uname = info.gname = "root"
            archive.addfile(info, io.BytesIO(data))
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", mtime=0, compresslevel=9, filename="") as stream:
        stream.write(raw.getvalue())
    return compressed.getvalue()


UNIVERSAL_RUN_STUB = """#!/bin/sh
# RabbitDLP {version} - instalador unico para Linux (x64 y ARM64).
# Abrelo con doble clic ("Ejecutar") o desde una terminal: sh ./{file_name}
# Elige el contenido de la arquitectura de este equipo y comprueba su SHA-256 antes de abrir el
# asistente de instalacion.
set -eu
X64_OFFSET={x64_offset:d}
X64_SIZE={x64_size:d}
X64_SHA256={x64_digest}
ARM64_OFFSET={arm64_offset:d}
ARM64_SIZE={arm64_size:d}
ARM64_SHA256={arm64_digest}

message() {{
  if [ -n "${{DISPLAY:-}}${{WAYLAND_DISPLAY:-}}" ] && command -v zenity >/dev/null 2>&1; then
    zenity --error --title="Instalacion de RabbitDLP" --width=480 --text="$1" 2>/dev/null || true
  elif [ -n "${{DISPLAY:-}}${{WAYLAND_DISPLAY:-}}" ] && command -v kdialog >/dev/null 2>&1; then
    kdialog --title "Instalacion de RabbitDLP" --error "$1" 2>/dev/null || true
  fi
  echo "RabbitDLP: $1" >&2
  exit 1
}}

[ "$(uname -s)" = Linux ] || message "Este instalador es para Linux."
case "$(uname -m)" in
  x86_64|amd64) OFFSET=$X64_OFFSET; SIZE=$X64_SIZE; EXPECTED=$X64_SHA256 ;;
  aarch64|arm64) OFFSET=$ARM64_OFFSET; SIZE=$ARM64_SIZE; EXPECTED=$ARM64_SHA256 ;;
  *) message "RabbitDLP admite Linux x64 y ARM64; este equipo es $(uname -m)." ;;
esac

case "$0" in /*) SELF="$0" ;; *) SELF="$(pwd)/$0" ;; esac
WORK="$(mktemp -d "${{TMPDIR:-/tmp}}/rabbitdlp-setup.XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
tail -c +"$((OFFSET + 1))" "$SELF" | head -c "$SIZE" > "$WORK/payload.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$WORK/payload.tar.gz" | cut -d ' ' -f 1)"
else
  ACTUAL="$(shasum -a 256 "$WORK/payload.tar.gz" | cut -d ' ' -f 1)"
fi
[ "$ACTUAL" = "$EXPECTED" ] || message "El instalador esta danado o fue modificado. Descargalo de nuevo desde la consola B89."
mkdir "$WORK/rabbitdlp"
tar -xzf "$WORK/payload.tar.gz" -C "$WORK/rabbitdlp"
rm -f "$WORK/payload.tar.gz"
chmod 0755 "$WORK" "$WORK/rabbitdlp"
status=0
# El nombre del archivo puede llevar la autorizacion de un solo uso de la descarga de un clic
# (RabbitDLP-Setup_<servidor>_<autorizacion>.run); el asistente lo interpreta.
# La consola tambien graba la autorizacion al final del archivo (RABBITDLP-PROVISION=<nombre>),
# asi un instalador renombrado sigue conectandose solo. El paquete se lee por OFFSET y SIZE.
TAG_NAME="$(tail -c 1024 "$SELF" | tr '\\000' '\\n' | grep -a '^RABBITDLP-PROVISION=' | tail -n 1 | cut -d= -f2-)"
[ -n "$TAG_NAME" ] || TAG_NAME="$(basename "$SELF")"
RABBITDLP_INSTALLER_NAME="$TAG_NAME" sh "$WORK/rabbitdlp/rabbitdlp-setup-wizard.sh" "$@" || status=$?
exit "$status"
"""


def _linux_payload(zip_path: pathlib.Path) -> bytes:
    entries = zip_entries(zip_path)
    for script in ("rabbitdlp-setup-wizard.sh", "rabbitdlp-setup-root.sh"):
        entries.append((script, (UNIX_DIR / script).read_bytes()))
    mark = ROOT / "branding" / "rabbitdlp-mark.png"
    if mark.is_file():
        entries.append(("rabbitdlp-mark.png", mark.read_bytes()))
    return _tar_gz(sorted(entries))


def build_linux_universal_run(payloads: dict[str, pathlib.Path], output: pathlib.Path, *, version: str) -> None:
    """One self-extracting installer with the x64 and ARM64 payloads; the stub picks the native one."""
    if set(payloads) != {"x64", "arm64"}:
        raise ValueError("The Linux installer needs the x64 and ARM64 payloads.")
    x64 = _linux_payload(payloads["x64"])
    arm64 = _linux_payload(payloads["arm64"])
    offset = 0
    while True:  # The stub states its own length; converges in two or three passes.
        stub = UNIVERSAL_RUN_STUB.format(
            version=version, file_name=output.name, x64_offset=offset, x64_size=len(x64), x64_digest=sha256(x64),
            arm64_offset=offset + len(x64), arm64_size=len(arm64), arm64_digest=sha256(arm64))
        if len(stub.encode("ascii")) == offset:
            break
        offset = len(stub.encode("ascii"))
    output.write_bytes(stub.encode("ascii") + x64 + arm64)
    output.chmod(0o755)


def build_linux_run(zip_path: pathlib.Path, output: pathlib.Path, *, platform: str, version: str) -> None:
    architecture = platform.split("-", 1)[1]
    entries = zip_entries(zip_path)
    for script in ("rabbitdlp-setup-wizard.sh", "rabbitdlp-setup-root.sh"):
        entries.append((script, (UNIX_DIR / script).read_bytes()))
    payload = _tar_gz(sorted(entries))
    offset = 0
    while True:  # The stub states its own length; converges in two or three passes.
        stub = RUN_STUB.format(version=version, architecture=architecture, file_name=output.name,
                               offset=offset, size=len(payload), digest=sha256(payload))
        if len(stub.encode("ascii")) == offset:
            break
        offset = len(stub.encode("ascii"))
    output.write_bytes(stub.encode("ascii") + payload)
    output.chmod(0o755)


# --------------------------------------------------------------------------------------- macOS

def _cpio_odc(entries: list[tuple[str, bytes]]) -> bytes:
    """POSIX.1 portable (odc) cpio, the format pkgbuild uses for Scripts and Payload."""
    out = io.BytesIO()
    inode = 1

    def header(name: str, mode: int, size: int, nlink: int) -> bytes:
        nonlocal inode
        encoded = name.encode("utf-8") + b"\0"
        fields = (b"070707" + b"%06o" % 0 + b"%06o" % inode + b"%06o" % mode + b"%06o" % 0 + b"%06o" % 0
                  + b"%06o" % nlink + b"%06o" % 0 + b"%011o" % FIXED_MTIME + b"%06o" % len(encoded)
                  + b"%011o" % size)
        inode += 1
        return fields + encoded

    out.write(header(".", 0o040755, 0, 2))
    for directory in _directories(name for name, _ in entries):
        out.write(header("./" + directory, 0o040755, 0, 2))
    for name, data in entries:
        out.write(header("./" + name, 0o100000 | _mode(name), len(data), 1))
        out.write(data)
    inode = 0
    out.write(header("TRAILER!!!", 0, 0, 1))
    return out.getvalue()


def _gzip(data: bytes) -> bytes:
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", mtime=0, compresslevel=9, filename="") as stream:
        stream.write(data)
    return compressed.getvalue()


class _XarFile:
    def __init__(self, name: str, data: bytes | None = None, children: list["_XarFile"] | None = None):
        self.name = name
        self.data = data
        self.children = children or []


def _xar(root: list[_XarFile]) -> bytes:
    """Unsigned xar archive (SHA-1 TOC checksum), the container of flat macOS packages."""
    heap = io.BytesIO()
    heap.write(b"\0" * 20)  # TOC checksum, filled in below.
    next_id = 1

    def render(item: _XarFile, depth: int) -> str:
        nonlocal next_id
        file_id = next_id
        next_id += 1
        pad = "  " * depth
        parts = [f'{pad}<file id="{file_id}">', f"{pad}  <name>{escape(item.name)}</name>"]
        if item.data is None:
            parts += [f"{pad}  <type>directory</type>", f"{pad}  <mode>0755</mode>"]
        else:
            offset = heap.tell()
            heap.write(item.data)
            digest = hashlib.sha1(item.data).hexdigest()
            parts += [
                f"{pad}  <type>file</type>", f"{pad}  <mode>0644</mode>",
                f"{pad}  <data>",
                f"{pad}    <length>{len(item.data)}</length>",
                f"{pad}    <offset>{offset}</offset>",
                f"{pad}    <size>{len(item.data)}</size>",
                f'{pad}    <encoding style="application/octet-stream"/>',
                f'{pad}    <extracted-checksum style="sha1">{digest}</extracted-checksum>',
                f'{pad}    <archived-checksum style="sha1">{digest}</archived-checksum>',
                f"{pad}  </data>",
            ]
        parts += [f"{pad}  <uid>0</uid>", f"{pad}  <gid>0</gid>", f"{pad}  <user>root</user>", f"{pad}  <group>wheel</group>"]
        for child in item.children:
            parts.append(render(child, depth + 1))
        parts.append(f"{pad}</file>")
        return "\n".join(parts)

    files = "\n".join(render(item, 2) for item in root)
    toc = ('<?xml version="1.0" encoding="UTF-8"?>\n<xar>\n <toc>\n'
           '  <checksum style="sha1">\n   <offset>0</offset>\n   <size>20</size>\n  </checksum>\n'
           '  <creation-time>1980-01-01T00:00:00</creation-time>\n'
           f"{files}\n </toc>\n</xar>\n").encode("utf-8")
    compressed_toc = zlib.compress(toc, 9)
    body = bytearray(heap.getvalue())
    body[0:20] = hashlib.sha1(compressed_toc).digest()
    header = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(compressed_toc), len(toc), 1)
    return header + compressed_toc + bytes(body)


def _html_page(title: str, paragraphs: list[str]) -> bytes:
    body = "".join(f"<p>{paragraph}</p>" for paragraph in paragraphs)
    return (f'<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
            '<style>body{font-family:-apple-system,Helvetica,sans-serif;font-size:13px;line-height:1.45}</style>'
            f"</head><body><h2>{html.escape(title)}</h2>{body}</body></html>").encode("utf-8")


def build_macos_pkg(zip_path: pathlib.Path, output: pathlib.Path, *, platform: str, version: str,
                    minimum_os: str = "12.0") -> None:
    architecture = platform.split("-", 1)[1]
    _build_macos_pkg({architecture: zip_path}, output, version=version, minimum_os=minimum_os)


def build_macos_universal_pkg(payloads: dict[str, pathlib.Path], output: pathlib.Path, *, version: str,
                              minimum_os: str = "12.0") -> None:
    """One .pkg for Apple Silicon and Intel: postinstall installs the native payload (docs/33)."""
    if set(payloads) != {"x64", "arm64"}:
        raise ValueError("The macOS installer needs the x64 and ARM64 payloads.")
    _build_macos_pkg(payloads, output, version=version, minimum_os=minimum_os)


def _build_macos_pkg(payloads: dict[str, pathlib.Path], output: pathlib.Path, *, version: str,
                     minimum_os: str) -> None:
    universal = len(payloads) > 1
    host_architecture = ",".join("arm64" if architecture == "arm64" else "x86_64"
                                 for architecture in sorted(payloads, reverse=True))
    entries: list[tuple[str, bytes]] = []
    for architecture, zip_path in sorted(payloads.items()):
        # Single-architecture packages keep the historical «rabbitdlp/» folder.
        folder = f"rabbitdlp-{architecture}" if universal else "rabbitdlp"
        entries += [(f"{folder}/{name}", data) for name, data in zip_entries(zip_path)]
        entries.append((f"{folder}/rabbitdlp-setup-root.sh", (UNIX_DIR / "rabbitdlp-setup-root.sh").read_bytes()))
    entries.append(("postinstall", (MACOS_DIR / "postinstall").read_bytes()))
    notices = next((data for name, data in entries if name.endswith("/THIRD-PARTY-NOTICES.txt")), b"")
    scripts = _gzip(_cpio_odc(sorted(entries)))
    package_info = (
        f'<?xml version="1.0" encoding="utf-8"?>\n'
        f'<pkg-info format-version="2" identifier="{PKG_IDENTIFIER}" version="{escape(version)}" '
        f'install-location="/" auth="root" postinstall-action="none">\n'
        f'    <scripts>\n        <postinstall file="./postinstall"/>\n    </scripts>\n'
        f"</pkg-info>\n").encode("utf-8")
    distribution = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<installer-gui-script minSpecVersion="2">\n'
        "    <title>RabbitDLP</title>\n"
        "    <organization>io.b89</organization>\n"
        '    <background file="background.png" mime-type="image/png" alignment="bottomleft" scaling="proportional"/>\n'
        '    <background-darkAqua file="background.png" mime-type="image/png" alignment="bottomleft" scaling="proportional"/>\n'
        '    <welcome file="welcome.html" mime-type="text/html"/>\n'
        '    <readme file="readme.html" mime-type="text/html"/>\n'
        '    <license file="license.txt" mime-type="text/plain"/>\n'
        '    <conclusion file="conclusion.html" mime-type="text/html"/>\n'
        f'    <options customize="never" require-scripts="true" rootVolumeOnly="true" hostArchitectures="{host_architecture}"/>\n'
        '    <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>\n'
        f'    <volume-check><allowed-os-versions><os-version min="{escape(minimum_os)}"/></allowed-os-versions></volume-check>\n'
        '    <choices-outline><line choice="default"><line choice="rabbitdlp"/></line></choices-outline>\n'
        '    <choice id="default"/>\n'
        '    <choice id="rabbitdlp" visible="false"><pkg-ref id="io.b89.rabbitdlp.setup"/></choice>\n'
        f'    <pkg-ref id="{PKG_IDENTIFIER}" version="{escape(version)}" onConclusion="none">#rabbitdlp.pkg</pkg-ref>\n'
        "</installer-gui-script>\n").encode("utf-8")
    welcome = _html_page(f"RabbitDLP {version}", [
        "Este asistente instala RabbitDLP, la protección de datos de B89 para endpoints.",
        "Antes de continuar necesitas el agente Wazuh de este Mac conectado y Python 3 "
        "(Command Line Tools de Xcode).",
        "Si descargaste el instalador con <b>Descargar RabbitDLP</b> en la consola B89, ya viene autorizado: "
        "solo se te pedirá un alias opcional. Si no, al final se te pedirá el alcance, la URL de la consola y "
        "una clave de inscripción de un solo uso.",
    ])
    readme = _html_page("Antes de instalar", [
        "RabbitDLP empieza en modo detección con la política base: revisa el disco de arranque sin sistema, "
        "aplicaciones, <code>~/Library</code>, cachés ni volúmenes externos (o solo las carpetas que apruebes), "
        "no envía el contenido de los archivos y envía sus hallazgos al agente Wazuh.",
        "Si RabbitDLP ya está instalado, este paquete lo <b>actualiza</b> y conserva el alcance, la inscripción, "
        "los eventos y la cuarentena; no pide clave.",
        "Para quitarlo: <code>sudo /opt/b89/ferrispector/uninstall.sh</code> y revoca el equipo en la consola.",
        "Registro de instalación: <code>/Library/Logs/B89/rabbitdlp-setup.log</code>.",
    ])
    conclusion = _html_page("RabbitDLP está listo", [
        "Comprueba el equipo en <b>DLP de endpoints</b> de la consola B89: debe aparecer conectado y con la "
        "política confirmada en menos de un minuto.",
    ])
    resources: list[_XarFile] = []
    background = ROOT / "branding" / "rabbitdlp-macos-background.png"
    for language in ("es.lproj", "en.lproj"):
        resources.append(_XarFile(language, children=[
            *([_XarFile("background.png", background.read_bytes())] if background.is_file() else []),
            _XarFile("conclusion.html", conclusion),
            _XarFile("license.txt", notices or b"RabbitDLP (c) B89."),
            _XarFile("readme.html", readme),
            _XarFile("welcome.html", welcome),
        ]))
    archive = _xar([
        _XarFile("Distribution", distribution),
        _XarFile("Resources", children=resources),
        _XarFile("rabbitdlp.pkg", children=[
            _XarFile("PackageInfo", package_info),
            _XarFile("Scripts", scripts),
        ]),
    ])
    output.write_bytes(archive)


# ------------------------------------------------------------------------------------- Windows

def wazuh_msi_defines(tool_path) -> list[str]:
    """MSI oficial de Wazuh incluido en el instalador de Windows (RABBITDLP_WAZUH_MSI), si existe."""
    configured = os.environ.get("RABBITDLP_WAZUH_MSI", "").strip()
    if not configured:
        return []
    msi = pathlib.Path(configured)
    if not msi.is_file():
        raise RuntimeError(f"RABBITDLP_WAZUH_MSI no existe: {msi}")
    return [f"/DWazuhMsiPath={tool_path(msi)}", f"/DWazuhMsiName={msi.name}"]


def iscc_command() -> list[str] | None:
    configured = os.environ.get("RABBITDLP_ISCC", "").strip()
    return shlex.split(configured) if configured else None


def build_windows_exe(zip_path: pathlib.Path, output: pathlib.Path, *, platform: str, version: str,
                      iscc: list[str], path_style: str = "native") -> None:
    """Compile rabbitdlp-setup.iss around the verified ZIP. ``path_style='wine'`` maps paths to Z:."""
    architecture = platform.split("-", 1)[1]

    def tool_path(path: pathlib.Path) -> str:
        if path_style == "wine":
            return "Z:" + str(path.resolve()).replace("/", "\\")
        return str(path.resolve())

    with tempfile.TemporaryDirectory(prefix="b89-rabbitdlp-iscc-") as temporary:
        work = pathlib.Path(temporary)
        payload = work / f"RabbitDLP-Windows-{architecture}-payload.zip"
        payload.write_bytes(zip_path.read_bytes())
        base_name = output.stem
        command = [
            *iscc,
            "/Q",
            f"/DAppVersion={version}",
            f"/DArchitecture={architecture}",
            f"/DPayloadPath={tool_path(payload)}",
            f"/DPayloadSha256={sha256(payload.read_bytes())}",
            *wazuh_msi_defines(tool_path),
            f"/DOutputDirectory={tool_path(work)}",
            f"/F{base_name}",
            tool_path(ROOT / "rabbitdlp-setup.iss"),
        ]
        subprocess.run(command, check=True, cwd=ROOT, timeout=900)
        produced = work / f"{base_name}.exe"
        if not produced.is_file():
            raise RuntimeError(f"ISCC did not produce {produced.name}")
        output.write_bytes(produced.read_bytes())


def build_windows_bootstrapper(payloads: dict[str, pathlib.Path], output: pathlib.Path, *, version: str,
                               iscc: list[str], path_style: str = "native") -> None:
    """One wizard for x64 and ARM64 (``RabbitDLP-Setup-windows.exe``) around both verified ZIPs."""
    if set(payloads) != {"x64", "arm64"}:
        raise ValueError("The Windows bootstrapper needs the x64 and ARM64 payloads.")

    def tool_path(path: pathlib.Path) -> str:
        if path_style == "wine":
            return "Z:" + str(path.resolve()).replace("/", "\\")
        return str(path.resolve())

    with tempfile.TemporaryDirectory(prefix="b89-rabbitdlp-iscc-") as temporary:
        work = pathlib.Path(temporary)
        defines = []
        for architecture, source in sorted(payloads.items()):
            payload = work / f"RabbitDLP-Windows-{architecture}-payload.zip"
            payload.write_bytes(source.read_bytes())
            label = "X64" if architecture == "x64" else "Arm64"
            defines += [f"/DPayload{label}Path={tool_path(payload)}",
                        f"/DPayload{label}Sha256={sha256(payload.read_bytes())}"]
        base_name = output.stem
        command = [*iscc, "/Q", f"/DAppVersion={version}", *defines, *wazuh_msi_defines(tool_path),
                   f"/DOutputDirectory={tool_path(work)}",
                   f"/F{base_name}", tool_path(ROOT / "rabbitdlp-setup.iss")]
        subprocess.run(command, check=True, cwd=ROOT, timeout=1800)
        produced = work / f"{base_name}.exe"
        if not produced.is_file():
            raise RuntimeError(f"ISCC did not produce {produced.name}")
        output.write_bytes(produced.read_bytes())


def build_installer(zip_path: pathlib.Path, output_dir: pathlib.Path, *, platform: str, version: str,
                    minimum_macos: str = "12.0") -> pathlib.Path | None:
    """Build the platform's installer next to the ZIP; ``None`` if it cannot be built here."""
    os_name = platform.split("-", 1)[0]
    target = output_dir / installer_file_name(platform)
    if os_name == "linux":
        build_linux_run(zip_path, target, platform=platform, version=version)
    elif os_name == "macos":
        build_macos_pkg(zip_path, target, platform=platform, version=version, minimum_os=minimum_macos)
    else:
        iscc = iscc_command()
        if not iscc:
            return None
        style = "wine" if os.environ.get("RABBITDLP_ISCC_PATHS", "").strip() == "wine" else "native"
        build_windows_exe(zip_path, target, platform=platform, version=version, iscc=iscc, path_style=style)
    return target
