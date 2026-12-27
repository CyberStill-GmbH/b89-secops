#!/usr/bin/env python3
"""Lee la clave de inscripción MDM sin escribirla en registros ni en la línea de órdenes.

El MDM deja la clave en un archivo o en el entorno. Este módulo la copia a un
archivo temporal de un solo uso y borra el rastro en memoria. Nunca imprime el
valor de la clave.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

# Nombres que el MDM (Intune, GPO, Jamf u otro) puede inyectar.
ENV_TOKEN = "RABBITDLP_ENROLLMENT_TOKEN"
ENV_TOKEN_FILE = "RABBITDLP_ENROLLMENT_TOKEN_FILE"

# Rutas habituales donde un perfil o un script de MDM deja el archivo.
DEFAULT_TOKEN_FILES = (
    Path("/etc/rabbitdlp/enrollment.token"),
    Path("/var/lib/rabbitdlp/enrollment.token"),
    Path("/Library/Application Support/RabbitDLP/enrollment.token"),
)


class TokenError(Exception):
    """No hay una clave usable. El mensaje no incluye el secreto."""


def redact(text: str, token: str | None) -> str:
    """Sustituye la clave si un mensaje de error la arrastrara por accidente."""
    if not token:
        return text
    return text.replace(token, "[redacted]")


def _read_token_file(path: Path) -> str:
    if not path.is_file():
        raise TokenError("enrollment token file is missing")
    try:
        mode = path.stat().st_mode
    except OSError as exc:
        raise TokenError("enrollment token file cannot be read") from exc
    if os.name == "posix" and (mode & (stat.S_IRWXG | stat.S_IRWXO)):
        raise TokenError("enrollment token file must not be group- or world-readable")
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise TokenError("enrollment token file cannot be read") from exc
    if not value:
        raise TokenError("enrollment token file is empty")
    return value


def resolve_token(
    *,
    token_file: str | None = None,
    environ: dict[str, str] | None = None,
    default_files: tuple[Path, ...] | None = None,
) -> tuple[str, str]:
    """Devuelve (clave, origen). El origen es 'file' o 'environment', nunca la clave."""
    env = environ if environ is not None else os.environ
    candidates: list[Path] = []
    if token_file:
        candidates.append(Path(token_file))
    env_file = (env.get(ENV_TOKEN_FILE) or "").strip()
    if env_file:
        candidates.append(Path(env_file))
    for path in default_files if default_files is not None else DEFAULT_TOKEN_FILES:
        candidates.append(path)

    seen: set[Path] = set()
    for path in candidates:
        resolved = path
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_file():
            return _read_token_file(resolved), "file"

    env_token = (env.get(ENV_TOKEN) or "").strip()
    if env_token:
        return env_token, "environment"

    raise TokenError(
        "no enrollment token: supply a token file from the MDM secret store "
        f"or set {ENV_TOKEN_FILE} / {ENV_TOKEN}"
    )


def write_one_shot_token_file(token: str, directory: Path | None = None) -> Path:
    """Escribe la clave en un archivo 0600 para el instalador existente."""
    fd, name = tempfile.mkstemp(prefix="rabbitdlp-enroll-", suffix=".token", dir=directory)
    path = Path(name)
    try:
        os.write(fd, (token + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    return path


def consume_environment_token(environ: dict[str, str] | None = None) -> None:
    """Quita la clave del entorno del proceso actual tras copiarla al archivo."""
    env = environ if environ is not None else os.environ
    env.pop(ENV_TOKEN, None)
