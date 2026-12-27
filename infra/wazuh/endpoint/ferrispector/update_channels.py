"""Canales de actualización RabbitDLP: anillos stable/beta, porcentaje y rollback.

El plano de control (b89-secops) decide qué paquete ofrece GET /api/dlp/agent/update.
Este módulo es la implementación de referencia de esa decisión. El endpoint solo
declara su anillo y aplica el catálogo, incluido un rollback a la versión anterior
aceptada. No afirma un despliegue de 200 equipos.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping

SCHEMA = "b89.rabbitdlp.update-channels/1"
RINGS = ("stable", "beta")
DEFAULT_RING = "stable"
VERSION = re.compile(r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_HEARTBEAT_RATE_MIN = 0.90
DEFAULT_ACK_RATE_MIN = 0.90


def parse_version(value: Any) -> tuple[int, int, int] | None:
    if isinstance(value, str) and VERSION.fullmatch(value):
        major, minor, patch = value.split(".")
        return int(major), int(minor), int(patch)
    return None


def select_ring(config: Mapping[str, Any] | None) -> str:
    """Anillo del endpoint. Un valor ausente o desconocido queda en stable."""
    if not config:
        return DEFAULT_RING
    value = str(config.get("update_ring") or DEFAULT_RING).strip().lower()
    return value if value in RINGS else DEFAULT_RING


def rollout_bucket(endpoint_id: str, version: str, ring: str) -> int:
    """Cubo 0-99 estable para un endpoint, versión y anillo."""
    material = f"{ring}:{version}:{endpoint_id}".encode("utf-8")
    digest = hashlib.sha256(material).hexdigest()
    return int(digest[:8], 16) % 100


def in_rollout(endpoint_id: str, version: str, ring: str, percent: int) -> bool:
    if percent <= 0:
        return False
    if percent >= 100:
        return True
    if not endpoint_id:
        return False
    return rollout_bucket(endpoint_id, version, ring) < percent


def _package(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    version = raw.get("version")
    digest = raw.get("sha256")
    if not parse_version(version) or not isinstance(digest, str) or not SHA256.fullmatch(digest):
        return None
    if raw.get("accepted") is False:
        return None
    channel = str(raw.get("channel") or raw.get("ring") or DEFAULT_RING).strip().lower()
    if channel not in RINGS:
        return None
    return {
        "version": version,
        "sha256": digest,
        "accepted": True,
        "channel": channel,
    }


def _percent(value: Any) -> int:
    try:
        percent = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, min(100, percent))


def _rate(successes: Any, total: Any) -> float | None:
    try:
        ok = int(successes)
        count = int(total)
    except (TypeError, ValueError):
        return None
    if count <= 0 or ok < 0 or ok > count:
        return None
    return ok / count


def health_rates(observation: Mapping[str, Any] | None) -> dict[str, float | None]:
    observation = observation or {}
    return {
        "heartbeatRate": _rate(observation.get("heartbeatOk"), observation.get("heartbeatTotal")),
        "ackRate": _rate(observation.get("ackOk"), observation.get("ackTotal")),
    }


def should_rollback(
    observation: Mapping[str, Any] | None,
    heartbeat_rate_min: float = DEFAULT_HEARTBEAT_RATE_MIN,
    ack_rate_min: float = DEFAULT_ACK_RATE_MIN,
) -> bool:
    """True si el latido o el acuse cae por debajo del umbral configurado."""
    rates = health_rates(observation)
    heartbeat = rates["heartbeatRate"]
    ack = rates["ackRate"]
    if heartbeat is not None and heartbeat < float(heartbeat_rate_min):
        return True
    if ack is not None and ack < float(ack_rate_min):
        return True
    return False


def _ring_state(catalog: Mapping[str, Any], ring: str) -> dict[str, Any]:
    rings = catalog.get("rings") if isinstance(catalog, Mapping) else None
    raw = rings.get(ring) if isinstance(rings, Mapping) else None
    state = dict(raw) if isinstance(raw, Mapping) else {}
    health = state.get("health") if isinstance(state.get("health"), Mapping) else {}
    return {
        "current": _package(state.get("current")),
        "previous": _package(state.get("previous")),
        "rolloutPercent": _percent(state.get("rolloutPercent", 100)),
        "rolledBack": bool(state.get("rolledBack")),
        "heartbeatRateMin": float(health.get("heartbeatRateMin", DEFAULT_HEARTBEAT_RATE_MIN)),
        "ackRateMin": float(health.get("ackRateMin", DEFAULT_ACK_RATE_MIN)),
    }


def apply_health(catalog: Mapping[str, Any], ring: str, observation: Mapping[str, Any] | None) -> dict[str, Any]:
    """Copia el catálogo y marca rollback si la salud del anillo cruza el umbral."""
    ring = ring if ring in RINGS else DEFAULT_RING
    updated = {
        "schema": catalog.get("schema", SCHEMA) if isinstance(catalog, Mapping) else SCHEMA,
        "rings": dict(catalog.get("rings") or {}) if isinstance(catalog, Mapping) else {},
    }
    state = _ring_state(updated, ring)
    current = dict((updated["rings"].get(ring) or {}))
    if should_rollback(observation, state["heartbeatRateMin"], state["ackRateMin"]):
        # Solo se revierte si hay un paquete anterior todavía aceptado.
        if state["previous"] is not None:
            current["rolledBack"] = True
            current["rolloutPercent"] = 0
    updated["rings"][ring] = current
    return updated


def _offer(package: Mapping[str, Any] | None, *, rollback: bool) -> dict[str, Any] | None:
    if package is None:
        return None
    offered = {
        "version": package["version"],
        "sha256": package["sha256"],
        "channel": package["channel"],
        "accepted": True,
    }
    if rollback:
        offered["rollback"] = True
    return offered


def select_release(
    catalog: Mapping[str, Any],
    *,
    endpoint_id: str,
    ring: str,
    installed_version: str | None = None,
) -> dict[str, Any] | None:
    """Paquete que el catálogo debe ofrecer a este endpoint, o None si no hay cambio."""
    ring = ring if ring in RINGS else DEFAULT_RING
    state = _ring_state(catalog, ring)
    # Un anillo beta sin paquete propio hereda el stable ya desplegado.
    if ring == "beta" and state["current"] is None and not state["rolledBack"]:
        state = _ring_state(catalog, "stable")
        ring = "stable"

    previous = state["previous"]
    current = state["current"]
    installed = parse_version(installed_version) if installed_version else None

    if state["rolledBack"]:
        offered = _offer(previous, rollback=True)
    elif current is None:
        offered = None
    elif in_rollout(endpoint_id, current["version"], ring, state["rolloutPercent"]):
        offered = _offer(current, rollback=False)
    else:
        offered = _offer(previous, rollback=False)

    if offered is None:
        return None
    offered_version = parse_version(offered["version"])
    if installed and offered_version == installed:
        return None
    if installed and offered_version and offered_version < installed and not offered.get("rollback"):
        return None
    return offered


def catalog_payload(
    catalog: Mapping[str, Any],
    *,
    endpoint_id: str,
    ring: str,
    installed_version: str | None = None,
) -> dict[str, Any]:
    return {"release": select_release(
        catalog,
        endpoint_id=endpoint_id,
        ring=ring,
        installed_version=installed_version,
    )}


def endpoint_may_install(installed_version: str, release: Mapping[str, Any] | None) -> bool:
    """El actualizador instala una versión más nueva, o una anterior marcada rollback."""
    if not isinstance(release, Mapping):
        return False
    offered = parse_version(release.get("version"))
    current = parse_version(installed_version)
    digest = release.get("sha256")
    if not offered or not current or not isinstance(digest, str) or not SHA256.fullmatch(digest):
        return False
    if offered > current:
        return True
    return bool(release.get("rollback")) and offered < current
