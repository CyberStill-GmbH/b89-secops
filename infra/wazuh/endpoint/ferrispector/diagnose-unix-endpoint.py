#!/usr/bin/env python3
"""Diagnóstico de RabbitDLP en macOS y Linux, con ventana o en texto.

Solo lectura por defecto. Revisa el servicio, el proceso del agente, la configuración (sin mostrar la
credencial), las carpetas vigiladas, el motor y las reglas, el latido contra la consola, los últimos
eventos, el agente Wazuh y el registro de instalación.

  sudo python3 /opt/b89/ferrispector/diagnose-unix-endpoint.py            informe en la terminal
  sudo python3 /opt/b89/ferrispector/diagnose-unix-endpoint.py --repair   reinicia el servicio
  python3 /opt/b89/ferrispector/diagnose-unix-endpoint.py --gui           ventana (pide permisos)

Con --gui la recolección se hace como administrador (pkexec en Linux, el diálogo de permisos de
macOS) y la ventana se muestra como la persona que lo abrió: zenity o kdialog en Linux, diálogos
nativos en macOS y, sin escritorio, texto en la terminal.

El informe se guarda en /var/tmp/RabbitDLP-diagnostico.txt. Nunca incluye la credencial del equipo
ni rutas de archivos analizados.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

MACOS = sys.platform == "darwin"
DEST = Path("/opt/b89/ferrispector")
DATA = Path("/var/lib/b89/ferrispector")
CONFIG = DATA / "config.json"
EVENTS = DATA / "events.jsonl"
SETUP_LOG = Path("/Library/Logs/B89/rabbitdlp-setup.log" if MACOS else "/var/log/b89-rabbitdlp-setup.log")
OSSEC = Path("/Library/Ossec/etc/ossec.conf" if MACOS else "/var/ossec/etc/ossec.conf")
REPORT = Path("/var/tmp/RabbitDLP-diagnostico.txt")
LAUNCHD_LABEL = "io.b89.ferrispector"
LAUNCHD_PLIST = Path("/Library/LaunchDaemons/io.b89.ferrispector.plist")
SYSTEMD_UNIT = "b89-ferrispector.service"
CREDENTIAL = re.compile(r"^[A-Za-z0-9_-]{40,64}$")
STATUS_LABEL = {"ok": "Correcto", "warn": "Aviso", "fail": "Problema", "info": "Información"}
STATUS_MARK = {"ok": "✔", "warn": "▲", "fail": "✖", "info": "ℹ"}
ORDER = {"fail": 0, "warn": 1, "ok": 2, "info": 3}
TITLE = "Diagnóstico de RabbitDLP"


def check(area: str, status: str, summary: str, fix: str = "") -> dict:
    return {"area": area, "status": status, "summary": summary, "fix": fix}


def run(command: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        return result.returncode, (result.stdout + result.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, str(error)


# ------------------------------------------------------------------------------ comprobaciones

def service_check() -> list[dict]:
    if MACOS:
        if not LAUNCHD_PLIST.is_file():
            return [check("Servicio", "fail", "No existe el servicio de RabbitDLP (LaunchDaemon).",
                          "Reinstala RabbitDLP con el instalador actual de la consola B89.")]
        code, out = run(["launchctl", "print", f"system/{LAUNCHD_LABEL}"])
        if code != 0:
            return [check("Servicio", "fail", "El servicio está instalado pero no cargado en launchd.",
                          "Pulsa «Reparar» (o usa --repair) para cargarlo y arrancarlo.")]
        state = re.search(r"^\s*state = (\S+)", out, re.M)
        last_exit = re.search(r"last exit code = (.+)", out)
        summary = f"Estado {state.group(1) if state else 'desconocido'}"
        if last_exit:
            summary += f" · última salida {last_exit.group(1).strip()}"
        status = "ok" if state and state.group(1) == "running" else "fail"
        return [check("Servicio", status, summary + ".",
                      "" if status == "ok" else "Pulsa «Reparar»; si vuelve a detenerse, revisa «Prueba de arranque».")]
    if not shutil.which("systemctl"):
        return [check("Servicio", "warn", "Este Linux no usa systemd; no se puede comprobar el servicio.",
                      "RabbitDLP necesita systemd para iniciarse con el equipo.")]
    _, enabled = run(["systemctl", "is-enabled", SYSTEMD_UNIT])
    _, active = run(["systemctl", "is-active", SYSTEMD_UNIT])
    if enabled in ("", "not-found") or "No such file" in enabled:
        return [check("Servicio", "fail", "No existe el servicio b89-ferrispector.",
                      "Reinstala RabbitDLP con el instalador actual de la consola B89.")]
    _, result = run(["systemctl", "show", SYSTEMD_UNIT, "-p", "Result", "-p", "NRestarts", "--value"])
    details = " · ".join(part for part in result.splitlines() if part)
    summary = f"Habilitado: {enabled} · activo: {active}" + (f" · resultado {details}" if details else "")
    problems = []
    if enabled != "enabled":
        problems.append("no arranca con el equipo")
    if active != "active":
        problems.append("no está en ejecución")
    if problems:
        return [check("Servicio", "fail", summary + ". El servicio " + ", ".join(problems) + ".",
                      "Pulsa «Reparar» (o usa --repair). Consulta: journalctl -u b89-ferrispector -n 50")]
    return [check("Servicio", "ok", summary + ".")]


def process_check() -> dict:
    code, out = run(["pgrep", "-f", "ferrispector.py run"])
    if code == 0 and out:
        return check("Agente en ejecución", "ok", f"En ejecución (PID {out.split()[0]}).")
    return check("Agente en ejecución", "fail", "El agente no está en ejecución en este momento.",
                 "Revisa «Prueba de arranque» y el servicio; luego pulsa «Reparar».")


def load_config() -> tuple[dict | None, dict]:
    if not CONFIG.is_file():
        return None, check("Configuración", "fail", "Falta la configuración del agente.",
                           "Revoca el equipo en DLP de endpoints y reinstala con una clave nueva.")
    try:
        config = json.loads(CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, check("Configuración", "fail", "La configuración no se puede leer.",
                           "Revoca el equipo y reinstala con una clave nueva.")
    has_credential = bool(CREDENTIAL.match(str(config.get("agent_credential") or "")))
    summary = (f"Versión {config.get('schema_version')} · consola {config.get('control_plane_url') or 'sin consola'}"
               f" · agente {config.get('agent_id') or '-'}")
    if config.get("control_plane_url") and not has_credential:
        return config, check("Configuración", "fail", summary + " · sin credencial.",
                             "Revoca el equipo y reinstala con una clave nueva.")
    if config.get("schema_version") != 2:
        return config, check("Configuración", "fail", summary + " · formato antiguo.",
                             "Reinstala con el instalador actual y una clave nueva.")
    return config, check("Configuración", "ok", summary + " · credencial presente.")


def roots_check(config: dict) -> dict:
    roots = [str(root) for root in config.get("watch_roots") or []]
    if not roots:
        return check("Carpetas vigiladas", "fail", "No hay carpetas aprobadas.", "Reinstala eligiendo al menos una carpeta.")
    missing = [root for root in roots if not Path(root).is_dir()]
    if missing:
        return check("Carpetas vigiladas", "warn", "No existen: " + "; ".join(missing) + ".",
                     "Crea la carpeta, monta el volumen o reinstala eligiendo carpetas que existan.")
    broad = [root for root in roots if root in ("/", "/Users", "/home", "/Volumes")]
    if broad:
        return check("Carpetas vigiladas", "warn", "; ".join(roots) + ". Vigilar un volumen completo hace muy lenta cada revisión.",
                     "Reinstala eligiendo solo las carpetas aprobadas (Documentos, una carpeta compartida…).")
    return check("Carpetas vigiladas", "ok", "; ".join(roots))


def engine_checks() -> list[dict]:
    results = []
    engine, rules, agent = DEST / "bin" / "yr", DEST / "policy" / "dlp-rules.yarc", DEST / "ferrispector.py"
    missing = [str(path) for path in (engine, rules, agent) if not path.is_file()]
    if missing:
        results.append(check("Motor y reglas", "fail", "Faltan archivos: " + "; ".join(missing),
                             "Reinstala RabbitDLP con el instalador actual."))
    else:
        code, out = run([str(engine), "--version"])
        if code == 0:
            results.append(check("Motor y reglas", "ok", f"{out.splitlines()[0] if out else 'YARA-X'} y reglas en {DEST}."))
        else:
            hint = "macOS bloqueó el motor (Gatekeeper)" if MACOS and "killed" in out.lower() else out[:200]
            results.append(check("Motor y reglas", "fail", f"El motor YARA-X no se ejecuta: {hint}",
                                 "Reinstala con el instalador actual; en macOS permite el motor en Privacidad y seguridad."))
    manifest = DEST / "manifest.json"
    version = None
    try:
        version = json.loads(manifest.read_text(encoding="utf-8")).get("productVersion")
    except (OSError, ValueError):
        pass
    if agent.is_file() and "/api/dlp/agent/heartbeat" not in agent.read_text(encoding="utf-8", errors="replace"):
        results.append(check("Versión del agente", "fail", f"Agente {version or 'antiguo'}: no envía latidos.",
                             "Descarga el instalador actual desde la consola: actualiza sin pedir una clave nueva."))
    elif version:
        results.append(check("Versión del agente", "ok", f"RabbitDLP {version}."))
    python = platform.python_version()
    if tuple(int(part) for part in python.split(".")[:2]) < (3, 9):
        results.append(check("Python", "fail", f"Python {python} es demasiado antiguo.", "Instala Python 3.9 o posterior."))
    else:
        results.append(check("Python", "ok", f"Python {python} ({sys.executable})."))
    return results


def startup_check(config: dict) -> dict:
    """Load the configuration and catalog as ``run`` does, without starting to watch."""
    problems = []
    for key in ("rules_path", "events_path", "fingerprints_path"):
        value = config.get(key)
        if not value:
            problems.append(f"falta {key}")
        elif key != "events_path" and not Path(value).is_file():
            problems.append(f"no existe {value}")
    catalog = config.get("fingerprints_path")
    if catalog and Path(catalog).is_file():
        for number, line in enumerate(Path(catalog).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            line = line.strip()
            if line and not line.startswith("#") and not re.fullmatch(r"[0-9a-fA-F]{64}", line):
                problems.append(f"huella inválida en la línea {number} del catálogo")
                break
    text_catalog = Path(catalog).with_name("fingerprints-text-v1.txt") if catalog else None
    if text_catalog and text_catalog.is_file():
        for number, line in enumerate(text_catalog.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            line = line.strip()
            if line and not line.startswith("#") and not re.fullmatch(r"text-v1:[0-9a-fA-F]{64}", line):
                problems.append(f"huella de texto inválida en la línea {number}")
                break
    events = config.get("events_path")
    if events and not os.access(Path(events).parent, os.W_OK):
        problems.append(f"no se puede escribir en {Path(events).parent}")
    if problems:
        return check("Prueba de arranque", "fail", "El agente se detendría al arrancar: " + "; ".join(problems) + ".",
                     "Reinstala con el instalador actual; si persiste, comparte este informe con el SOC.")
    return check("Prueba de arranque", "ok", "Configuración, reglas y catálogo válidos para arrancar.")


def heartbeat_check(config: dict) -> dict | None:
    url, credential = config.get("control_plane_url"), str(config.get("agent_credential") or "")
    if not url or not CREDENTIAL.match(credential):
        return None
    request = urllib.request.Request(
        str(url).rstrip("/") + "/api/dlp/agent/heartbeat", data=b"", method="POST",
        headers={"Authorization": "Bearer " + credential, "Accept": "application/json",
                 "User-Agent": "RabbitDLP-Agent/1.2 (%s; diagnostic)" % ("macOS" if MACOS else "Linux")})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return check("Conexión con la consola", "ok", f"Latido aceptado (HTTP {response.status}).")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return check("Conexión con la consola", "fail", "HTTP 404: el equipo fue revocado o la consola es anterior al latido.",
                         "Si fue revocado, reinstala con una clave nueva.")
        if error.code in (401, 403):
            return check("Conexión con la consola", "fail", f"HTTP {error.code}: la consola rechazó la credencial del equipo.",
                         "Revoca el equipo en DLP de endpoints y reinstala con una clave nueva.")
        return check("Conexión con la consola", "warn", f"La consola respondió HTTP {error.code}.",
                     "Vuelve a probar en unos minutos; si persiste, comparte el informe con el SOC.")
    except (urllib.error.URLError, OSError) as error:
        reason = getattr(error, "reason", error)
        return check("Conexión con la consola", "fail", f"Sin respuesta: {reason}",
                     "Revisa red, proxy, VPN o la inspección TLS hacia la URL de la consola.")


def events_check(config: dict | None) -> dict:
    path = Path(config.get("events_path")) if config and config.get("events_path") else EVENTS
    if not path.is_file():
        return check("Eventos", "info", "Aún no hay archivo de eventos (el agente no ha arrancado nunca).")
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-400:]
    except OSError as error:
        return check("Eventos", "warn", f"No se pudo leer el archivo de eventos: {error}")
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    errors: dict[str, int] = {}
    for event in events:
        kind = str(event.get("event_type", ""))
        if "error" in kind or "unavailable" in kind:
            key = f"{kind} {event.get('error_code') or ''}".strip()
            errors[key] = errors.get(key, 0) + 1
    last = events[-1] if events else None
    last_text = f"último {last.get('observed_at')} ({last.get('event_type')})" if last else "sin eventos"
    if errors:
        top = "; ".join(f"{count}× {name}" for name, count in sorted(errors.items(), key=lambda item: -item[1])[:4])
        return check("Eventos", "warn", f"{len(events)} eventos leídos, {last_text}. Errores: {top}",
                     "POLICY_UNAVAILABLE o HEARTBEAT_UNAVAILABLE indican problemas de red con la consola; "
                     "WATCH_ROOT_MISSING, una carpeta que no existe.")
    return check("Eventos", "ok", f"{len(events)} eventos leídos, {last_text}, sin errores.")


def wazuh_check() -> dict:
    if not OSSEC.is_file():
        return check("Agente Wazuh", "fail", "Wazuh no está instalado: los hallazgos no llegan al SIEM.",
                     "Instala y conecta el agente Wazuh y vuelve a ejecutar el instalador de RabbitDLP.")
    if MACOS:
        code, out = run(["/Library/Ossec/bin/wazuh-control", "status"])
        running = code == 0 and "wazuh-agentd is running" in out
    else:
        _, out = run(["systemctl", "is-active", "wazuh-agent"])
        running = out == "active"
    if not running:
        return check("Agente Wazuh", "fail", "El agente Wazuh no está en ejecución.",
                     "Inícialo: " + ("sudo /Library/Ossec/bin/wazuh-control start" if MACOS else "sudo systemctl start wazuh-agent"))
    try:
        linked = "B89:FERRISPECTOR:BEGIN" in OSSEC.read_text(encoding="utf-8", errors="replace")
    except OSError:
        linked = False
    if not linked:
        return check("Agente Wazuh", "fail", "Wazuh no lee los eventos de RabbitDLP (falta el bloque B89 en ossec.conf).",
                     "Ejecuta de nuevo el instalador de RabbitDLP.")
    return check("Agente Wazuh", "ok", "En ejecución y leyendo los eventos de RabbitDLP.")


def setup_log_check() -> dict:
    if not SETUP_LOG.is_file():
        return check("Última instalación", "info", "No hay registro del asistente de instalación.")
    try:
        lines = [line for line in SETUP_LOG.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()][-40:]
    except OSError:
        return check("Última instalación", "info", f"Registro en {SETUP_LOG} no legible.")
    start = max((index for index, line in enumerate(lines) if re.match(r"^\d{4}-\d\d-\d\dT.* RabbitDLP ", line)), default=0)
    last_run = lines[start:]
    failed = [line for line in last_run if line.startswith("rabbitdlp-exit:") and line != "rabbitdlp-exit:0"]
    errors = [line for line in last_run if re.search(r"(?i)error|falt|no se|failed", line)]
    if failed or errors:
        text = " ".join(errors[-2:] or failed)[:400]
        return check("Última instalación", "warn", f"{last_run[0] if last_run else ''}: {text}",
                     f"Si ya se resolvió, ignora este aviso. Registro completo: {SETUP_LOG}")
    return check("Última instalación", "ok", f"{last_run[0] if last_run else 'Sin errores'} sin errores registrados.")


def diagnose() -> list[dict]:
    results = service_check()
    results.append(process_check())
    config, config_result = load_config()
    results.append(config_result)
    if config:
        results.append(roots_check(config))
    results.extend(engine_checks())
    if config:
        results.append(startup_check(config))
        heartbeat = heartbeat_check(config)
        if heartbeat:
            results.append(heartbeat)
    results.append(events_check(config))
    results.append(wazuh_check())
    results.append(setup_log_check())
    config = None
    return sorted(results, key=lambda item: ORDER[item["status"]])


def report_lines(results: list[dict]) -> list[str]:
    system = f"macOS {platform.mac_ver()[0]}" if MACOS else f"Linux {platform.release()}"
    lines = [f"RabbitDLP · diagnóstico de {platform.node()} · {dt.datetime.now().astimezone():%Y-%m-%d %H:%M:%S %z}",
             f"{system} · {platform.machine()} · Python {platform.python_version()}", ""]
    for item in results:
        lines.append(f"[{STATUS_LABEL[item['status']].upper()}] {item['area']}: {item['summary']}")
        if item["fix"] and item["status"] in ("warn", "fail"):
            lines.append(f"         Cómo resolverlo: {item['fix']}")
    failed = sum(item["status"] == "fail" for item in results)
    warned = sum(item["status"] == "warn" for item in results)
    lines += ["", "Resultado: no se encontraron problemas." if failed + warned == 0
              else f"Resultado: {failed} problemas y {warned} avisos."]
    return lines


def save_report(lines: list[str], path: Path = REPORT) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        path.chmod(0o644)
    except OSError:
        pass
    return path


def repair() -> str:
    if MACOS:
        if not LAUNCHD_PLIST.is_file():
            raise RuntimeError("No hay servicio que reparar: reinstala RabbitDLP.")
        code, _ = run(["launchctl", "print", f"system/{LAUNCHD_LABEL}"])
        if code != 0:
            run(["launchctl", "bootstrap", "system", str(LAUNCHD_PLIST)])
        run(["launchctl", "enable", f"system/{LAUNCHD_LABEL}"])
        code, out = run(["launchctl", "kickstart", "-k", f"system/{LAUNCHD_LABEL}"])
    else:
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "reset-failed", SYSTEMD_UNIT])
        run(["systemctl", "enable", SYSTEMD_UNIT])
        code, out = run(["systemctl", "restart", SYSTEMD_UNIT])
    if code != 0:
        raise RuntimeError(f"No se pudo reiniciar el servicio: {out[:300]}")
    return "Servicio de RabbitDLP reiniciado."


def summary_line(results: list[dict]) -> tuple[str, str]:
    failed = sum(item["status"] == "fail" for item in results)
    warned = sum(item["status"] == "warn" for item in results)
    if failed:
        return "fail", (f"✖ {failed} {'problema impide' if failed == 1 else 'problemas impiden'} "
                        "que RabbitDLP proteja este equipo.")
    if warned:
        return "warn", f"▲ RabbitDLP funciona, con {warned} {'aviso' if warned == 1 else 'avisos'} que conviene revisar."
    return "ok", "✔ RabbitDLP funciona correctamente en este equipo."


# ------------------------------------------------------------------------------ ventana

def collect_elevated(script: Path) -> list[dict]:
    """Collect as root; the window itself stays with the signed-in user."""
    if os.geteuid() == 0:
        return diagnose()
    python = sys.executable or "/usr/bin/python3"
    if MACOS:
        command = f"{shlex.quote(python)} {shlex.quote(str(script))} --json"
        apple = f'do shell script {json.dumps(command)} with prompt "RabbitDLP necesita permisos de administrador para el diagnóstico." with administrator privileges'
        code, out = run(["osascript", "-e", apple], timeout=180)
    else:
        if not shutil.which("pkexec"):
            raise RuntimeError("Abre una terminal y ejecuta: sudo python3 " + str(script))
        code, out = run(["pkexec", python, str(script), "--json"], timeout=180)
    if code != 0:
        raise RuntimeError("Se canceló la autorización de administrador." if code in (1, 126, 127) or "-128" in out
                           else out[:300])
    start = out.find("[")
    return json.loads(out[start:])


def has_display() -> bool:
    return MACOS or bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def osascript(script: str) -> tuple[int, str]:
    return run(["osascript", "-e", script], timeout=3600)


def apple_text(text: str) -> str:
    return json.dumps(text)  # AppleScript string literals accept the same escapes for " and \.


def macos_window(results: list[dict], lines: list[str], script: Path) -> None:
    while True:
        _, headline = summary_line(results)
        body = [headline, ""]
        for item in results:
            body.append(f"{STATUS_MARK[item['status']]}  {item['area']}: {item['summary']}")
            if item["fix"] and item["status"] in ("warn", "fail"):
                body.append(f"      → {item['fix']}")
        text = "\n".join(body)
        icon = "stop" if results and results[0]["status"] == "fail" else "caution" if results and results[0]["status"] == "warn" else "note"
        code, out = osascript(
            f'display dialog {apple_text(text)} with title {apple_text(TITLE + " · " + platform.node())} '
            f'buttons {{"Guardar informe…", "Reparar y comprobar", "Cerrar"}} default button "Cerrar" with icon {icon}')
        if code != 0 or "Cerrar" in out:
            return
        if "Guardar" in out:
            code, path = osascript('POSIX path of (choose file name with prompt "Guardar el informe de RabbitDLP" '
                                   f'default name {apple_text("RabbitDLP-diagnostico-" + platform.node() + ".txt")} '
                                   'default location (path to desktop folder))')
            if code == 0 and path:
                save_report(lines, Path(path.strip()))
            continue
        if "Reparar" in out:
            python = sys.executable or "/usr/bin/python3"
            command = f"{shlex.quote(python)} {shlex.quote(str(script))} --repair-json"
            code, out = osascript(f'do shell script {json.dumps(command)} with prompt "RabbitDLP necesita permisos para reiniciar el servicio." with administrator privileges')
            if code == 0:
                start = out.find("[")
                results = json.loads(out[start:])
                lines = report_lines(results)
            else:
                osascript(f'display alert "No se pudo reparar" message {apple_text(out[:400])} as critical')


def linux_window(results: list[dict], lines: list[str], script: Path) -> None:
    zenity, kdialog = shutil.which("zenity"), shutil.which("kdialog")
    while True:
        _, headline = summary_line(results)
        if zenity:
            rows: list[str] = []
            for index, item in enumerate(results):
                rows += [str(index), f"{STATUS_MARK[item['status']]} {STATUS_LABEL[item['status']]}", item["area"], item["summary"]]
            code, out = run([zenity, "--list", f"--title={TITLE}", f"--text={headline}\nSelecciona una comprobación para ver cómo resolverla.",
                             "--width=980", "--height=560", "--column=#", "--column=Estado", "--column=Comprobación",
                             "--column=Resultado", "--hide-column=1", "--print-column=1",
                             "--ok-label=Ver detalle", "--cancel-label=Cerrar",
                             "--extra-button=Reparar y comprobar", "--extra-button=Guardar informe…", *rows], timeout=3600)
            choice = out.strip().splitlines()[-1] if out.strip() else ""
            if choice == "Guardar informe…":
                code, path = run([zenity, "--file-selection", "--save", "--confirm-overwrite", f"--title={TITLE}",
                                  f"--filename={Path.home() / ('RabbitDLP-diagnostico-' + platform.node() + '.txt')}"], timeout=3600)
                if code == 0 and path.strip():
                    save_report(lines, Path(path.strip()))
                    run([zenity, "--info", f"--title={TITLE}", "--no-markup", f"--text=Informe guardado en {path.strip()}"], timeout=3600)
                continue
            if choice == "Reparar y comprobar":
                code, out = run(["pkexec", sys.executable or "/usr/bin/python3", str(script), "--repair-json"], timeout=300)
                if code == 0:
                    results = json.loads(out[out.find("["):])
                    lines = report_lines(results)
                else:
                    run([zenity, "--error", f"--title={TITLE}", "--no-markup", f"--text=No se pudo reparar: {out[:300]}"], timeout=3600)
                continue
            if code != 0 or not choice.isdigit():
                return
            item = results[int(choice)]
            text = f"<b>{html.escape(item['area'])} · {STATUS_LABEL[item['status']]}</b>\n\n{html.escape(item['summary'])}"
            if item["fix"]:
                text += f"\n\n<b>Cómo resolverlo:</b> {html.escape(item['fix'])}"
            kind = {"fail": "--error", "warn": "--warning"}.get(item["status"], "--info")
            run([zenity, kind, f"--title={TITLE}", "--width=560", f"--text={text}"], timeout=3600)
        elif kdialog:
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as handle:
                handle.write("\n".join([headline, ""] + lines))
            code, out = run([kdialog, "--title", TITLE, "--textbox", handle.name, "980", "560"], timeout=3600)
            os.unlink(handle.name)
            code, _ = run([kdialog, "--title", TITLE, "--yesnocancel", headline + "\n\n¿Reparar el servicio y volver a comprobar?",
                           "--yes-label", "Reparar y comprobar", "--no-label", "Guardar informe", "--cancel-label", "Cerrar"], timeout=3600)
            if code == 0:
                rc, out = run(["pkexec", sys.executable or "/usr/bin/python3", str(script), "--repair-json"], timeout=300)
                if rc == 0:
                    results = json.loads(out[out.find("["):])
                    lines = report_lines(results)
                continue
            if code == 1:
                rc, path = run([kdialog, "--getsavefilename", str(Path.home() / f"RabbitDLP-diagnostico-{platform.node()}.txt")], timeout=3600)
                if rc == 0 and path.strip():
                    save_report(lines, Path(path.strip()))
                continue
            return
        else:
            print_report(lines)
            return


def print_report(lines: list[str]) -> None:
    colors = {"[CORRECTO]": "\033[32m", "[AVISO]": "\033[33m", "[PROBLEMA]": "\033[31m", "[INFORMACIÓN]": "\033[34m"}
    tty = sys.stdout.isatty()
    for line in lines:
        color = next((value for key, value in colors.items() if line.startswith(key)), "")
        print(f"{color}{line}\033[0m" if tty and color else line)


def gui(script: Path) -> int:
    try:
        results = collect_elevated(script)
    except Exception as error:  # noqa: BLE001 - shown to the person, never a traceback.
        message = f"No se pudo completar el diagnóstico: {error}"
        if MACOS:
            osascript(f'display alert {apple_text(TITLE)} message {apple_text(message)} as warning')
        elif shutil.which("zenity") and has_display():
            run(["zenity", "--error", f"--title={TITLE}", "--no-markup", f"--text={message}"], timeout=3600)
        else:
            print(message, file=sys.stderr)
        return 1
    lines = report_lines(results)
    if MACOS:
        macos_window(results, lines, script)
    elif has_display():
        linux_window(results, lines, script)
    else:
        print_report(lines)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Diagnóstico de RabbitDLP para macOS y Linux.")
    parser.add_argument("--gui", action="store_true", help="abrir la ventana del diagnóstico")
    parser.add_argument("--repair", action="store_true", help="reiniciar el servicio antes de comprobar")
    parser.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--repair-json", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    script = Path(__file__).resolve()
    if args.gui:
        return gui(script)
    if os.geteuid() != 0:
        print("Ejecuta el diagnóstico como administrador: sudo python3 " + str(script), file=sys.stderr)
        return 1
    note = None
    if args.repair or args.repair_json:
        try:
            note = repair()
        except RuntimeError as error:
            note = str(error)
        if args.repair_json:
            import time
            time.sleep(5)
    results = diagnose()
    lines = report_lines(results)
    if note:
        lines.insert(2, f"Reparación: {note}")
    try:
        save_report(lines)
    except OSError:
        pass
    if args.json or args.repair_json:
        print(json.dumps(results, ensure_ascii=False))
        return 0
    print_report(lines)
    print(f"Informe guardado en {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
