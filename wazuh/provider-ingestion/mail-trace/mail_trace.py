#!/usr/bin/env python3
"""Ingesta de message trace de Exchange Online para RabbitDLP (solo lectura).

Lee la identidad y la configuración por nombres de entorno. Nunca escribe secretos, cuerpos
ni rutas en los eventos que entrega a Wazuh. Las pruebas usan fixtures: no llaman a un tenant.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
IDENTITY_PATH = HERE / "identity.json"
RULES_PATH = HERE / "transport-rules.json"

# Campos que Graph o un informe pueden traer y que no deben persistirse.
FORBIDDEN_STORED_KEYS = frozenset({
    "subject", "body", "content", "html", "text", "path", "filepath", "file_path",
    "filename", "file_name", "attachment", "attachments", "attachment_name",
    "data", "idmatch", "original_mail", "message_body",
})
WRITE_ROLE_MARKERS = (
    "Mail.ReadWrite", "Mail.Send", "Exchange.ManageAsApp", "full_access_as_app",
    "MailboxSettings.ReadWrite", "TransportRules.ReadWrite",
)
EMAIL_RE = re.compile(r"^[^@\s]+@([^@\s]+\.[^@\s]+)$")
GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


class MailTraceError(Exception):
    """Fallo seguro: sin secretos ni cuerpos del proveedor."""


def load_json(path: pathlib.Path) -> dict:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise MailTraceError("archivo de contrato ilegible") from error
    if not isinstance(raw, dict):
        raise MailTraceError("archivo de contrato inválido")
    return raw


def identity_shape() -> dict:
    shape = load_json(IDENTITY_PATH)
    if shape.get("schema") != "b89.mail-trace.identity/1" or shape.get("read_only") is not True:
        raise MailTraceError("la identidad no es de solo lectura")
    env = shape.get("env")
    if not isinstance(env, dict) or not env:
        raise MailTraceError("la identidad no declara nombres de entorno")
    blob = json.dumps(shape)
    if re.search(r"(?i)(client_secret|password|BEGIN [A-Z ]*PRIVATE KEY)\s*[:=]", blob):
        raise MailTraceError("la identidad no puede llevar secretos")
    return shape


def transport_rules() -> dict:
    spec = load_json(RULES_PATH)
    if spec.get("default_mode") != "Audit":
        raise MailTraceError("las reglas de transporte deben nacer en Audit")
    if spec.get("sent_to_scope") != "NotInOrganization":
        raise MailTraceError("las reglas solo cubren destinatarios externos")
    forbidden = set(spec.get("forbidden_report_content") or [])
    report = set(spec.get("incident_report_content") or [])
    if report & forbidden:
        raise MailTraceError("el informe no puede copiar el mensaje")
    return spec


def rule_index(spec: dict | None = None) -> dict[str, dict]:
    spec = spec or transport_rules()
    by_name: dict[str, dict] = {}
    patterns_by_name: dict[str, list[str]] = {}
    for rule in spec["rules"]:
        if "patterns" in rule:
            patterns_by_name[rule["name"]] = list(rule["patterns"])
    for rule in spec["rules"]:
        patterns = list(rule.get("patterns") or patterns_by_name.get(rule.get("patterns_ref") or "", []))
        by_name[rule["name"]] = {**rule, "patterns": patterns}
    return by_name


def planned_rules(mode: str = "Audit") -> list[dict]:
    """Parámetros previstos de las reglas. No abre sesión de Exchange."""
    if mode not in ("Audit", "Block"):
        raise MailTraceError("modo de reglas no admitido")
    spec = transport_rules()
    planned = []
    for rule in rule_index(spec).values():
        blocks = bool(rule["can_block"]) and mode == "Block"
        planned.append({
            "Name": rule["name"],
            "SentToScope": spec["sent_to_scope"],
            "Mode": "Enforce" if blocks else "Audit",
            "SetAuditSeverity": rule["audit_severity"],
            "IncidentReportContent": list(spec["incident_report_content"]),
            rule["condition"]: list(rule["patterns"]),
        })
    return planned


def _env_value(name: str, environ: dict[str, str]) -> str:
    value = (environ.get(name) or "").strip()
    if not value:
        raise MailTraceError(f"falta la variable {name}")
    return value


def read_secret_file(path: pathlib.Path) -> str:
    if path.is_symlink():
        raise MailTraceError("archivo de secreto inválido")
    try:
        metadata = path.stat()
    except OSError as error:
        raise MailTraceError("archivo de secreto ausente") from error
    if not stat.S_ISREG(metadata.st_mode):
        raise MailTraceError("archivo de secreto inválido")
    if os.name != "nt" and metadata.st_mode & 0o077:
        raise MailTraceError("permisos del secreto demasiado abiertos")
    value = path.read_text(encoding="utf-8").strip()
    if not value or any(char in value for char in "\r\n\x00"):
        raise MailTraceError("contenido del secreto inválido")
    return value


def load_runtime_config(environ: dict[str, str] | None = None) -> dict:
    """Resuelve tenant, app y dominios desde los nombres declarados en identity.json."""
    environ = dict(os.environ if environ is None else environ)
    shape = identity_shape()
    names = shape["env"]
    tenant = _env_value(names["tenant_id"], environ)
    client_id = _env_value(names["client_id"], environ)
    if not GUID_RE.match(tenant) or not GUID_RE.match(client_id):
        raise MailTraceError("tenant o client id no son GUID")
    secret_path = pathlib.Path(_env_value(names["client_secret_file"], environ))
    domains = [
        item.strip().lower()
        for item in _env_value(names["org_domains"], environ).split(",")
        if item.strip()
    ]
    if not domains:
        raise MailTraceError("hace falta al menos un dominio interno")
    output = (environ.get(names["output"]) or "").strip()
    return {
        "tenant_id": tenant,
        "client_id": client_id,
        "client_secret_file": secret_path,
        "org_domains": domains,
        "output": output,
        "permission": shape["permission"],
    }


def domain_of(address: str) -> str:
    match = EMAIL_RE.match((address or "").strip())
    return match.group(1).lower() if match else ""


def is_external(address: str, org_domains: list[str]) -> bool:
    domain = domain_of(address)
    return bool(domain) and domain not in {item.lower() for item in org_domains}


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _walk_forbidden(value: object, found: set[str]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() in FORBIDDEN_STORED_KEYS:
                found.add(str(key).lower())
            _walk_forbidden(child, found)
    elif isinstance(value, list):
        for child in value:
            _walk_forbidden(child, found)


def assert_redacted(event: dict) -> None:
    found: set[str] = set()
    _walk_forbidden(event, found)
    if found:
        raise MailTraceError("el evento almacenado aún lleva contenido o rutas")


def jwt_roles(access_token: str | None) -> list[str]:
    if not access_token or access_token.count(".") < 2:
        return []
    part = access_token.split(".")[1]
    pad = "=" * (-len(part) % 4)
    try:
        import base64
        claims = json.loads(base64.urlsafe_b64decode(part + pad))
    except (ValueError, json.JSONDecodeError):
        return []
    roles = claims.get("roles") or []
    return [str(role) for role in roles]


def assert_read_only_roles(roles: list[str], required: str) -> None:
    granted = set(roles)
    if granted & set(WRITE_ROLE_MARKERS):
        raise MailTraceError("la identidad tiene un permiso de escritura")
    if required not in granted:
        raise MailTraceError("falta el permiso de solo lectura del message trace")


def _detail_text(detail: dict) -> str:
    parts = [str(detail.get(key) or "") for key in ("event", "action", "description")]
    return " ".join(parts)


def match_rule(details: list[dict], rules: dict[str, dict]) -> dict | None:
    blob = " ".join(_detail_text(item) for item in details)
    for name, rule in rules.items():
        if name in blob:
            return rule
    return None


def classify_action(trace: dict, details: list[dict], rule: dict) -> str:
    status = str(trace.get("status") or "").lower()
    blob = " ".join(_detail_text(item) for item in details).lower()
    blocked = status == "failed" or "reject" in blob or "blocked" in blob
    if blocked and rule.get("can_block"):
        return "blocked"
    return "audit"


def map_trace_to_event(
    trace: dict,
    details: list[dict],
    org_domains: list[str],
    rules: dict[str, dict] | None = None,
) -> dict | None:
    """Convierte un rastro en un hallazgo SOC. Omite asunto, cuerpo, adjuntos y rutas."""
    rules = rules or rule_index()
    recipient = str(trace.get("recipientAddress") or "")
    sender = str(trace.get("senderAddress") or "")
    if not is_external(recipient, org_domains):
        return None
    rule = match_rule(details, rules)
    if rule is None:
        return None
    action = classify_action(trace, details, rule)
    message_id = str(trace.get("messageId") or "")
    event = {
        "integration": "b89_mail_dlp",
        "event_type": "credential_mail_external",
        "observed_at": str(trace.get("receivedDateTime") or ""),
        "trace_id": str(trace.get("id") or ""),
        "message_id_sha256": sha256_text(message_id) if message_id else "",
        "sender": sender,
        "recipient": recipient,
        "recipient_scope": "external",
        "trace_status": str(trace.get("status") or ""),
        "mail_action": action,
        "rule_name": rule["name"],
        "rule_kind": rule["rule_kind"],
        "channel": rule["channel"],
        "mode": "Audit" if action == "audit" else "Block",
    }
    assert_redacted(event)
    return event


def events_from_fixture(payload: dict, org_domains: list[str]) -> list[dict]:
    traces = payload.get("traces") or []
    details_by_id = payload.get("details") or {}
    events = []
    for trace in traces:
        details = details_by_id.get(trace.get("id"), [])
        event = map_trace_to_event(trace, details, org_domains)
        if event:
            events.append(event)
    return events


class GraphClient:
    """Cliente HTTPS mínimo. Las pruebas inyectan ``transport`` y no salen a la red."""

    def __init__(self, transport=None) -> None:
        self.transport = transport or self._https

    def _https(self, method: str, url: str, headers: dict, body: bytes | None = None):
        if not url.startswith("https://"):
            raise MailTraceError("el endpoint debe ser HTTPS")
        request = urllib.request.Request(url, data=body, method=method)
        for name, value in headers.items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read(8 * 1024 * 1024)
                return getattr(response, "status", 200), json.loads(raw or b"{}")
        except urllib.error.HTTPError as error:
            return error.code, None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise MailTraceError("fallo de red hacia el proveedor") from error

    def token(self, tenant: str, client_id: str, secret: str) -> str:
        url = f"https://login.microsoftonline.com/{urllib.parse.quote(tenant)}/oauth2/v2.0/token"
        body = urllib.parse.urlencode({
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
            "scope": "https://graph.microsoft.com/.default",
        }).encode("utf-8")
        status, payload = self.transport(
            "POST", url, {"Content-Type": "application/x-www-form-urlencoded"}, body
        )
        if status != 200 or not isinstance(payload, dict) or not payload.get("access_token"):
            raise MailTraceError("no se pudo obtener el token de solo lectura")
        return str(payload["access_token"])

    def list_traces(self, token: str, start: str, end: str) -> list[dict]:
        query = urllib.parse.urlencode({
            "$filter": f"receivedDateTime ge {start} and receivedDateTime le {end}",
            "$top": "1000",
        })
        url = f"https://graph.microsoft.com/v1.0/admin/exchange/tracing/messageTraces?{query}"
        traces: list[dict] = []
        while url:
            status, payload = self.transport("GET", url, {"Authorization": f"Bearer {token}"}, None)
            if status != 200 or not isinstance(payload, dict):
                raise MailTraceError("message trace rechazado")
            traces.extend(payload.get("value") or [])
            url = payload.get("@odata.nextLink") or ""
        return traces

    def details(self, token: str, trace_id: str, recipient: str) -> list[dict]:
        quoted = urllib.parse.quote(recipient, safe="@.")
        url = (
            "https://graph.microsoft.com/v1.0/admin/exchange/tracing/messageTraces/"
            f"{urllib.parse.quote(trace_id)}/getDetailsByRecipient(recipientAddress='{quoted}')"
        )
        status, payload = self.transport("GET", url, {"Authorization": f"Bearer {token}"}, None)
        if status != 200 or not isinstance(payload, dict):
            raise MailTraceError("detalle de message trace rechazado")
        # El campo data puede incluir el cuerpo: se descarta antes de mapear.
        cleaned = []
        for item in payload.get("value") or []:
            cleaned.append({
                "event": item.get("event"),
                "action": item.get("action"),
                "description": item.get("description"),
                "dateTime": item.get("dateTime"),
            })
        return cleaned


def collect_live(config: dict, client: GraphClient, start: str, end: str) -> list[dict]:
    secret = read_secret_file(config["client_secret_file"])
    token = client.token(config["tenant_id"], config["client_id"], secret)
    roles = jwt_roles(token)
    if roles:
        assert_read_only_roles(roles, config["permission"])
    events = []
    for trace in client.list_traces(token, start, end):
        recipient = str(trace.get("recipientAddress") or "")
        if not is_external(recipient, config["org_domains"]):
            continue
        details = client.details(token, str(trace.get("id") or ""), recipient)
        event = map_trace_to_event(trace, details, config["org_domains"])
        if event:
            events.append(event)
    return events


def write_jsonl(path: pathlib.Path, events: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for event in events:
            assert_redacted(event)
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingesta RabbitDLP de message trace (solo lectura)")
    parser.add_argument("--fixture", help="JSON sintético de rastros; no llama al tenant")
    parser.add_argument("--org-domains", default="empresa.example")
    parser.add_argument("--plan-rules", choices=("Audit", "Block"))
    parser.add_argument("--live", action="store_true", help="requiere tenant autorizado; no usar en CI")
    parser.add_argument("--start")
    parser.add_argument("--end")
    args = parser.parse_args(argv)

    if args.plan_rules:
        json.dump(planned_rules(args.plan_rules), sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0

    if args.fixture:
        payload = load_json(pathlib.Path(args.fixture))
        events = events_from_fixture(payload, [d.strip() for d in args.org_domains.split(",")])
        json.dump(events, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0

    if not args.live:
        raise SystemExit("indique --fixture o --plan-rules; --live queda para un tenant autorizado")

    config = load_runtime_config()
    start = args.start or datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00Z")
    end = args.end or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    events = collect_live(config, GraphClient(), start, end)
    if config["output"]:
        write_jsonl(pathlib.Path(config["output"]), events)
    else:
        json.dump(events, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except MailTraceError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2) from error
