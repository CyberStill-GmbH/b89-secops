#!/usr/bin/env python3
"""Sync mailbox-observed, Entra verified-publisher app IDs into the Wazuh CDB list.

Run as root on the B89 host. The job fails closed: Graph/indexer/API errors leave the
currently loaded list in place. Only app IDs present in recent Office 365 mailbox audit
events and enabled service principals with a non-empty verifiedPublisher are admitted.
"""
from __future__ import annotations

import base64
import argparse
import binascii
import json
import os
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG = Path("/opt/b89/config/api.env")
SECRETS = Path("/opt/b89/secrets/api.env")
COMPOSE_ENV = Path("/opt/b89/secrets/compose.env")
MANAGER = "b89-wazuh.manager-1"
INDEXER = "b89-wazuh.indexer-1"
LIST_PATH = "/var/ossec/etc/lists/b89-m365-verified-mail-apps"
EMPTY_LIST = "b89-no-verified-mail-apps.invalid:placeholder\n"
GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
MAX_OBSERVED_APPS = 500
HTTP_TIMEOUT = 20


class SyncError(RuntimeError):
    pass


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("\"'")
    return values


def http_json(url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
              data: bytes | None = None, context: ssl.SSLContext | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT, context=context) as response:
            payload = response.read(2 * 1024 * 1024 + 1)
            if len(payload) > 2 * 1024 * 1024:
                raise SyncError("respuesta remota excede el límite")
            return response.status, json.loads(payload or b"{}")
    except urllib.error.HTTPError as error:
        body = error.read(8 * 1024)
        try:
            decoded = json.loads(body or b"{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            decoded = {}
        if not isinstance(decoded, dict):
            decoded = {}
        return error.code, decoded
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        raise SyncError(f"servicio remoto no disponible ({type(error).__name__})") from error


def graph_token() -> tuple[str, str, str, set[str]]:
    config, secret = read_env(CONFIG), read_env(SECRETS)
    tenant = config.get("B89_ENTRA_TENANT_ID", "")
    client_id = config.get("B89_ENTRA_CLIENT_ID", "")
    client_secret = secret.get("B89_ENTRA_CLIENT_SECRET", "")
    if not tenant or not client_id or not client_secret:
        raise SyncError("faltan parámetros de credencial Entra; no se modificó la lista")
    form = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
    }).encode()
    status, result = http_json(
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        method="POST", headers={"content-type": "application/x-www-form-urlencoded"}, data=form,
    )
    token = result.get("access_token")
    if status != 200 or not isinstance(token, str) or not token:
        error = result.get("error", {})
        code = error.get("error", error.get("code", "token_unavailable")) if isinstance(error, dict) else "token_unavailable"
        raise SyncError(f"Graph token no disponible ({status}, {code}); no se modificó la lista")
    try:
        encoded = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        roles = {value for value in claims.get("roles", []) if isinstance(value, str)}
    except (IndexError, ValueError, TypeError, binascii.Error, json.JSONDecodeError) as error:
        raise SyncError("claims del token Graph inválidas; no se modificó la lista") from error
    return token, tenant, client_id, roles


def indexer_password() -> str:
    value = read_env(COMPOSE_ENV).get("INDEXER_ADMIN_PASSWORD", "")
    if not value:
        raise SyncError("INDEXER_ADMIN_PASSWORD ausente; no se modificó la lista")
    return value


def observed_app_ids() -> list[str]:
    body = json.dumps({
        "size": 0,
        "track_total_hits": False,
        "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gte": "now-30d"}}},
            {"terms": {"rule.id": ["91578", "100531", "100532", "100533", "100534", "100535", "100536", "100537", "100538"]}},
        ]}},
        "aggs": {"apps": {"terms": {"field": "data.office365.ClientAppId", "size": MAX_OBSERVED_APPS}}},
    }, separators=(",", ":"))
    cfg = f'user = "admin:{indexer_password()}"\n'
    args = [
        "docker", "exec", "-i", INDEXER, "curl", "-sS", "-K", "-",
        "--cacert", "/usr/share/wazuh-indexer/config/certs/root-ca.pem",
        "--resolve", "wazuh.indexer:9200:127.0.0.1", "-X", "POST",
        "-H", "content-type: application/json", "--data-binary", body,
        "-o", "/dev/stdout", "-w", "\\n%{http_code}",
        "https://wazuh.indexer:9200/wazuh-alerts-*/_search",
    ]
    result = subprocess.run(args, input=cfg, text=True, capture_output=True, timeout=HTTP_TIMEOUT)
    if result.returncode:
        raise SyncError("consulta de auditoría M365 al índice falló; no se modificó la lista")
    try:
        payload, code = result.stdout.rsplit("\n", 1)
        data = json.loads(payload)
    except (ValueError, json.JSONDecodeError) as error:
        raise SyncError("respuesta de índice inválida; no se modificó la lista") from error
    if code != "200":
        raise SyncError(f"consulta de auditoría M365 devolvió HTTP {code}; no se modificó la lista")
    apps = data.get("aggregations", {}).get("apps", {})
    if apps.get("sum_other_doc_count", 0) > 0:
        raise SyncError("más de 500 ClientAppId observados; se requiere revisar el límite")
    values = sorted({str(bucket.get("key", "")).lower() for bucket in apps.get("buckets", [])})
    if any(not GUID.fullmatch(value) for value in values):
        raise SyncError("ClientAppId inválido en la auditoría; no se modificó la lista")
    return values


def verified_publisher(token: str, app_id: str) -> str | None:
    filter_value = f"appId eq '{app_id}'"
    params = urllib.parse.urlencode({"$filter": filter_value, "$select": "appId,accountEnabled,verifiedPublisher"}, quote_via=urllib.parse.quote)
    status, data = http_json(
        f"https://graph.microsoft.com/v1.0/servicePrincipals?{params}",
        headers={"authorization": f"Bearer {token}"},
    )
    if status == 404:
        return None
    if status != 200:
        error = data.get("error", {})
        code = error.get("code", "graph_lookup_failed") if isinstance(error, dict) else "graph_lookup_failed"
        raise SyncError(f"consulta de service principal falló ({status}, {code}); no se modificó la lista")
    rows = data.get("value")
    if not isinstance(rows, list):
        raise SyncError("respuesta de service principal inválida; no se modificó la lista")
    for row in rows:
        if not isinstance(row, dict) or str(row.get("appId", "")).lower() != app_id:
            continue
        publisher = row.get("verifiedPublisher")
        if row.get("accountEnabled") is not True or not isinstance(publisher, dict):
            return None
        publisher_id = publisher.get("verifiedPublisherId")
        display_name = publisher.get("displayName")
        if not isinstance(publisher_id, str) or not GUID.fullmatch(publisher_id):
            return None
        if not isinstance(display_name, str) or not display_name.strip():
            return None
        # CDB values are descriptive only. Strip delimiters/control characters; the appId is the key.
        label = re.sub(r"[^A-Za-z0-9 ._-]", "", display_name).strip()[:100]
        return f"{publisher_id.lower()} {label or 'verified-publisher'}"
    return None


def cdb_content(apps: dict[str, str]) -> str:
    if not apps:
        return "b89-no-verified-mail-apps.invalid:placeholder\n"
    return "".join(f"{app_id}:{apps[app_id]}\n" for app_id in sorted(apps))


def manager_exec(*args: str, input_text: str | None = None, allow_failure: bool = False) -> str:
    result = subprocess.run(["docker", "exec", "-i", "-u", "0", MANAGER, *args], input=input_text,
                            text=True, capture_output=True, timeout=HTTP_TIMEOUT)
    if result.returncode and not allow_failure:
        raise SyncError(f"operación del manager falló (exit={result.returncode})")
    return result.stdout


def current_list() -> str:
    return manager_exec("cat", LIST_PATH, allow_failure=True)


def install_list(content: str) -> None:
    command = (
        f"cat > {LIST_PATH}.next && chown wazuh:wazuh {LIST_PATH}.next && "
        f"chmod 0660 {LIST_PATH}.next && mv -f {LIST_PATH}.next {LIST_PATH}"
    )
    manager_exec("sh", "-c", command, input_text=content)


def validate_rules() -> None:
    manager_exec("/var/ossec/bin/wazuh-analysisd", "-t")


def wazuh_reload() -> None:
    env = read_env(COMPOSE_ENV)
    username, password = env.get("WAZUH_API_USERNAME", "wazuh-wui"), env.get("WAZUH_API_PASSWORD", "")
    if not password:
        raise SyncError("WAZUH_API_PASSWORD ausente; no se modificó la lista cargada")
    basic = base64.b64encode(f"{username}:{password}".encode()).decode()
    context = ssl._create_unverified_context()
    request = urllib.request.Request(
        "https://127.0.0.1:55000/security/user/authenticate?raw=true",
        headers={"authorization": f"Basic {basic}"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT, context=context) as response:
            token = response.read(16_385).decode("utf-8").strip().strip('"')
            status = response.status
    except (urllib.error.URLError, TimeoutError, UnicodeDecodeError) as error:
        raise SyncError("autenticación local de Wazuh API falló; lista revertida") from error
    if status != 200:
        raise SyncError("autenticación local de Wazuh API falló; lista revertida")
    if not token or len(token) > 16_384:
        raise SyncError("token local de Wazuh API inválido; lista revertida")
    status, payload = http_json(
        "https://127.0.0.1:55000/manager/analysisd/reload?wait_for_complete=true",
        method="PUT", headers={"authorization": f"Bearer {token}"}, context=context,
    )
    if status not in (200, 202) or payload.get("error", 0) not in (0, "0", None):
        raise SyncError(f"recarga del ruleset Wazuh falló (HTTP {status}); lista revertida")


def main(check_only: bool = False) -> int:
    try:
        app_ids = observed_app_ids()
        token, tenant, client_id, roles = graph_token()
        if "Application.Read.All" not in roles:
            raise SyncError(
                "Application.Read.All no está en roles del token Graph "
                f"(tenant={tenant}, client_id={client_id}); no se modificó la lista"
            )
        verified: dict[str, str] = {}
        for app_id in app_ids:
            label = verified_publisher(token, app_id)
            if label:
                verified[app_id] = label
        if check_only:
            print(f"verified_mail_apps check_ok observed={len(app_ids)} verified={len(verified)}")
            return 0
        desired = cdb_content(verified)
        before = current_list()
        if before == desired:
            print(f"verified_mail_apps unchanged={len(verified)} observed={len(app_ids)}")
            return 0
        install_list(desired)
        try:
            validate_rules()
            wazuh_reload()
        except Exception:
            install_list(before or EMPTY_LIST)
            raise
        print(f"verified_mail_apps loaded={len(verified)} observed={len(app_ids)}")
        return 0
    except (SyncError, OSError, subprocess.SubprocessError) as error:
        print(f"verified_mail_apps sync failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-only", action="store_true", help="consulta Graph e Wazuh sin cambiar la CDB")
    options = parser.parse_args()
    raise SystemExit(main(check_only=options.check_only))
