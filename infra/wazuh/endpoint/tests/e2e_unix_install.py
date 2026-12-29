#!/usr/bin/env python3
"""Instalación real de RabbitDLP en macOS o Linux contra una consola B89 simulada (HTTPS local).

Uso, como root y SOLO en una máquina desechable: e2e_unix_install.py PAQUETE_EXTRAIDO
Instala el agente Wazuh oficial y RabbitDLP con el mismo script que los instaladores gráficos y exige
que el agente consulte la política, la confirme, detecte un secreto, sobreviva a una actualización y
que un equipo que quedó a medias con la 1.5.2 (inscrito y sin servicio) se recupere al reinstalar.
"""
import http.server
import json
import os
import pathlib
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

MACOS = sys.platform == "darwin"
DATA = pathlib.Path("/var/lib/b89/ferrispector")
OSSEC = pathlib.Path("/Library/Ossec/etc/ossec.conf" if MACOS else "/var/ossec/etc/ossec.conf")
SERVICE = pathlib.Path("/Library/LaunchDaemons/io.b89.ferrispector.plist" if MACOS
                       else "/etc/systemd/system/b89-ferrispector.service")
ENV = dict(os.environ, PATH="/usr/bin:/bin:/usr/sbin:/sbin")
PORT = 18443
SEEN = []
POLICY = {"revision": 7, "policyVersion": "1.0.0", "enabledRuleIds": ["B89_CRED_GITHUB_TOKEN"],
          "fingerprintsSha256": [], "quarantineExactFingerprints": False,
          "usbControl": {"enabled": False, "allowedGroups": []}}


class Console(http.server.BaseHTTPRequestHandler):
    def reply(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        route = self.path.rsplit("/api/dlp/agent/", 1)[-1]
        SEEN.append((time.monotonic(), route, self.headers.get("X-RabbitDLP-Agent-Version")))
        answer = {"provisioning/check": {"valid": True, "expiresAt": "2099-01-01T00:00:00Z", "wazuh": {
                      "manager": "127.0.0.1", "group": "default", "registrationPassword": "e2e-password"}},
                  "enroll": {"endpointId": "e2e", "endpointCredential": "c" * 43},
                  "policy": POLICY}.get(route, {})
        body = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = reply

    def log_message(self, *args):
        pass


def start_console(work):
    key, cert = work / "key.pem", work / "cert.pem"
    config = work / "openssl.cnf"
    config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n"
                      "[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=critical,CA:TRUE\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(key),
                    "-out", str(cert), "-config", str(config)], check=True, stderr=subprocess.DEVNULL)
    if MACOS:
        store = subprocess.run(["python3", "-c", "import ssl; print(ssl.get_default_verify_paths().openssl_cafile)"],
                               env=ENV, check=True, capture_output=True, text=True).stdout.strip()
        with open(store, "a", encoding="ascii") as stream:
            stream.write("\n" + cert.read_text())
    else:
        pathlib.Path("/usr/local/share/ca-certificates/b89-e2e.crt").write_text(cert.read_text())
        subprocess.run(["update-ca-certificates"], check=True, stdout=subprocess.DEVNULL)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Console)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def install(package, work, watch):
    token = work / "token"
    token.write_text("t" * 43 + "\n")
    token.chmod(0o600)
    subprocess.run(["/bin/sh", str(package / "install-unix-endpoint.sh"), "install", "--watch-root", str(watch),
                    "--control-plane-url", "https://localhost:%d" % PORT, "--enrollment-token-file", str(token)],
                   env=ENV, check=True)


def wait_for(what, condition, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            print("OK   ", what, flush=True)
            return
        time.sleep(1)
    log = pathlib.Path("/var/log/b89-ferrispector.log")
    print(log.read_text()[-3000:] if log.is_file() else "", flush=True)
    if not MACOS:
        subprocess.run(["journalctl", "-u", "b89-ferrispector", "-n", "40", "--no-pager"], check=False)
    raise SystemExit("FALLO " + what)


def contacted(since):
    routes = {route for at, route, version in SEEN if at > since and version}
    return {"policy", "ack", "heartbeat"} <= routes


def stop_service():
    if MACOS:
        subprocess.run(["launchctl", "bootout", "system/io.b89.ferrispector"], check=True)
    else:
        subprocess.run(["systemctl", "disable", "--now", "b89-ferrispector.service"], check=True)


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        raise SystemExit(__doc__)
    package = pathlib.Path(sys.argv[1]).resolve()
    work = pathlib.Path(tempfile.mkdtemp()).resolve()
    watch = pathlib.Path("/Users/Shared/rabbitdlp-e2e" if MACOS else "/srv/rabbitdlp-e2e")
    watch.mkdir(parents=True)
    # Valor sintético, armado aquí para que ningún escáner de secretos lo confunda con uno real.
    (watch / "sintetico.txt").write_text("token gh" + "p_" + "Ab3dE" * 8 + "\n")
    start_console(work)

    started = time.monotonic()
    install(package, work, watch)
    text = OSSEC.read_text()
    try:
        ET.fromstring(text)
        single = True
    except ET.ParseError:
        single = False
    print("INFO  ossec.conf: %d bloques; XML de una raíz: %s" % (len(re.findall("<ossec_config>", text)), single), flush=True)
    if "B89:FERRISPECTOR:BEGIN" not in text:
        raise SystemExit("FALLO Wazuh no quedó leyendo los eventos")
    wait_for("instalación: el agente contacta con la consola", lambda: contacted(started))
    events = DATA / "events.jsonl"
    wait_for("detección con el motor del paquete", lambda: "B89_CRED_GITHUB_TOKEN" in events.read_text())

    updated = time.monotonic()
    subprocess.run(["/bin/sh", str(package / "install-unix-endpoint.sh"), "upgrade"], env=ENV, check=True)
    wait_for("actualización: el agente vuelve a contactar", lambda: contacted(updated))

    stop_service()
    SERVICE.unlink()
    recovered = time.monotonic()
    install(package, work, watch)
    wait_for("equipo a medias: se recupera al reinstalar", lambda: contacted(recovered))
    print("PASS e2e_unix_install", flush=True)


if __name__ == "__main__":
    main()
