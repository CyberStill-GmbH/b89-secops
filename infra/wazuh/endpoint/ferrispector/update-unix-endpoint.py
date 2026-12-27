"""Install a newer RabbitDLP package from the endpoint's enrolled HTTPS origin.

# Anillos stable/beta: el actualizador declara el anillo y acepta un rollback
# explícito a la versión anterior. La selección por porcentaje vive en el catálogo.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from urllib.parse import urlsplit
import zipfile


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def version(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", value):
        return tuple(map(int, value.split(".")))
    return ()


def update_ring(config):
    value = str(config.get("update_ring") or "stable").strip().lower()
    return value if value in ("stable", "beta") else "stable"


def may_install(installed_version, release):
    current = version(installed_version)
    offered = version(release.get("version") if isinstance(release, dict) else None)
    if not current or not offered:
        return False
    if offered > current:
        return True
    return bool(release.get("rollback")) and offered < current


def update(dest=Path("/opt/b89/ferrispector"), config_path=Path("/var/lib/b89/ferrispector/config.json")):
    config = json.loads(config_path.read_text())
    origin = config.get("control_plane_url", "").rstrip("/")
    if not config.get("agent_credential") or urlsplit(origin).scheme != "https":
        return
    installed = json.loads((dest / "manifest.json").read_text())
    headers = {"User-Agent": "RabbitDLP-Agent/" + installed["productVersion"] + " (updater)",
               "Authorization": "Bearer " + config["agent_credential"],
               "X-RabbitDLP-Agent-Version": installed["productVersion"],
               "X-RabbitDLP-Platform": installed["platform"],
               "X-RabbitDLP-Update-Ring": update_ring(config)}
    if config.get("agent_id"):
        headers["X-RabbitDLP-Agent-Id"] = str(config["agent_id"])
    opener = urllib.request.build_opener(NoRedirect())
    url = origin + "/api/dlp/agent/update"
    with opener.open(urllib.request.Request(url, headers=headers), timeout=20) as response:
        release = json.load(response).get("release")
    if not release or not may_install(installed["productVersion"], release):
        return
    digest = release["sha256"]
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid RabbitDLP digest")
    with tempfile.TemporaryDirectory(dir=dest.parent) as temporary:
        work = Path(temporary)
        archive = work / "package.zip"
        checksum = hashlib.sha256()
        with opener.open(urllib.request.Request(url + "/" + digest, headers=headers), timeout=60) as response, archive.open("wb") as out:
            for chunk in iter(lambda: response.read(262144), b""):
                checksum.update(chunk)
                out.write(chunk)
        if checksum.hexdigest() != digest:
            raise ValueError("RabbitDLP package integrity mismatch")
        payload = work / "payload"
        with zipfile.ZipFile(archive) as package:
            package.extractall(payload)
        manifest = json.loads((payload / "manifest.json").read_text())
        if manifest["productVersion"] != release["version"] or manifest["platform"] != installed["platform"]:
            raise ValueError("Unexpected RabbitDLP release")
        (payload / "bin/yr").chmod(0o755)
        previous = work / "previous"
        shutil.copytree(dest, previous)
        try:
            subprocess.run(["/bin/sh", str(payload / "install-unix-endpoint.sh"), "upgrade"], check=True)
        except subprocess.CalledProcessError:
            os.rename(dest, work / "failed")
            os.rename(previous, dest)
            if sys.platform == "darwin":
                subprocess.run(["launchctl", "bootout", "system/io.b89.ferrispector"], check=False)
                subprocess.run(["launchctl", "bootstrap", "system", "/Library/LaunchDaemons/io.b89.ferrispector.plist"], check=True)
            else:
                subprocess.run(["systemctl", "restart", "b89-ferrispector.service"], check=True)
            raise


if __name__ == "__main__":
    update()
