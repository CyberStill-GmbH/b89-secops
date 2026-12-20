"""Install a newer RabbitDLP package from the endpoint's enrolled HTTPS origin."""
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


def update(dest=Path("/opt/b89/ferrispector"), config_path=Path("/var/lib/b89/ferrispector/config.json")):
    config = json.loads(config_path.read_text())
    origin = config.get("control_plane_url", "").rstrip("/")
    if not config.get("agent_credential") or urlsplit(origin).scheme != "https":
        return
    installed = json.loads((dest / "manifest.json").read_text())
    headers = {"User-Agent": "RabbitDLP-Agent/" + installed["productVersion"] + " (updater)",
               "Authorization": "Bearer " + config["agent_credential"],
               "X-RabbitDLP-Agent-Version": installed["productVersion"],
               "X-RabbitDLP-Platform": installed["platform"]}
    opener = urllib.request.build_opener(NoRedirect())
    url = origin + "/api/dlp/agent/update"
    with opener.open(urllib.request.Request(url, headers=headers), timeout=20) as response:
        release = json.load(response).get("release")
    current = version(installed["productVersion"])
    if not release or not current or version(release["version"]) <= current:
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
