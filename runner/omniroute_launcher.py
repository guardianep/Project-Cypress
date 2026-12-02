"""Start OmniRoute for the user if it is not already running.

OmniRoute is the local gateway the agent talks to (see OMNIROUTE_SETUP.md). It is installed with
`npm install -g omniroute` and started with `omniroute --no-open`. Any HTTP answer from its port
(even a 401 for a missing key) means it is up; a refused connection means it is down.
"""
import os
import shutil
import socket
import subprocess
import time
import urllib.parse
from pathlib import Path

DEFAULT_URL = "http://localhost:20128/v1"
IS_WINDOWS = os.name == "nt"


def _base_url():
    """OMNIROUTE_BASE_URL from the environment or runner/.env. Not config.py: that raises when no key is set."""
    url = os.environ.get("OMNIROUTE_BASE_URL")
    env_file = Path(__file__).parent / ".env"
    if not url and env_file.exists():
        for line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip().startswith("OMNIROUTE_BASE_URL="):
                url = line.split("=", 1)[1].strip()
    return url or DEFAULT_URL


def host_port():
    parts = urllib.parse.urlsplit(_base_url())
    return parts.hostname or "localhost", parts.port or (443 if parts.scheme == "https" else 80)


def is_up(timeout=1.5):
    host, port = host_port()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def find_executable():
    """The omniroute command: on PATH, or in the default npm folder."""
    for name in ("omniroute.cmd", "omniroute"):
        found = shutil.which(name)
        if found:
            return found
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidate = Path(appdata) / "npm" / "omniroute.cmd"
        if candidate.exists():
            return str(candidate)
    return None


_started = None  # the process this program launched, so "stop on close" only stops its own copy


def stop_started():
    """Stop OmniRoute only if this program started it. Returns True if something was stopped."""
    global _started
    proc, _started = _started, None
    if proc is None or proc.poll() is not None and not IS_WINDOWS:
        return False
    try:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        else:
            proc.terminate()
        return True
    except OSError:
        return False


def _api_key():
    key = os.environ.get("OMNIROUTE_API_KEY")
    env_file = Path(__file__).parent / ".env"
    if not key and env_file.exists():
        for line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip().startswith("OMNIROUTE_API_KEY="):
                key = line.split("=", 1)[1].strip()
    return key


def list_models(timeout=8):
    """Model and combo ids OmniRoute offers (GET /models). Raises on failure."""
    import json
    import urllib.request
    req = urllib.request.Request(_base_url().rstrip("/") + "/models",
                                 headers={"Authorization": f"Bearer {_api_key() or ''}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return sorted(m.get("id", "") for m in data.get("data", []) if m.get("id"))


def start():
    """Launch OmniRoute in the background with no window. Returns (ok, message)."""
    global _started
    exe = find_executable()
    if not exe:
        return False, "omniroute command not found (npm install -g omniroute)"
    flags = 0
    if IS_WINDOWS:
        # Hidden and detached, so it keeps running if the GUI closes.
        flags = (getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
                 | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    try:
        _started = subprocess.Popen([exe, "--no-open"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, creationflags=flags,
                                    start_new_session=not IS_WINDOWS)
    except OSError as e:
        return False, f"could not start omniroute: {e}"
    return True, "started"


def ensure_running(report=lambda msg: None, wait=60):
    """Make sure OmniRoute answers. Calls report(text) with progress. Returns (ok, message)."""
    if is_up():
        return True, "OmniRoute is running"
    report("Starting OmniRoute...")
    ok, msg = start()
    if not ok:
        return False, msg
    deadline = time.time() + wait
    while time.time() < deadline:
        if is_up():
            return True, "OmniRoute started"
        time.sleep(1)
    return False, f"OmniRoute did not answer within {wait}s (check Node 22/24 and `omniroute --no-open` by hand)"


if __name__ == "__main__":
    print(ensure_running(print))
