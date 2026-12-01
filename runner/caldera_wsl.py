"""Start, stop, and check a Caldera server that runs inside Kali WSL.

Usage (from the runner folder):
  python caldera_wsl.py start
  python caldera_wsl.py status
  python caldera_wsl.py stop

Settings (environment variables, optional):
  CALDERA_WSL_DISTRO  default kali-linux
  CALDERA_EXTRA_ARGS  extra flags for the caldera command (leave empty; never use --insecure)
  CALDERA_URL         default http://127.0.0.1:8888

Kali installs Caldera as the `caldera` command (package `caldera`, version 5.3.0 on kali.org).
Caldera must listen on 127.0.0.1 only. Confirm how to bind it to localhost in the upstream docs
(https://github.com/mitre/caldera) before the first start. The default port 8888 is also unconfirmed.
"""
import os
import subprocess
import sys
import urllib.request

DISTRO = os.environ.get("CALDERA_WSL_DISTRO", "kali-linux")
EXTRA = os.environ.get("CALDERA_EXTRA_ARGS", "")
URL = os.environ.get("CALDERA_URL", "http://127.0.0.1:8888").rstrip("/")


def _wsl(cmd, shell=True):
    if not shell:
        return subprocess.run(["wsl", "-d", DISTRO, "--", "bash", "-lc", cmd],
                              capture_output=True, text=True, timeout=60)
    return subprocess.run(["wsl", "-d", DISTRO, cmd],
                          capture_output=True, text=True, timeout=60)


def start():
    # Background start; log goes to /tmp inside WSL so it does not clutter your project.
    cmd = f"nohup caldera {EXTRA} > /tmp/caldera.log 2>&1 &"
    _wsl(cmd, shell=True)
    print("Caldera start requested. Give it a minute, then run: python caldera_wsl.py status")
    print("Log inside WSL: /tmp/caldera.log")


def stop():
    # [c]aldera matches the caldera process but not this shell command, so pkill cannot kill itself.
    _wsl("pkill -f '[c]aldera' || true")
    print("Stop signal sent.")


def status():
    name = "Caldera"  # Simple status check
    try:
        with urllib.request.urlopen(URL, timeout=5) as resp:
            print(f"{name} answered at {URL} (HTTP {resp.status}).")
    except Exception as exc:
        print(f"{name} not reachable at {URL}: {exc}")


if __name__ == "__main__":
    actions = {"start": start, "stop": stop, "status": status}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        print(__doc__)
        sys.exit(1)
    actions[sys.argv[1]]()
