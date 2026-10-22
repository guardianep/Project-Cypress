"""Tools the agent can call. All file access is limited to the challenges folder."""
import re
import subprocess
import time
from pathlib import Path

CHALLENGES_DIR = (Path(__file__).parent.parent / "challenges").resolve()
# Tools that run natively on Windows.
WINDOWS_TOOLS = {"exiftool"}
# Tools that only run inside WSL.
WSL_TOOLS = {"file", "strings", "binwalk", "steghide", "zsteg", "foremost", "pngcheck", "xxd"}
WSL_DISTRO = "kali-linux"
ALLOWED_COMMANDS = WINDOWS_TOOLS | WSL_TOOLS
FLAG_PATTERN = re.compile(r"[A-Za-z0-9_]{2,10}\{[^{}\n]{1,200}\}")
MAX_OUTPUT = 4000
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _safe_path(name):
    path = (CHALLENGES_DIR / name).resolve()
    if path != CHALLENGES_DIR and CHALLENGES_DIR not in path.parents:
        raise ValueError("path is outside the challenges folder")
    return path


def _to_wsl_path(path):
    # C:/project Cypress/challenges/x.png -> /mnt/c/project Cypress/challenges/x.png
    drive = path.drive.rstrip(":").lower()
    rest = path.as_posix()[len(path.drive):]
    return f"/mnt/{drive}{rest}"


def _wsl_running_distros():
    raw = subprocess.run(["wsl", "--list", "--running", "--quiet"], capture_output=True).stdout
    text = raw.decode("utf-16-le", errors="ignore").replace("\x00", "")
    return {line.strip() for line in text.splitlines() if line.strip()}


def _ensure_wsl_running():
    """Start Kali in the background only if it isn't already running. No console window."""
    if WSL_DISTRO in _wsl_running_distros():
        return
    subprocess.Popen(
        ["wsl", "-d", WSL_DISTRO, "--", "sleep", "infinity"],
        creationflags=NO_WINDOW,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(3)


def list_files():
    files = sorted(p.name for p in CHALLENGES_DIR.iterdir() if p.is_file())
    return "\n".join(files) or "(no files)"


def read_file(name):
    data = _safe_path(name).read_bytes()[:MAX_OUTPUT]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return "binary file, hex dump of first 512 bytes:\n" + data[:512].hex(" ")


def _run(args, label, timeout=60):
    # Read raw bytes and decode safely, so binary output never crashes the runner.
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            cwd=CHALLENGES_DIR,
            creationflags=NO_WINDOW,
        )
    except FileNotFoundError:
        return f"{label} is not installed (or wsl is missing)"
    except subprocess.TimeoutExpired:
        return f"{label} timed out after {timeout}s"
    raw = (result.stdout or b"") + (result.stderr or b"")
    text = raw.decode("utf-8", errors="replace")
    return text[:MAX_OUTPUT] or "(no output)"


def run_tool(command, name):
    if command not in ALLOWED_COMMANDS:
        return f"command not allowed: {command}. Allowed: {sorted(ALLOWED_COMMANDS)}"
    path = _safe_path(name)
    if command in WSL_TOOLS:
        _ensure_wsl_running()
        args = ["wsl", "-d", WSL_DISTRO, "--", command, _to_wsl_path(path)]
    else:
        args = [command, str(path)]
    return _run(args, command)


WORDLIST = "/usr/share/wordlists/rockyou.txt"


def crack_zip(name):
    path = _safe_path(name)
    _ensure_wsl_running()
    args = ["wsl", "-d", WSL_DISTRO, "--", "fcrackzip", "-u", "-D", "-p", WORDLIST, _to_wsl_path(path)]
    return _run(args, "fcrackzip", timeout=300)


def decompile_java(name):
    """Decompile a .jar or .apk into <name>_src/ inside challenges/ using jadx (runs in WSL)."""
    path = _safe_path(name)
    out = CHALLENGES_DIR / f"{path.stem}_src"
    out.mkdir(exist_ok=True)
    _ensure_wsl_running()
    args = ["wsl", "-d", WSL_DISTRO, "--", "jadx", "-d", _to_wsl_path(out), _to_wsl_path(path)]
    log = _run(args, "jadx", timeout=300)
    files = sorted(p.relative_to(CHALLENGES_DIR).as_posix() for p in out.rglob("*.java"))
    listing = "\n".join(files[:60]) or "(no .java files produced)"
    return f"{log[:1500]}\n\nJava files in {out.name}/ ({len(files)} total):\n{listing}"


def extract_zip(name, password):
    path = _safe_path(name)
    _ensure_wsl_running()
    args = ["wsl", "-d", WSL_DISTRO, "--", "unzip", "-P", password, "-p", _to_wsl_path(path)]
    return _run(args, "unzip")


def find_flags(text):
    return FLAG_PATTERN.findall(text)
