"""Tools the agent can call. All file access is limited to the challenges folder."""
import os
import re
import subprocess
from pathlib import Path

CHALLENGES_DIR = (Path(__file__).parent.parent / "challenges").resolve()
# Tools that run natively on Windows.
WINDOWS_TOOLS = {"exiftool"}
# Native on Linux/GitHub Actions; routed through Kali WSL on Windows.
WSL_TOOLS = {
    "file", "strings", "binwalk", "steghide", "zsteg", "foremost",
    "pngcheck", "xxd", "objdump", "readelf",
}
WSL_DISTRO = "kali-linux"
IS_WINDOWS = os.name == "nt"
ALLOWED_COMMANDS = WINDOWS_TOOLS | WSL_TOOLS
FLAG_PATTERN = re.compile(r"[A-Za-z0-9_]{2,10}\{[^{}\n]{1,200}\}")
MAX_OUTPUT = 4000
MAX_TOOL_OUTPUT = 16000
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


def _linux_args(command, *args):
    """WSL starts its distro on demand; no detached keepalive process is needed."""
    if IS_WINDOWS:
        return ["wsl", "-d", WSL_DISTRO, "--", command, *args]
    return [command, *args]


def _linux_path(path):
    return _to_wsl_path(path) if IS_WINDOWS else str(path)


def list_files():
    files = sorted(p.name for p in CHALLENGES_DIR.iterdir() if p.is_file())
    return "\n".join(files) or "(no files)"


def read_file(name):
    with _safe_path(name).open("rb") as handle:
        data = handle.read(MAX_OUTPUT)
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
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            cwd=CHALLENGES_DIR,
            creationflags=NO_WINDOW if IS_WINDOWS else 0,
        )
    except FileNotFoundError:
        return f"{label} is not installed (or wsl is missing)"
    except subprocess.TimeoutExpired:
        return f"{label} timed out after {timeout}s"
    except OSError as exc:
        return f"{label} could not start: {exc.strerror or type(exc).__name__}"
    raw = (result.stdout or b"") + (result.stderr or b"")
    text = raw.decode("utf-8", errors="replace")
    if result.returncode:
        return f"{label} failed (exit {result.returncode}):\n{text}"[:MAX_TOOL_OUTPUT]
    return text[:MAX_TOOL_OUTPUT] or "(no output)"


def run_tool(command, name):
    if command not in ALLOWED_COMMANDS:
        return f"command not allowed: {command}. Allowed: {sorted(ALLOWED_COMMANDS)}"
    path = _safe_path(name)
    if command in WSL_TOOLS:
        target = _linux_path(path)
        if command == "steghide":
            # A bare filename is not a valid steghide subcommand. Empty -p avoids
            # an interactive prompt; use extract_steghide for a known password.
            options = ["info", target, "-p", ""]
        elif command == "foremost":
            out = _safe_path(f"{path.stem}_carved")
            options = ["-i", target, "-o", _linux_path(out)]
        elif command == "objdump":
            options = ["-d", target]
        elif command == "readelf":
            options = ["-h", "-S", "-s", target]
        else:
            options = [target]
        args = _linux_args(command, *options)
    else:
        args = [command, str(path)]
    return _run(args, command)


WORDLIST = "/usr/share/wordlists/rockyou.txt"


def crack_zip(name, wordlist=None):
    path = _safe_path(name)
    # fcrackzip stores -p in a short fixed-length buffer even in dictionary mode.
    # It runs in CHALLENGES_DIR, so don't needlessly pass a long absolute path.
    dictionary = _safe_path(wordlist).relative_to(CHALLENGES_DIR).as_posix() if wordlist else WORDLIST
    if len(dictionary.encode("utf-8")) > 39:
        return "fcrackzip dictionary path is too long; use a shorter challenge-local wordlist name"
    args = _linux_args("fcrackzip", "-u", "-D", "-p", dictionary, _linux_path(path))
    return _run(args, "fcrackzip", timeout=300)


def decompile_java(name):
    """Decompile a .jar or .apk using native Linux JADX or Kali WSL on Windows."""
    path = _safe_path(name)
    out = _safe_path(f"{path.stem}_src")
    out.mkdir(exist_ok=True)
    args = _linux_args("jadx", "-d", _linux_path(out), _linux_path(path))
    log = _run(args, "jadx", timeout=300)
    files = sorted(p.relative_to(CHALLENGES_DIR).as_posix() for p in out.rglob("*.java"))
    listing = "\n".join(files[:60]) or "(no .java files produced)"
    return f"{log[:1500]}\n\nJava files in {out.name}/ ({len(files)} total):\n{listing}"


def extract_zip(name, password):
    path = _safe_path(name)
    args = _linux_args("unzip", "-P", password, "-p", _linux_path(path))
    return _run(args, "unzip")


def extract_steghide(name, password):
    """Extract to a fresh, challenge-local file without an interactive prompt."""
    path = _safe_path(name)
    out = _safe_path(f"{path.stem}_extracted.bin")
    if out.exists():
        return "steghide output already exists; refusing to overwrite it"
    args = _linux_args(
        "steghide", "extract", "-sf", _linux_path(path),
        "-xf", _linux_path(out), "-p", password,
    )
    log = _run(args, "steghide")
    if out.is_file():
        return f"{log}\nExtracted file: {out.relative_to(CHALLENGES_DIR).as_posix()}"
    return log


def find_flags(text):
    return FLAG_PATTERN.findall(text)
