"""Tools the agent can call. All file access is limited to the challenges folder."""
import re
import subprocess
import time
from pathlib import Path

CHALLENGES_DIR = (Path(__file__).parent.parent / "challenges").resolve()
# Tools that run natively on Windows.
WINDOWS_TOOLS = {"exiftool"}
# Tools that only run inside WSL.
WSL_TOOLS = {"file", "strings", "binwalk", "steghide", "zsteg", "foremost", "pngcheck", "xxd", "objdump"}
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


# Flags the model may pass to objdump. Anything else is refused.
OBJDUMP_FLAGS = {"-d", "-D", "-s", "-f", "-x", "-h", "-M", "intel", "att", "-j", ".text"}


def run_tool(command, name):
    import shlex
    try:
        parts = shlex.split(command)
    except ValueError as e:
        return f"could not parse command: {e}"
    if not parts:
        return "empty command"
    tool, extra = parts[0], parts[1:]
    if tool not in ALLOWED_COMMANDS:
        return f"command not allowed: {tool}. Allowed: {sorted(ALLOWED_COMMANDS)}"
    if extra and tool != "objdump":
        return f"extra arguments are only allowed for objdump: {command}"
    if tool == "objdump" and any(a not in OBJDUMP_FLAGS for a in extra):
        return f"objdump flag not allowed in: {command}. Allowed flags: -d -D -s -f -x -h -M intel -j .text"
    path = _safe_path(name)
    if tool in WSL_TOOLS:
        _ensure_wsl_running()
        args = ["wsl", "-d", WSL_DISTRO, "--", tool, *extra, _to_wsl_path(path)]
    else:
        args = [tool, *extra, str(path)]
    return _run(args, tool)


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


def extract_plain_zip(name):
    """Unzip an archive with NO password into <stem>_extracted/ inside challenges/ (Python zipfile, no shell)."""
    import zipfile
    path = _safe_path(name)
    out = CHALLENGES_DIR / f"{path.stem}_extracted"
    out.mkdir(exist_ok=True)
    root = out.resolve()
    try:
        with zipfile.ZipFile(path) as z:
            for member in z.infolist():
                target = (out / member.filename).resolve()
                if target != root and root not in target.parents:
                    return f"refused: unsafe path inside archive: {member.filename}"
            z.extractall(out)
            names = z.namelist()
    except RuntimeError as e:
        return f"could not extract (probably password protected): {e}"
    except zipfile.BadZipFile as e:
        return f"not a valid zip file: {e}"
    return f"extracted into {out.name}/: " + ", ".join(names[:40])


def try_steghide(name, passwords):
    """Try each passphrase with steghide extract. Returns the first one that reveals hidden data."""
    path = _safe_path(name)
    _ensure_wsl_running()
    out = path.parent / f"{path.stem}_steg_out.bin"
    tried = []
    for pw in passwords[:50]:
        if out.exists():
            out.unlink()
        args = ["wsl", "-d", WSL_DISTRO, "--", "steghide", "extract",
                "-sf", _to_wsl_path(path), "-p", pw, "-xf", _to_wsl_path(out), "-f"]
        _run(args, "steghide", timeout=60)
        tried.append(repr(pw))
        if out.exists() and out.stat().st_size > 0:
            data = out.read_bytes()
            preview = data[:MAX_OUTPUT].decode("utf-8", errors="replace")
            return (f"steghide extracted {len(data)} bytes with passphrase {pw!r} "
                    f"into {out.name}:\n{preview}")
    return "steghide found nothing with these passphrases: " + ", ".join(tried)


def find_flags(text):
    return FLAG_PATTERN.findall(text)
