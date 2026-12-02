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
    # WSL writes its warnings to stderr as UTF-16, which leaves NUL bytes between letters. Remove them.
    raw = (result.stdout or b"") + (result.stderr or b"").replace(b"\x00", b"")
    text = raw.decode("utf-8", errors="replace")
    if result.returncode:
        return f"{label} failed (exit {result.returncode}):\n{text}"[:MAX_TOOL_OUTPUT]
    return text[:MAX_TOOL_OUTPUT] or "(no output)"


# Flags the model may pass to objdump. Anything else is refused.
OBJDUMP_FLAGS = {"-d", "-D", "-s", "-f", "-x", "-h", "-M", "intel", "att", "-j", ".text"}


READELF_FLAGS = {"-h", "-S", "-s", "-l", "-a"}


def _is_address_arg(arg):
    """Allow objdump --start-address=0x... / --stop-address=0x... to read one function at a time."""
    import re
    return re.fullmatch(r"--(start|stop)-address=0x[0-9a-fA-F]+", arg) is not None


def run_tool(command, name):
    import shlex
    try:
        parts = shlex.split(command)
    except ValueError as e:
        return f"could not parse command: {e}"
    if not parts:
        return "empty command"
    tool, extra = parts[0], parts[1:]
    if tool == "objdump":
        # Models often write -Mintel or -Matt; objdump accepts that, the allowlist wants two tokens.
        extra = [t for a in extra for t in (("-M", a[2:]) if a in ("-Mintel", "-Matt") else (a,))]
    if tool not in ALLOWED_COMMANDS:
        return f"command not allowed: {tool}. Allowed: {sorted(ALLOWED_COMMANDS)}"
    if extra and tool not in ("objdump", "readelf"):
        return f"extra arguments are only allowed for objdump and readelf: {command}"
    if tool == "objdump" and any(a not in OBJDUMP_FLAGS and not _is_address_arg(a) for a in extra):
        return f"objdump flag not allowed in: {command}. Allowed flags: -d -D -s -f -x -h -M intel -j .text --start-address=0x... --stop-address=0x..."
    if tool == "readelf" and any(a not in READELF_FLAGS for a in extra):
        return f"readelf flag not allowed in: {command}. Allowed flags: -h -S -s -l -a"
    path = _safe_path(name)
    if tool == "readelf":
        # readelf only reads ELF. Say so instead of spending a step on "not ELF" from WSL.
        try:
            with path.open("rb") as handle:
                magic = handle.read(2)
        except OSError:
            magic = b""
        if magic == b"MZ":
            return (f"{name} is a Windows PE file, not ELF, so readelf does not apply. "
                    "Use objdump -f (entry point), objdump -x (sections and imports), "
                    "objdump -d -M intel, and strings.")
    if tool in WSL_TOOLS:
        target = _linux_path(path)
        if tool == "steghide":
            # Only "info" runs here. Passphrase extraction goes through try_steghide or extract_steghide.
            options = ["info", target, "-p", ""]
        elif tool == "foremost":
            out = _safe_path(f"{path.stem}_carved")
            options = ["-i", target, "-o", _linux_path(out)]
        elif tool == "objdump":
            # Flags were validated above. Default to a full disassembly when none are given.
            options = [*extra, target] if extra else ["-d", target]
        elif tool == "readelf":
            options = [*extra, target] if extra else ["-h", "-S", "-s", target]
        else:
            options = [target]
        args = _linux_args(tool, *options)
    else:
        args = [tool, *extra, str(path)]
    return _run(args, tool)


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
    out = path.parent / f"{path.stem}_steg_out.bin"
    tried = []
    for pw in passwords[:50]:
        if out.exists():
            out.unlink()
        args = _linux_args("steghide", "extract", "-sf", _linux_path(path),
                           "-p", pw, "-xf", _linux_path(out), "-f")
        _run(args, "steghide", timeout=60)
        tried.append(repr(pw))
        if out.exists() and out.stat().st_size > 0:
            data = out.read_bytes()
            preview = data[:MAX_OUTPUT].decode("utf-8", errors="replace")
            return (f"steghide extracted {len(data)} bytes with passphrase {pw!r} "
                    f"into {out.name}:\n{preview}")
    return "steghide found nothing with these passphrases: " + ", ".join(tried)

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
