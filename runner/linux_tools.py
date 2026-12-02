"""Analysis tools that run in Kali (WSL on Windows, or natively on Linux).

pcap (tshark), memory (Volatility 3), disk (Sleuth Kit), r2_run (radare2, static only),
gdb_static (gdb, never runs the program), stegseek_crack, john_crack.

Programs are started with `wsl --exec`, so no shell is involved and nothing in an argument is
interpreted. Every argument that comes from the model is validated first. File access stays inside
challenges/. Nothing in this file executes a challenge binary.
"""
import re
import subprocess

from tools import CHALLENGES_DIR, IS_WINDOWS, NO_WINDOW, WSL_DISTRO, _linux_path, _run, _safe_path
import analysis_tools

ROCKYOU = "/usr/share/wordlists/rockyou.txt"
WORK = "_work"  # scratch folder inside challenges/ for generated files


def _wsl(tool, *args, cwd=None):
    """Command list that runs one program in Kali with no shell in between."""
    if IS_WINDOWS:
        cmd = ["wsl", "-d", WSL_DISTRO]
        if cwd:
            cmd += ["--cd", cwd]
        return cmd + ["--exec", tool, *map(str, args)]
    return [tool, *map(str, args)]


def _wordlist(wordlist):
    """Kali path of the wordlist: a challenge-local file if one is named, else rockyou."""
    return _linux_path(_safe_path(wordlist)) if wordlist else ROCKYOU


def _have(tool):
    """True if the program exists in Kali."""
    cmd = _wsl("sh", "-c", f"command -v {tool}") if IS_WINDOWS else ["sh", "-c", f"command -v {tool}"]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=30, stdin=subprocess.DEVNULL,
                             creationflags=NO_WINDOW if IS_WINDOWS else 0)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.returncode == 0


def _missing(tool, package):
    return f"{tool} is not installed in Kali. Install it: sudo apt install {package}  (or python set_up.py --install-kali-tools)"


# ------------------------------------------------------------------ pcap
_FILTER_OK = re.compile(r"""^[A-Za-z0-9_.!&|()<>=~"' :/,+\-\[\]]{1,200}$""")


def pcap(name, action="summary", arg=None):
    """Network capture analysis with tshark. actions: summary, conversations, http, dns, tls_sni,
    follow (arg: stream number, or udp:N), filter (arg: a display filter), export_http."""
    if not _have("tshark"):
        return _missing("tshark", "tshark")
    path = _safe_path(name)
    t = _linux_path(path)
    action = (action or "summary").lower()
    if action == "summary":
        a = _run(_wsl("capinfos", t), "capinfos")
        b = _run(_wsl("tshark", "-r", t, "-q", "-z", "io,phs"), "tshark")
        return a + "\n" + b
    if action == "conversations":
        return _run(_wsl("tshark", "-r", t, "-q", "-z", "conv,tcp", "-z", "conv,udp"), "tshark")
    if action == "http":
        return _run(_wsl("tshark", "-r", t, "-Y", "http.request", "-T", "fields", "-e", "frame.number", "-e", "ip.src",
                         "-e", "ip.dst", "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri"), "tshark")
    if action == "dns":
        return _run(_wsl("tshark", "-r", t, "-Y", "dns.flags.response==0", "-T", "fields", "-e", "frame.number",
                         "-e", "ip.src", "-e", "dns.qry.name"), "tshark")
    if action == "tls_sni":
        return _run(_wsl("tshark", "-r", t, "-Y", "tls.handshake.extensions_server_name", "-T", "fields",
                         "-e", "ip.dst", "-e", "tls.handshake.extensions_server_name"), "tshark")
    if action == "follow":
        m = re.fullmatch(r"(?:(tcp|udp):)?(\d{1,6})", str(arg or "0"))
        if not m:
            return "follow needs a stream number like 0 or udp:2"
        return _run(_wsl("tshark", "-r", t, "-q", "-z", f"follow,{m.group(1) or 'tcp'},ascii,{m.group(2)}"), "tshark")
    if action == "filter":
        f = str(arg or "").strip()
        if not f or f.startswith("-") or not _FILTER_OK.fullmatch(f):
            return "give a Wireshark display filter, for example: http.request or ip.addr==10.0.0.5 && tcp.port==80"
        return _run(_wsl("tshark", "-r", t, "-Y", f, "-T", "fields", "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst",
                         "-e", "_ws.col.Protocol", "-e", "_ws.col.Info"), "tshark")
    if action == "export_http":
        out = _safe_path(f"{path.stem}_http_objects")
        out.mkdir(exist_ok=True)
        log = _run(_wsl("tshark", "-r", t, "--export-objects", f"http,{_linux_path(out)}"), "tshark", timeout=300)
        files = sorted(p for p in out.iterdir() if p.is_file())
        listing = "\n".join(f"  {p.relative_to(CHALLENGES_DIR).as_posix()} ({p.stat().st_size} bytes)" for p in files[:50])
        return f"{log[:500]}\nexported {len(files)} HTTP object(s) to {out.name}/:\n{listing or '  (none)'}\nOpen them with read_range or file_hashes."
    return "unknown action. Use: summary, conversations, http, dns, tls_sni, follow, filter, export_http"


# ------------------------------------------------------------------ memory
# Credential-dumping plugins (hashdump, lsadump, cachedump) are deliberately not on this list.
VOL_PLUGINS = {
    "windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.cmdline", "windows.netscan",
    "windows.netstat", "windows.filescan", "windows.dlllist", "windows.envars", "windows.malfind",
    "windows.registry.hivelist", "windows.consoles", "windows.svcscan", "windows.handles",
    "linux.pslist", "linux.pstree", "linux.bash", "linux.lsof", "linux.lsmod", "banners.Banners",
}
VOL_PID_PLUGINS = {"windows.dlllist", "windows.envars", "windows.handles", "windows.malfind", "linux.lsof"}


def _vol_command():
    for cand in ("vol", "vol3", "volatility3"):
        if _have(cand):
            return cand
    return None


def memory(name, plugin="windows.info", pid=None):
    """Memory-dump analysis with Volatility 3. Allowed plugins listed in VOL_PLUGINS.
    Note: for Windows images Volatility may fetch symbol tables from Microsoft the first time."""
    plugin = (plugin or "").strip()
    if plugin not in VOL_PLUGINS:
        return "plugin not allowed. Allowed: " + ", ".join(sorted(VOL_PLUGINS))
    vol = _vol_command()
    if not vol:
        return _missing("Volatility 3", "volatility3")
    path = _safe_path(name)
    cmd = _wsl(vol, "-q", "-f", _linux_path(path), plugin)
    if pid is not None and plugin in VOL_PID_PLUGINS:
        cmd += ["--pid", str(int(pid))]
    return _run(cmd, "volatility", timeout=900)


# ------------------------------------------------------------------ disk
_INODE = re.compile(r"\d+(?:-\d+){0,2}")


def disk(name, action="mmls", offset=0, inode=None):
    """Disk-image analysis with the Sleuth Kit. actions: mmls (partitions), fsstat, fls (list files,
    recursive, or one directory with inode), istat (inode), icat (save a file by inode to challenges/).
    offset is in sectors."""
    if not _have("fls"):
        return _missing("Sleuth Kit", "sleuthkit")
    path = _safe_path(name)
    t = _linux_path(path)
    off = max(int(offset or 0), 0)
    action = (action or "mmls").lower()
    if inode is not None and not _INODE.fullmatch(str(inode)):
        return "inode must look like 123 or 123-128-1"
    if action == "mmls":
        return _run(_wsl("mmls", t), "mmls")
    if action == "fsstat":
        return _run(_wsl("fsstat", "-o", off, t), "fsstat")
    if action == "fls":
        args = ["fls", "-p", "-o", off] + (["-r"] if inode is None else []) + [t] + ([str(inode)] if inode is not None else [])
        return _run(_wsl(*args), "fls")
    if action == "istat":
        return _run(_wsl("istat", "-o", off, t, str(inode or "")), "istat") if inode is not None else "istat needs inode"
    if action == "icat":
        if inode is None:
            return "icat needs inode"
        out = _safe_path(f"{path.stem}_inode{inode}.bin")
        try:
            proc = subprocess.run(_wsl("icat", "-o", off, t, str(inode)), capture_output=True, timeout=300,
                                  stdin=subprocess.DEVNULL, cwd=CHALLENGES_DIR, creationflags=NO_WINDOW if IS_WINDOWS else 0)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"icat failed: {exc}"
        if proc.returncode or not proc.stdout:
            return f"icat failed (exit {proc.returncode}): {proc.stderr.decode('utf-8', 'replace')[:300]}"
        out.write_bytes(proc.stdout)
        return (f"saved {len(proc.stdout)} bytes to {out.name}\n" + analysis_tools.read_range(out.name, 0, 256))
    return "unknown action. Use: mmls, fsstat, fls, istat, icat"


# ------------------------------------------------------------------ radare2 (static only -- never executes the file)
_R2_BASE = {"iI", "ii", "iE", "iS", "iz", "izz", "is", "iM", "afl", "aflc", "afi", "pdf", "pdc", "pdd", "pd", "px",
            "pxw", "ps", "axt", "axf", "s", "f", "fs"}
_R2_ARG = re.compile(r"^[@A-Za-z0-9_.:+\-]+$")


def _r2_check(command):
    parts = command.strip().split()
    if not parts or parts[0] not in _R2_BASE or any(not _R2_ARG.match(p) for p in parts[1:]):
        return False
    return True


def r2_run(name, commands):
    """Read-only radare2 (static analysis; the file is never run). commands: a list, or a ';'-separated
    string such as 'afl; pdf @ main; pdc @ main; iz'. Allowed base commands are listed in _R2_BASE, each
    optionally followed by a count and '@ address-or-symbol'. The file is analysed first (aa)."""
    if not _have("r2"):
        return _missing("radare2", "radare2")
    items = commands if isinstance(commands, list) else str(commands or "").split(";")
    items = [c.strip() for c in items if c and c.strip()]
    if not items or len(items) > 12:
        return "give between 1 and 12 commands"
    bad = [c for c in items if not _r2_check(c)]
    if bad:
        return f"command not allowed: {bad[0]!r}. Allowed: {' '.join(sorted(_R2_BASE))}"
    path = _safe_path(name)
    cmd = _wsl("r2", "-q", "-e", "scr.color=0", "-e", "asm.syntax=intel", "-c", "aa;" + ";".join(items), _linux_path(path))
    return _run(cmd, "radare2", timeout=180)


# ------------------------------------------------------------------ gdb (static inspection only -- NEVER runs the program)
_GDB_ARG = r"[\w.*:+\-]+"
_GDB_OK = re.compile(
    rf"^(?:info (?:functions|variables|files|sharedlibrary|symbol|address|line)(?: {_GDB_ARG})?"
    rf"|disassemble(?: /[rms])?(?: {_GDB_ARG})?"
    rf"|x/\d*[xduscibhwga]*[ \t]+{_GDB_ARG}"
    rf"|print(?:/[xdc])? {_GDB_ARG})$")


def gdb_static(name, commands):
    """gdb on a file WITHOUT running it (the agent has no tool that starts a challenge binary).
    commands: list or ';'-separated, such as 'info functions; disassemble main; x/20i main'.
    Allowed: info functions|variables|files|sharedlibrary|symbol|address|line, disassemble [/r] [sym],
    x/<n><fmt> <addr>, print <symbol>. run, start, call, set, shell and python are refused by the allowlist."""
    if not _have("gdb"):
        return _missing("gdb", "gdb")
    items = commands if isinstance(commands, list) else str(commands or "").split(";")
    items = [c.strip() for c in items if c and c.strip()]
    if not items or len(items) > 12:
        return "give between 1 and 12 commands"
    bad = [c for c in items if not _GDB_OK.fullmatch(c)]
    if bad:
        return f"command not allowed: {bad[0]!r}. This tool only inspects the file; it never runs the program."
    args = ["gdb", "-q", "-batch", "-nx"]
    for c in items:
        args += ["-ex", c]
    args.append(_linux_path(_safe_path(name)))
    return _run(_wsl(*args), "gdb", timeout=120)


# ------------------------------------------------------------------ cracking
def stegseek_crack(name, wordlist=None, mode="wordlist"):
    """Crack a steghide passphrase fast with stegseek. mode: wordlist (default rockyou, or a
    challenge-local file) or seed (tries every steghide seed; no wordlist needed). Extracted data goes
    to <stem>_stegseek.out."""
    if not _have("stegseek"):
        return _missing("stegseek", "stegseek")
    path = _safe_path(name)
    out = _safe_path(f"{path.stem}_stegseek.out")
    out.unlink(missing_ok=True)
    base = ["stegseek"] + (["--seed"] if mode == "seed" else [])
    args = base + [_linux_path(path)] + ([] if mode == "seed" else [_wordlist(wordlist)]) + ["-xf", _linux_path(out), "-f"]
    log = _run(_wsl(*args), "stegseek", timeout=600)
    if out.is_file() and out.stat().st_size:
        data = out.read_bytes()
        return f"{log[:400]}\nextracted {len(data)} bytes to {out.name}:\n{data[:1500].decode('utf-8', errors='replace')}"
    return log


# Formats john can be told to assume. "auto" lets john guess from the hash's shape (use hash_identify first).
JOHN_FORMATS = {
    "auto", "raw-md5", "raw-sha1", "raw-sha256", "raw-sha512", "nt", "bcrypt", "md5crypt", "sha256crypt",
    "sha512crypt", "phpass", "mysql", "mysql-sha1", "zip", "rar", "pdf", "ssh", "7z",
}


def john_crack(hash_or_file, fmt="auto", wordlist=None, is_file=False):
    """Crack a password hash (or a .zip/.rar/.pdf/.ssh-key) with John the Ripper + a wordlist (default
    rockyou, or a challenge-local file). fmt: one of JOHN_FORMATS, or 'auto' to let john guess.
    is_file: True if hash_or_file names a challenge file to hash first (zip2john/rar2john/etc. run
    automatically for .zip/.rar/.pdf); False (default) treats hash_or_file as the hash text itself."""
    fmt = (fmt or "auto").lower()
    if fmt not in JOHN_FORMATS:
        return "format not allowed. Allowed: " + ", ".join(sorted(JOHN_FORMATS))
    if not _have("john"):
        return _missing("John the Ripper", "john")
    work = CHALLENGES_DIR / WORK
    work.mkdir(exist_ok=True)
    hash_file = work / "john_input.txt"
    if is_file:
        path = _safe_path(hash_or_file)
        extractor = {".zip": "zip2john", ".rar": "rar2john", ".pdf": "pdf2john.pl",
                     ".7z": "7z2john.pl"}.get(path.suffix.lower())
        if not extractor or not _have(extractor.split()[0]):
            return f"no extractor for {path.suffix or '(no extension)'} files, or it is not installed"
        proc = subprocess.run(_wsl(extractor, _linux_path(path)), capture_output=True, timeout=120,
                              stdin=subprocess.DEVNULL, creationflags=NO_WINDOW if IS_WINDOWS else 0)
        if proc.returncode or not proc.stdout:
            return f"{extractor} failed (exit {proc.returncode}): {proc.stderr.decode('utf-8', 'replace')[:300]}"
        hash_file.write_bytes(proc.stdout)
    else:
        text = str(hash_or_file or "").strip()
        if not text or len(text) > 2000 or "\n" in text.strip():
            return "give one hash (or use is_file=true for a .zip/.rar/.pdf)"
        hash_file.write_text(text + "\n", encoding="utf-8")
    pot = work / "john.pot"
    args = ["john", f"--pot={_linux_path(pot)}", f"--wordlist={_wordlist(wordlist)}"]
    if fmt != "auto":
        args.append(f"--format={fmt}")
    args.append(_linux_path(hash_file))
    crack_log = _run(_wsl(*args), "john", timeout=600)
    show = _run(_wsl("john", f"--pot={_linux_path(pot)}", "--show", _linux_path(hash_file)), "john", timeout=30)
    return crack_log[:1000] + "\n\n" + show
