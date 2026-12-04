#!/usr/bin/env python3
"""Set up Project Cypress on this machine.

    python set_up.py --check      report what is installed and what is missing, change nothing
    python set_up.py              guided: asks before each step
    python set_up.py --yes        do every safe, repo-local step without asking

Safe steps (done by --yes): create folders, make runner/.env from the template, `npm install` and the
Cypress browser in tools/web, the optional tkinterdnd2 package, build the "CTF Agent.exe" launcher, and a
compile check. Anything that changes the rest of the system needs its own flag (or a yes when asked):
--install-omniroute, --lock-omniroute, --install-kali-tools, --install-exiftool, --shortcut.

Your OmniRoute endpoint key is never printed. It is read with a hidden prompt (or from the environment
with --api-key-from-env) and written only to runner/.env, which is git ignored.

Nothing here needs third-party Python packages. Python 3.10+ is required.
"""
import argparse
import getpass
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RUNNER = ROOT / "runner"
WEB = ROOT / "tools" / "web"
IS_WINDOWS = os.name == "nt"
WSL_DISTRO = "kali-linux"
PLACEHOLDER = "PASTE_YOUR_ENDPOINT_KEY_HERE"

# Tools the agent runs in Kali (or natively on Linux) -> apt package that provides them.
LINUX_TOOLS = {
    "file": "file", "strings": "binutils", "objdump": "binutils", "readelf": "binutils",
    "binwalk": "binwalk", "steghide": "steghide", "foremost": "foremost", "pngcheck": "pngcheck",
    "xxd": "xxd", "fcrackzip": "fcrackzip", "unzip": "unzip", "jadx": "jadx",
    # Added for pcap/memory/disk/r2_run/gdb_static/stegseek_crack/john_crack (runner/linux_tools.py)
    "tshark": "tshark", "capinfos": "tshark", "fls": "sleuthkit", "mmls": "sleuthkit",
    "icat": "sleuthkit", "istat": "sleuthkit", "fsstat": "sleuthkit", "r2": "radare2", "gdb": "gdb",
    "stegseek": "stegseek", "john": "john", "zip2john": "john", "rar2john": "john",
}
GEM_TOOLS = {"zsteg": "zsteg"}  # Ruby gems; need ruby and a compiler
PIP_TOOLS = {"vol": "volatility3", "vol3": "volatility3"}  # installed with pipx/pip, not apt
RESULTS = []  # (status, name, detail)


# ---------------------------------------------------------------- output
def record(status, name, detail=""):
    RESULTS.append((status, name, detail))
    print(f"[{status:^5}] {name}" + (f": {detail}" if detail else ""))


def section(title):
    print(f"\n== {title}")


def ask(question, args, default=False):
    """Yes/no. --yes answers yes for steps that are safe to do unasked; --check and --dry-run never ask."""
    if args.check:
        return False
    if args.yes:
        return default
    if not sys.stdin.isatty():
        return False
    try:
        reply = input(f"{question} [{'Y/n' if default else 'y/N'}] ").strip().lower()
    except EOFError:  # no usable stdin (an AI agent's shell, a pipe): treat as "no" instead of crashing
        print("(no input available, answering no)")
        return False
    return default if not reply else reply.startswith("y")


def run(cmd, args, cwd=None, env=None, timeout=900, show=True):
    """Run a command. Returns (exit_code, combined_output). Honours --dry-run."""
    shown = " ".join(str(c) for c in cmd)
    if args.dry_run:
        print(f"    DRY RUN: {shown}")
        return 0, ""
    if show:
        print(f"    $ {shown}")
    try:
        proc = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env, capture_output=True, timeout=timeout,
                              stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 127, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    return proc.returncode, decode(proc.stdout + proc.stderr)


def decode(data):
    """WSL writes UTF-16; other tools write UTF-8. Return clean text either way."""
    if b"\x00" in data:
        try:
            return data.decode("utf-16-le", errors="replace").replace("\x00", "")
        except UnicodeDecodeError:
            pass
    return data.decode("utf-8", errors="replace")


def tail(text, lines=6):
    return "\n".join("      " + l for l in text.strip().splitlines()[-lines:])


def npm_cmd(name):
    return shutil.which(f"{name}.cmd" if IS_WINDOWS else name) or shutil.which(name)


# ---------------------------------------------------------------- steps
def check_python(args):
    section("Python")
    v = sys.version_info
    if v < (3, 10):
        record("FAIL", "Python", f"{v.major}.{v.minor} found, 3.10 or newer is required")
        return
    record("OK", "Python", f"{v.major}.{v.minor}.{v.micro}")
    if importlib.util.find_spec("tkinter") is None:
        record("FAIL", "tkinter", "missing; the GUI needs it (Linux: sudo apt install python3-tk)")
    else:
        record("OK", "tkinter")
    if importlib.util.find_spec("tkinterdnd2"):
        record("OK", "tkinterdnd2", "drag and drop in the GUI")
    elif ask("Install tkinterdnd2 (optional, adds drag and drop to the GUI)?", args, default=True):
        code, out = run([sys.executable, "-m", "pip", "install", "--user", "tkinterdnd2"], args)
        record("OK" if code == 0 else "WARN", "tkinterdnd2", "installed" if code == 0 else "install failed\n" + tail(out))
    else:
        record("SKIP", "tkinterdnd2", "optional: pip install tkinterdnd2")


def check_node(args):
    section("Node.js")
    node = shutil.which("node")
    if not node:
        record("FAIL", "Node.js", "not found. Install Node 22 or 24 from https://nodejs.org (needed for Cypress and OmniRoute)")
        return None
    code, out = run(["node", "--version"], args, show=False)
    if args.dry_run:
        out = "v24 (dry run)"
    m = re.match(r"v(\d+)", out.strip())
    major = int(m.group(1)) if m else 0
    if major in (22, 24):
        record("OK", "Node.js", out.strip())
    else:
        record("WARN", "Node.js", f"{out.strip()}: OmniRoute needs Node 22 or 24 (23 is not supported)")
    if not npm_cmd("npm"):
        record("FAIL", "npm", "not found (it ships with Node.js)")
    return major


def make_folders(args):
    section("Folders")
    for rel in ("challenges", "output", "writeups/runs"):
        path = ROOT / rel
        if path.is_dir():
            record("OK", rel)
        elif args.check:
            record("TODO", rel, "missing (python set_up.py creates it)")
        else:
            if not args.dry_run:
                path.mkdir(parents=True, exist_ok=True)
            record("OK", rel, "created")


def setup_env(args):
    section("runner/.env (OmniRoute address and endpoint key)")
    env = RUNNER / ".env"
    example = RUNNER / ".env.example"
    if not env.exists():
        if args.check:
            record("TODO", ".env", "missing (python set_up.py creates it from .env.example)")
            return
        if not args.dry_run:
            shutil.copyfile(example, env)
        record("OK", ".env", "created from .env.example")
    text = env.read_text(encoding="utf-8") if env.exists() else ""
    m = re.search(r"^OMNIROUTE_API_KEY=(.*)$", text, re.M)
    key = (m.group(1).strip() if m else "")
    if key and key != PLACEHOLDER:
        record("OK", "OMNIROUTE_API_KEY", "set (value not shown)")
        return
    new_key = None
    if args.api_key_from_env and os.environ.get("OMNIROUTE_API_KEY"):
        new_key = os.environ["OMNIROUTE_API_KEY"].strip()
    elif not args.check and not args.yes and sys.stdin.isatty():
        print("    Paste your OmniRoute endpoint key (input is hidden). Press Enter to skip.")
        try:
            new_key = getpass.getpass("    key: ").strip() or None
        except (EOFError, KeyboardInterrupt):
            new_key = None
    if new_key and not args.dry_run:
        line = f"OMNIROUTE_API_KEY={new_key}"
        text = re.sub(r"^OMNIROUTE_API_KEY=.*$", lambda _: line, text, flags=re.M) if m else text.rstrip("\n") + "\n" + line + "\n"
        env.write_text(text, encoding="utf-8")
        record("OK", "OMNIROUTE_API_KEY", "saved to runner/.env (value not shown)")
    else:
        record("TODO", "OMNIROUTE_API_KEY", "not set yet. Create an endpoint key in the OmniRoute dashboard, then put it in "
                                           "runner/.env (OMNIROUTE_API_KEY=...) or rerun this script and paste it")


def setup_cypress(args):
    section("Cypress (the browser the web tools use)")
    if args.skip_npm:
        record("SKIP", "tools/web npm install", "--skip-npm")
        return
    npm, npx = npm_cmd("npm"), npm_cmd("npx")
    if not npm or not npx:
        record("FAIL", "tools/web", "npm/npx not found")
        return
    env = os.environ.copy()
    if IS_WINDOWS and "CYPRESS_CACHE_FOLDER" not in env:
        # Same folder runner/web_tools.py uses (Microsoft Store Python cannot see the default AppData cache).
        env["CYPRESS_CACHE_FOLDER"] = str(Path.home() / ".cache" / "cypress")
    if not (WEB / "node_modules" / "cypress").exists():
        if not ask("Run npm install in tools/web (downloads Cypress)?", args, default=True):
            record("TODO", "tools/web npm install", "cd tools/web && npm install")
            return
        code, out = run([npm, "install"], args, cwd=WEB, env=env, timeout=900)
        if code != 0:
            record("FAIL", "tools/web npm install", "failed\n" + tail(out))
            return
    code, out = run([npx, "cypress", "verify"], args, cwd=WEB, env=env, timeout=300, show=not args.check)
    if code == 0:
        record("OK", "Cypress", "binary verified")
        return
    if args.check:
        record("TODO", "Cypress binary", "not installed (python set_up.py downloads it, about 200 MB)")
        return
    # npm may skip Cypress' postinstall script, so fetch the binary explicitly.
    code, out = run([npx, "cypress", "install"], args, cwd=WEB, env=env, timeout=1200)
    code2, out2 = run([npx, "cypress", "verify"], args, cwd=WEB, env=env, timeout=300)
    ok = code == 0 and code2 == 0
    record("OK" if ok else "FAIL", "Cypress", "binary installed and verified" if ok else "install failed\n" + tail(out + out2))


def check_exiftool(args):
    if not IS_WINDOWS:
        return  # on Linux exiftool is checked with the other tools
    section("exiftool (runs natively on Windows)")
    if shutil.which("exiftool"):
        record("OK", "exiftool")
        return
    if args.install_exiftool or ask("Install exiftool with winget?", args):
        code, out = run(["winget", "install", "--id", "OliverBetz.ExifTool", "-e", "--accept-source-agreements",
                         "--accept-package-agreements"], args, timeout=600)
        record("OK" if code == 0 else "WARN", "exiftool", "installed (restart this terminal so PATH updates)" if code == 0 else "winget failed\n" + tail(out))
    else:
        record("TODO", "exiftool", "winget install --id OliverBetz.ExifTool -e   (or --install-exiftool)")


def _missing_linux_tools(args):
    """Return the list of missing tool names, or None if the Linux side cannot be reached."""
    names = list(LINUX_TOOLS) + list(GEM_TOOLS) + ["exiftool"] * (not IS_WINDOWS)
    script = "for t in " + " ".join(names) + "; do command -v $t >/dev/null 2>&1 || echo $t; done"
    # Volatility 3 provides "vol" or "vol3" depending on version; missing only if neither exists.
    vol_script = "command -v vol >/dev/null 2>&1 || command -v vol3 >/dev/null 2>&1 || echo vol"
    if IS_WINDOWS:
        code, out = run(["wsl", "-d", WSL_DISTRO, "--", "bash", "-lc", script], args, timeout=120, show=False)
        if code != 0:
            return None
        _, vol_out = run(["wsl", "-d", WSL_DISTRO, "--", "bash", "-lc", vol_script], args, timeout=30, show=False)
    else:
        missing = [t for t in names if not shutil.which(t)]
        vol_out = "" if shutil.which("vol") or shutil.which("vol3") else "vol"
        return missing + (["vol"] if vol_out else [])
    missing = [l.strip() for l in out.splitlines() if l.strip() in names]
    return missing + (["vol"] if "vol" in vol_out else [])


def setup_linux_tools(args):
    section("Analysis tools (Kali on WSL, or this Linux machine)")
    if IS_WINDOWS:
        code, out = run(["wsl", "-l", "-q"], args, timeout=60, show=False)
        distros = [l.strip().lower() for l in out.splitlines()] if code == 0 else []
        if WSL_DISTRO not in distros:
            record("TODO", "WSL + Kali", "install it from an administrator PowerShell: wsl --install -d kali-linux "
                                         "(then reboot, open Kali once and create a user). This script cannot do that part.")
            return
        record("OK", "WSL + Kali", WSL_DISTRO)
    missing = _missing_linux_tools(args)
    if missing is None:
        record("WARN", "Kali tools", "could not run commands in Kali. Open Kali once, then rerun")
        return
    if not missing:
        record("OK", "Kali tools", "all present")
        return
    apt = sorted({LINUX_TOOLS[t] for t in missing if t in LINUX_TOOLS})
    gems = [GEM_TOOLS[t] for t in missing if t in GEM_TOOLS]
    want_vol = "vol" in missing
    if "exiftool" in missing:
        apt.append("libimage-exiftool-perl")
    record("WARN", "Kali tools", "missing: " + ", ".join(missing))
    plan = apt + (["volatility3 (pip)"] if want_vol else [])
    if not (args.install_kali_tools or ask(f"Install the missing tools in Kali ({' '.join(plan)})?", args)):
        steps = []
        if apt:
            steps.append("sudo apt update && sudo apt install -y " + " ".join(apt))
        if gems:
            steps.append(f"sudo apt install -y ruby ruby-dev build-essential && sudo gem install {' '.join(gems)}")
        if want_vol:
            steps.append("pipx install volatility3 (or: pip install --break-system-packages volatility3)")
        record("TODO", "Kali tools", "rerun with --install-kali-tools, or in Kali: " + "  &&  ".join(steps))
        return
    parts = []
    if apt:
        parts.append("apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y " + " ".join(apt))
    if gems:
        parts.append("DEBIAN_FRONTEND=noninteractive apt-get install -y ruby ruby-dev build-essential "
                     "&& gem install --no-document " + " ".join(gems))
    if want_vol:
        # pipx keeps it out of the system Python; fall back to pip --break-system-packages if pipx is missing.
        parts.append("(command -v pipx || apt-get install -y pipx) && "
                     "(pipx install volatility3 || pip install --break-system-packages --quiet volatility3)")
    script = " && ".join(parts) if parts else "true"
    cmd = (["wsl", "-d", WSL_DISTRO, "-u", "root", "--", "bash", "-lc", script] if IS_WINDOWS
           else ["sudo", "bash", "-lc", script])
    code, out = run(cmd, args, timeout=1800)
    after = _missing_linux_tools(args) if not args.dry_run else []
    record("OK" if code == 0 and not after else "WARN", "Kali tools",
           "installed" if code == 0 and not after else f"still missing: {after}\n" + tail(out))
    check_rockyou(args)


def check_rockyou(args):
    if args.dry_run:
        return
    test = "test -f /usr/share/wordlists/rockyou.txt && echo yes || echo no"
    code, out = (run(["wsl", "-d", WSL_DISTRO, "--", "bash", "-lc", test], args, show=False) if IS_WINDOWS
                 else run(["bash", "-lc", test], args, show=False))
    if "yes" in out:
        record("OK", "rockyou.txt", "present (used by crack_zip)")
    else:
        record("TODO", "rockyou.txt", "optional, for crack_zip: sudo apt install wordlists && sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz")


def setup_omniroute(args):
    section("OmniRoute (the local model gateway)")
    sys.path.insert(0, str(RUNNER))
    try:
        import omniroute_launcher as omni
    except Exception as exc:
        record("FAIL", "omniroute_launcher", f"could not import runner/omniroute_launcher.py: {exc}")
        return
    exe = omni.find_executable()
    if exe:
        record("OK", "omniroute command", exe)
    elif args.install_omniroute or ask("Install OmniRoute globally with npm?", args):
        if not args.omniroute_version:
            print("    Note: no --omniroute-version given, so the latest release is installed. Pinning a version is safer.")
        target = "omniroute" + (f"@{args.omniroute_version}" if args.omniroute_version else "")
        code, out = run([npm_cmd("npm") or "npm", "install", "-g", target], args, timeout=900)
        record("OK" if code == 0 else "FAIL", "omniroute command", "installed" if code == 0 else "npm install -g failed\n" + tail(out))
        exe = omni.find_executable() if code == 0 else None
    else:
        record("TODO", "omniroute command", "npm install -g omniroute   (or --install-omniroute --omniroute-version X)")
    cfg = Path.home() / ".omniroute" / ".env"
    wanted = {"OMNIROUTE_SERVER_HOST": "127.0.0.1", "REQUIRE_API_KEY": "true"}
    if cfg.exists():
        have = cfg.read_text(encoding="utf-8", errors="replace")
        # Like a .env loader: leading spaces are allowed, comments are skipped, the last assignment wins.
        current = {}
        for line in have.splitlines():
            m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
            if m:
                current[m.group(1)] = m.group(2).strip("\"'")
        problems = {k: v for k, v in wanted.items() if current.get(k, "").lower() != v.lower()}
        if not problems:
            record("OK", "OmniRoute lock-down", "listens on 127.0.0.1 and requires an API key")
        elif args.lock_omniroute or ask("Fix ~/.omniroute/.env so OmniRoute listens on 127.0.0.1 and requires an API key?", args):
            if not args.dry_run:
                lines = have.splitlines()
                for key, value in problems.items():
                    pattern = re.compile(rf"^(\s*){key}\s*=.*$")
                    hits = [i for i, l in enumerate(lines) if pattern.match(l)]
                    if hits:  # replace every existing assignment in place, so no stale duplicate can win
                        for i in hits:
                            lines[i] = pattern.sub(lambda m: f"{m.group(1)}{key}={value}", lines[i])
                    else:
                        lines.append(f"{key}={value}")
                cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
            record("OK", "OmniRoute lock-down", "fixed " + ", ".join(problems) + "; restart OmniRoute for it to apply")
        else:
            record("TODO", "OmniRoute lock-down", "set in ~/.omniroute/.env: " + ", ".join(f"{k}={v}" for k, v in problems.items()))
    else:
        record("TODO", "OmniRoute lock-down", "~/.omniroute/.env does not exist yet. Start OmniRoute once (omniroute --no-open), "
                                              "then rerun with --lock-omniroute")
    if omni.is_up():
        record("OK", "OmniRoute running", "answering on " + "%s:%s" % omni.host_port())
    elif exe and not args.check and (args.start_omniroute or ask("Start OmniRoute now?", args)):
        ok, msg = omni.ensure_running(lambda m: print("    " + m)) if not args.dry_run else (True, "dry run")
        record("OK" if ok else "WARN", "OmniRoute running", msg)
    else:
        record("TODO" if exe else "SKIP", "OmniRoute running", "not running (the GUI starts it for you)")
    record("TODO", "OmniRoute dashboard", "by hand: open http://localhost:20128, log in, add provider keys, create an "
                                          "endpoint API key, build a combo (strategy: priority). See runner/OMNIROUTE_SETUP.md")


def build_launcher(args):
    section("Desktop launcher")
    if not IS_WINDOWS:
        record("SKIP", "launcher", "Windows only; start the GUI with: python runner/gui.py")
        return
    exe = ROOT / "CTF Agent.exe"
    if args.skip_exe:
        record("SKIP", "launcher", "--skip-exe")
    elif exe.exists():
        record("OK", "CTF Agent.exe", "already built")
    elif args.check:
        record("TODO", "CTF Agent.exe", "not built (python set_up.py builds it with the C# compiler that ships with Windows)")
    else:
        code, out = run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ROOT / "tools" / "launcher" / "build.ps1"], args)
        record("OK" if code == 0 else "WARN", "CTF Agent.exe", "built" if code == 0 else "build failed; use runner\\run_gui.bat\n" + tail(out))
    if (args.shortcut or ask("Put a 'CTF Agent' shortcut on your Desktop?", args)) and (exe.exists() or args.dry_run):
        ps = ("$d=[Environment]::GetFolderPath('Desktop');$s=(New-Object -ComObject WScript.Shell).CreateShortcut(\"$d\\CTF Agent.lnk\");"
              f"$s.TargetPath='{exe}';$s.WorkingDirectory='{ROOT}';$s.Save()")
        code, out = run(["powershell", "-NoProfile", "-Command", ps], args)
        record("OK" if code == 0 else "WARN", "Desktop shortcut", "created" if code == 0 else tail(out))


def verify_repo(args):
    section("Compile check")
    files = sorted(str(p) for p in RUNNER.glob("*.py"))
    code, out = run([sys.executable, "-m", "py_compile", *files], args, show=False)
    record("OK" if code == 0 else "FAIL", "runner/*.py", "all compile" if code == 0 else tail(out))


def summary():
    print("\n== Summary")
    counts = {}
    for status, _, _ in RESULTS:
        counts[status] = counts.get(status, 0) + 1
    print("   " + ", ".join(f"{n} {s}" for s, n in sorted(counts.items())))
    todo = [(n, d) for s, n, d in RESULTS if s in ("TODO", "WARN", "FAIL")]
    if todo:
        print("\nStill to do:")
        for name, detail in todo:
            print(f"  - {name}: {detail.splitlines()[0] if detail else ''}")
    print("\nNext: python runner/gui.py  (or run runner\\run_gui.bat / CTF Agent.exe). See README.md and AI_set_up.md.")
    return 1 if any(s == "FAIL" for s, _, _ in RESULTS) else 0


def main():
    p = argparse.ArgumentParser(description="Set up Project Cypress (see the top of this file).")
    p.add_argument("--check", action="store_true", help="only report, change nothing")
    p.add_argument("--dry-run", action="store_true", help="print the commands instead of running them")
    p.add_argument("--yes", action="store_true", help="do all safe repo-local steps without asking")
    p.add_argument("--skip-npm", action="store_true", help="skip npm install and the Cypress download")
    p.add_argument("--skip-exe", action="store_true", help="skip building CTF Agent.exe")
    p.add_argument("--shortcut", action="store_true", help="create a Desktop shortcut to CTF Agent.exe")
    p.add_argument("--install-omniroute", action="store_true", help="npm install -g omniroute")
    p.add_argument("--omniroute-version", help="version to install (recommended: pin one)")
    p.add_argument("--lock-omniroute", action="store_true", help="add the 127.0.0.1 + API key lines to ~/.omniroute/.env")
    p.add_argument("--start-omniroute", action="store_true", help="start OmniRoute if it is not running")
    p.add_argument("--install-kali-tools", action="store_true", help="apt install the missing analysis tools in Kali")
    p.add_argument("--install-exiftool", action="store_true", help="winget install exiftool (Windows)")
    p.add_argument("--api-key-from-env", action="store_true", help="read OMNIROUTE_API_KEY from the environment into runner/.env")
    args = p.parse_args()
    if args.check:
        print("Check mode: nothing will be changed.")
    check_python(args)
    check_node(args)
    make_folders(args)
    setup_env(args)
    setup_cypress(args)
    check_exiftool(args)
    setup_linux_tools(args)
    setup_omniroute(args)
    build_launcher(args)
    verify_repo(args)
    return summary()


if __name__ == "__main__":
    sys.exit(main())
