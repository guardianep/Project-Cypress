"""Small client for a Sliver C2 server in your own lab.

Verified against the installed binaries in Kali WSL: sliver-server and sliver-client
v1.7.9 (sliver-client version). Sliver has no simple REST API like Caldera; instead this
shells out to `sliver-client --config <profile> --rc <script>`, which connects over mTLS
to the server named in the operator profile and runs console commands non-interactively.

Setup (do this yourself, once, with the Sliver daemon running in Kali WSL):
    sliver-server operator -n <your-name> -l 127.0.0.1 -p 31337 -s ~/.sliver/configs/lab.cfg
This writes an operator profile containing a private key. Never commit it, paste it into
chat, or copy it outside the lab machine.

Config (environment variables, never committed):
  SLIVER_CONFIG       path to the operator .cfg file produced above
  SLIVER_WSL_DISTRO    default kali-linux (the config path below is resolved inside WSL)
  SLIVER_ALLOW_REMOTE=1  only if you really need a non-loopback lhost (see ADVERSARY_LAB.md)

Safety model (mirrors caldera_client.py):
  - Refuses to run against a config whose lhost is not loopback/private, unless
    SLIVER_ALLOW_REMOTE=1 is set.
  - list_sessions / list_jobs / list_implants are read-only and safe to call from anywhere,
    including the CTF agent, once someone decides to wire them in.
  - generate_implant and start_listener change state on the C2 server. Both require
    confirm=True from a human-driven call. The LLM agent must never call these; nothing
    in this module calls them automatically, and nothing in the repo wires them into
    agent.py or tools.py. Adding that wiring is a separate decision, not part of this file.
"""
import json
import os
import subprocess
import tempfile

DISTRO = os.environ.get("SLIVER_WSL_DISTRO", "kali-linux")


def _config_path():
    path = os.environ.get("SLIVER_CONFIG", "")
    if not path:
        raise RuntimeError("Set SLIVER_CONFIG to your operator profile path (see ADVERSARY_LAB.md).")
    return path


def _read_profile_lhost(path):
    """Operator profiles are JSON with the server address under 'lhost'."""
    cat = _wsl(f"cat {_shquote(path)}")
    if cat.returncode != 0:
        raise RuntimeError(f"Could not read Sliver config {path} inside WSL: {cat.stderr.strip()}")
    try:
        data = json.loads(cat.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Sliver config {path} is not valid JSON: {exc}") from None
    return data.get("lhost", "")


def _is_private(host):
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    import ipaddress
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # hostnames are refused unless SLIVER_ALLOW_REMOTE=1
    return ip.is_private or ip.is_loopback


def _check_scope(path):
    allow_remote = os.environ.get("SLIVER_ALLOW_REMOTE") == "1"
    host = _read_profile_lhost(path)
    if not allow_remote and not _is_private(host):
        raise RuntimeError(f"Refusing non-private Sliver server host {host!r} in {path}. See ADVERSARY_LAB.md.")


def _shquote(s):
    return "'" + s.replace("'", "'\\''") + "'"


def _wsl(cmd, timeout=60):
    return subprocess.run(["wsl", "-d", DISTRO, "--", "bash", "-lc", cmd],
                           capture_output=True, text=True, timeout=timeout)


def _run_rc(commands, timeout=30):
    """Run a short list of console commands non-interactively and return combined output."""
    path = _config_path()
    _check_scope(path)
    rc_text = "\n".join(commands) + "\nexit\n"
    # Write the rc script on the Windows side, then hand it to sliver-client inside WSL
    # via a path translated through wslpath, so no command text has to survive quoting twice.
    with tempfile.NamedTemporaryFile("w", suffix=".sliverrc", delete=False) as f:
        f.write(rc_text)
        win_path = f.name
    try:
        wsl_rc = _wsl(f"wslpath {_shquote(win_path)}").stdout.strip()
        wsl_cfg = path if path.startswith("/") else _wsl(f"wslpath {_shquote(path)}").stdout.strip()
        result = _wsl(
            f"sliver-client --config {_shquote(wsl_cfg)} --rc {_shquote(wsl_rc)}",
            timeout=timeout,
        )
        if result.returncode != 0:
            raise RuntimeError(f"sliver-client exited {result.returncode}: {result.stderr.strip() or result.stdout.strip()}")
        return result.stdout
    finally:
        try:
            os.unlink(win_path)
        except OSError:
            pass


def list_sessions():
    """Active sessions on the server. Read-only."""
    return _run_rc(["sessions"])


def list_jobs():
    """Listener jobs running on the server. Read-only."""
    return _run_rc(["jobs"])


def list_implants():
    """Implant profiles generated on the server. Read-only."""
    return _run_rc(["implants"])


def start_listener(kind, lhost="127.0.0.1", lport=None, confirm=False):
    """Start a listener (e.g. kind='mtls'). Changes server state.

    Only call this after a human reviews and approves it (confirm=True). Never call this
    from the LLM agent loop.
    """
    if not confirm:
        raise RuntimeError("start_listener requires confirm=True from a human-driven call.")
    if not _is_private(lhost) and os.environ.get("SLIVER_ALLOW_REMOTE") != "1":
        raise RuntimeError(f"Refusing non-private listener host {lhost!r}. See ADVERSARY_LAB.md.")
    cmd = f"{kind} --lhost {lhost}" + (f" --lport {lport}" if lport else "")
    return _run_rc([cmd])


def generate_implant(name, os_name, arch, c2_url, confirm=False):
    """Generate an implant binary on the server. Changes server state.

    Only call this after a human reviews and approves it (confirm=True). Never call this
    from the LLM agent loop.
    """
    if not confirm:
        raise RuntimeError("generate_implant requires confirm=True from a human-driven call.")
    cmd = f"generate --os {os_name} --arch {arch} --mtls {c2_url} --name {name} --save /tmp"
    return _run_rc([cmd])


if __name__ == "__main__":
    import sys
    actions = {"sessions": list_sessions, "jobs": list_jobs, "implants": list_implants}
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        print("usage: python sliver_client.py sessions | jobs | implants")
        sys.exit(1)
    print(actions[sys.argv[1]]())
