"""Active network enumeration tools: nmap and ffuf. These run against the one host the CTF challenge
prompt names, and only in CTF mode -- never in recon/blue/red mode, which investigate a third-party
site the user does not own and must stay passive. See CLAUDE.md "CTF mode vs recon mode" for why.

Host scope is read from web_tools (_hosts), set by agent.py from a URL in the prompt or a bare
host:port / "nc host port" network target. Nothing here accepts a host the agent did not already see
named in the prompt and record as in scope, and loopback/this-machine's-own-services are always refused
regardless of scope, so a stray port number in a prompt can never point these tools at the user's own
OmniRoute/Caldera/Sliver/GUI processes.
"""
import ipaddress
import re
import socket
from urllib.parse import urlsplit as _urlsplit

from tools import IS_WINDOWS, NO_WINDOW, _linux_path, _run, _safe_path
from linux_tools import _have, _missing, _wsl
import web_tools

DIRB_COMMON = "/usr/share/wordlists/dirb/common.txt"  # ships with Kali by default; small (~4.6k words)
_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "[::1]"}


def _is_loopback_or_private_infra(host):
    """True for localhost and the loopback range. This machine's own services (OmniRoute, Caldera,
    Sliver, this GUI) all listen on loopback, so refusing it outright -- even if a prompt mentions a
    port like 31337 or 20128 -- can never redirect these tools at the user's own infrastructure."""
    h = (host or "").strip().lower().strip("[]")
    if h in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        pass
    try:
        # A hostname that merely resolves to loopback (e.g. a /etc/hosts entry pointing at 127.0.0.1).
        return ipaddress.ip_address(socket.gethostbyname(h)).is_loopback
    except (socket.gaierror, ValueError, OSError):
        return False


def _check_host(host):
    """Common guard for both tools. Returns an error string, or '' if the host may be touched."""
    host = (host or "").strip()
    if not host:
        return "no host given"
    if _is_loopback_or_private_infra(host):
        return (f"refused: {host} is loopback / this machine. This tool never scans localhost or the "
                "programs running on it (OmniRoute, Caldera, Sliver, this GUI), regardless of scope.")
    if not web_tools.host_in_scope(host):
        allowed = ", ".join(sorted(web_tools.allowed_hostnames())) or "(none set)"
        return f"refused: {host} is not the CTF target named in this run's prompt. In scope: {allowed}"
    return ""


# ------------------------------------------------------------------ nmap
NMAP_MODES = {
    "quick": ["-T4", "-F"],                       # top 100 ports, fast
    "full": ["-T4", "-p-", "--max-retries", "2"],  # all 65535 ports
    "service": ["-T4", "-sV"],                    # service/version detection on given/default ports
}


def nmap_scan(host, mode="quick", ports=None):
    """Scan the CTF target's ports with nmap. mode: 'quick' (top 100 ports, fast), 'full' (all 65535
    ports, slower), 'service' (version detection; give ports, e.g. '22,80,443' or '1-1000', or it scans
    nmap's default set). CTF mode only; the host must be the one named in the challenge prompt."""
    err = _check_host(host)
    if err:
        return err
    mode = (mode or "quick").lower()
    if mode not in NMAP_MODES:
        return f"mode not allowed. Allowed: {', '.join(NMAP_MODES)}"
    if not _have("nmap"):
        return _missing("nmap", "nmap")
    if ports is not None and not re.fullmatch(r"[\d,\-]{1,64}", str(ports)):
        return "ports must look like '22,80,443' or '1-1000'"
    args = ["nmap"] + NMAP_MODES[mode]
    if ports and mode != "full":
        args += ["-p", str(ports)]
    args.append(host)
    return _run(_wsl(*args), "nmap", timeout=1800)


# ------------------------------------------------------------------ ffuf
_METHOD_OK = {"GET", "POST", "HEAD"}


def ffuf_scan(url, wordlist=None, extensions=None, method="GET"):
    """Discover hidden paths on the CTF target with ffuf. url must include FUZZ where the wordlist
    entries go, e.g. 'http://target.example/FUZZ' (or just the base URL, and FUZZ is appended for you).
    wordlist: a challenge-local file, or the default (dirb's common.txt, ~4600 entries). extensions:
    e.g. '.php,.txt,.bak' to also try each word with those suffixes. No recursion; rate-limited.
    CTF mode only; the host must be the one named in the challenge prompt."""
    if not _have("ffuf"):
        return _missing("ffuf", "ffuf")
    target = url if "FUZZ" in (url or "") else (url or "").rstrip("/") + "/FUZZ"
    host = _urlsplit(target).hostname
    err = _check_host(host)
    if err:
        return err
    method = (method or "GET").upper()
    if method not in _METHOD_OK:
        return f"method not allowed. Allowed: {', '.join(_METHOD_OK)}"
    wl_path = _linux_path(_safe_path(wordlist)) if wordlist else DIRB_COMMON
    args = ["ffuf", "-u", target, "-w", wl_path, "-X", method,
            "-mc", "200,204,301,302,307,401,403", "-recursion-depth", "0", "-rate", "40", "-t", "20", "-s"]
    if extensions:
        if not re.fullmatch(r"\.[A-Za-z0-9]{1,10}(,\.[A-Za-z0-9]{1,10}){0,9}", str(extensions)):
            return "extensions must look like '.php,.txt,.bak'"
        args += ["-e", str(extensions)]
    out = _run(_wsl(*args), "ffuf", timeout=600)
    lines = [l for l in out.splitlines() if l.strip()]
    return (f"{len(lines)} result(s) for {target}:\n" + "\n".join(lines[:200])) if lines else \
        f"no results for {target} (nothing in {wl_path} matched)"
