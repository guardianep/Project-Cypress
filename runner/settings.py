"""User settings shared by the GUI and the agent. Stored in runner/settings.json (git ignored).

load() always returns a complete, validated dict, so a missing, old or hand-edited file can never
break a run. The agent reads it at the start of each run; the GUI reads it at start-up and after Save.
"""
import json
import os
from pathlib import Path

PATH = Path(__file__).parent / "settings.json"
MODES = ("ctf", "recon", "blue", "red")

# (key, label shown in the Settings window, tool names that the key turns off)
TOOL_GROUPS = [
    ("files", "File analysis tools (file, strings, objdump, zip, steghide, jadx ...)",
     ["list_files", "read_file", "run_tool", "crack_zip", "extract_steghide", "extract_zip",
      "decompile_java", "extract_plain_zip", "try_steghide"]),
    ("python_tools", "Built-in helpers (read_range, grep_files, file_hashes, checksec, notes, decode, hash_identify, rsa_solve)",
     ["read_range", "grep_files", "file_hashes", "checksec", "notes", "decode", "hash_identify", "rsa_solve"]),
    ("pcap", "pcap: network capture analysis (tshark)", ["pcap"]),
    ("memory", "memory: memory-dump analysis (Volatility 3)", ["memory"]),
    ("disk", "disk: disk-image analysis (Sleuth Kit)", ["disk"]),
    ("r2_run", "r2_run: static binary analysis (radare2, read-only)", ["r2_run"]),
    ("gdb_static", "gdb_static: static binary inspection (gdb; never runs the program)", ["gdb_static"]),
    ("stegseek_crack", "stegseek_crack: fast steghide passphrase cracking", ["stegseek_crack"]),
    ("john_crack", "john_crack: password/archive cracking (John the Ripper)", ["john_crack"]),
    ("nmap_scan", "nmap_scan: port/service scan of the CTF target (CTF mode only)", ["nmap_scan"]),
    ("ffuf_scan", "ffuf_scan: hidden-path discovery on the CTF target (CTF mode only)", ["ffuf_scan"]),
    ("security_headers", "security_headers: check HSTS/CSP/X-Frame-Options/cookie flags on a response", ["security_headers"]),
    ("tls_info", "tls_info: check the TLS version, cipher and certificate", ["tls_info"]),
    ("tech_fingerprint", "tech_fingerprint: guess the stack (CMS/framework) from a response", ["tech_fingerprint"]),
    ("http_fetch", "http_fetch: read pages, headers and scripts", ["http_fetch"]),
    ("http_download", "http_download: save, hash and scan a script", ["http_download"]),
    ("cypress_inspect", "cypress_inspect: real browser through Cypress", ["cypress_inspect"]),
    ("cloak_check", "cloak_check: compare answers for different user agents", ["cloak_check"]),
    ("sample_page", "sample_page: repeat a fetch to see what changes", ["sample_page"]),
    ("c2", "Caldera / Sliver lab tools", [
        "caldera_list_adversaries", "caldera_list_operations", "caldera_request_operation",
        "sliver_list_sessions", "sliver_list_jobs", "sliver_list_implants",
        "sliver_request_listener", "sliver_request_implant"]),
]
GROUP_KEYS = [g[0] for g in TOOL_GROUPS]

DEFAULTS = {
    "start_omniroute": True,          # start OmniRoute when the window opens
    "stop_omniroute_on_close": False,  # stop it on close, only if this window started it
    "default_mode": "ctf",
    "clear_log_on_run": True,
    "open_report_when_done": False,
    "confirm_new_hosts": True,        # ask "do you own or have permission?" before a web run on a new host
    "trusted_hosts": [],
    "model": "",                      # empty = the built-in model list in agent.py
    "max_steps": 20,
    "max_hosts": 5,                   # hosts a web run may reach, redirect targets included
    "log_font_size": 10,
    "disabled_tools": [],             # group keys from TOOL_GROUPS
}


def _int(value, low, high, default):
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def validate(raw):
    """Merge raw (possibly partial or wrong-typed) data over the defaults."""
    raw = raw if isinstance(raw, dict) else {}
    s = dict(DEFAULTS)
    for key in ("start_omniroute", "stop_omniroute_on_close", "clear_log_on_run",
                "open_report_when_done", "confirm_new_hosts"):
        if isinstance(raw.get(key), bool):
            s[key] = raw[key]
    if raw.get("default_mode") in MODES:
        s["default_mode"] = raw["default_mode"]
    if isinstance(raw.get("model"), str):
        s["model"] = raw["model"].strip()
    s["max_steps"] = _int(raw.get("max_steps", s["max_steps"]), 3, 100, DEFAULTS["max_steps"])
    s["max_hosts"] = _int(raw.get("max_hosts", s["max_hosts"]), 1, 20, DEFAULTS["max_hosts"])
    s["log_font_size"] = _int(raw.get("log_font_size", s["log_font_size"]), 7, 20, DEFAULTS["log_font_size"])
    for key in ("trusted_hosts", "disabled_tools"):
        if isinstance(raw.get(key), list):
            s[key] = [x for x in raw[key] if isinstance(x, str)]
    s["trusted_hosts"] = sorted({h.strip().lower() for h in s["trusted_hosts"] if h.strip()})
    s["disabled_tools"] = [k for k in s["disabled_tools"] if k in GROUP_KEYS]
    return s


def load():
    try:
        return validate(json.loads(PATH.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return dict(DEFAULTS)


def save(data):
    clean = validate(data)
    tmp = PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(clean, indent=2), encoding="utf-8")
    os.replace(tmp, PATH)  # a crash mid-write never leaves a broken settings file
    return clean


def disabled_tool_names(s=None):
    """Names of the tools the settings turn off."""
    s = s if s is not None else load()
    off = set(s.get("disabled_tools", []))
    return {name for key, _, names in TOOL_GROUPS if key in off for name in names}
