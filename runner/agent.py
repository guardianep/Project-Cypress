"""CTF agent loop: the model picks tools, we run them, feed results back, until it reports a flag."""
import json
import re
import sys
import urllib.error
import urllib.request

from config import OMNIROUTE_API_KEY, OMNIROUTE_BASE_URL
from tools import (
    CHALLENGES_DIR, crack_zip, decompile_java, extract_plain_zip, extract_steghide, extract_zip,
    find_flags, list_files, read_file, run_tool, try_steghide,
)
import web_tools
from web_tools import (
    cloak_check, cypress_inspect, http_download, http_fetch, pin_url, sample_page, security_headers,
    set_scope, tech_fingerprint, tls_info,
)
from analysis_tools import (
    checksec, decode, file_hashes, grep_files, hash_identify, notes, read_range, reset_notes, rsa_solve,
)
# Tools that run external programs in Kali (WSL on Windows). Importing this never fails even if the
# programs are not installed -- each tool checks for its own program and returns a short message if
# it is missing, same as every tool in tools.py.
from linux_tools import disk, gdb_static, john_crack, memory, pcap, r2_run, stegseek_crack
# Active enumeration (nmap/ffuf). CTF mode only -- never offered in recon/blue/red mode. See net_tools.py.
from net_tools import ffuf_scan, nmap_scan

# Optional C2 lab tools. Only present if the operator has configured them (see
# ADVERSARY_LAB.md); the agent gets read-only status calls directly, and can only
# *request* a state-changing action -- a human must approve it in the GUI before
# anything runs. See c2_queue.py.
try:
    import caldera_client
except Exception:
    caldera_client = None
try:
    import sliver_client
except Exception:
    sliver_client = None
try:
    import c2_queue
except Exception:
    c2_queue = None

# Combo names (or model IDs) to try in order. If one fails, the next one is used.
try:
    import settings as app_settings  # user settings from the GUI (runner/settings.json)
except Exception:
    app_settings = None
import web_tools as _web

MODELS = ["free-stack"]  # freAI still routes through the broken Antigravity provider; free-stack confirmed working 2026-12-01
_DEFAULT_MODELS = list(MODELS)
MAX_STEPS = 20  # the Settings window can change it; _solve() reads it at the start of each run
_DISABLED = set()  # tool names turned off in Settings; set by _solve()
LAST_MODEL = None  # name of the model that sent the latest reply
LOG_PATH = None  # set by start_run_log
STEPS = []  # tool calls of the current run, used for the end-of-run report

SYSTEM = (
    "You are a CTF solver. Inspect the challenge files with the tools, one step at a time. "
    "When you find the flag, call report_flag with the exact flag text. "
    "Only work on the files in the challenge folder. "
    "Before you call report_flag, double check the value. If it looks like a congratulations "
    "or success message (for example Gratz, Congrats, Correct, Well done, You win), it is probably "
    "a message the program prints, not the flag. Go back and find the value the program compares the input against."
)

WEB_SYSTEM = (
    "You are a CTF solver working on ONE web challenge at {url}. Work only on that site, using http_fetch "
    "(raw source, scripts, robots.txt, headers, API endpoints) and cypress_inspect (when the page needs "
    "JavaScript or clicks). Look in page source, comments, JS, cookies, storage, console output and API "
    "responses for the flag. The flag can be on a page the site redirects to: http_fetch follows redirects "
    "to other hosts, so read the final page, its headers and its scripts too. "
    "Fetch every in-scope script the page loads before drawing conclusions, and "
    "state only what the fetched evidence supports. Hosts that are out of scope cannot be fetched: list them "
    "as findings instead of guessing what they do. Do not look at, list or open local challenge files: they belong to other "
    "challenges and are unrelated to this run. When you find the flag, call report_flag with the exact flag text. "
    "Before you call report_flag, double check the value."
)

# Tools that touch the local challenges folder. They are removed from web runs.
FILE_TOOLS = {
    "list_files", "read_file", "run_tool", "crack_zip", "extract_steghide", "extract_zip",
    "decompile_java", "extract_plain_zip", "try_steghide",
    # Pure-Python helpers (analysis_tools.py)
    "read_range", "grep_files", "file_hashes", "checksec", "notes", "decode", "hash_identify", "rsa_solve",
    # External programs in Kali (linux_tools.py). gdb_static and r2_run never run the challenge binary.
    "pcap", "memory", "disk", "r2_run", "gdb_static", "stegseek_crack", "john_crack",
}
# Phrases in the prompt that switch local files back on for a run that also has a URL.
_FILES_OK_RE = re.compile(
    r"\b(challenges?\s+(folder|files?)|local\s+files?|files?\s+too|"
    r"also\s+(use|check|read|look\s+at)\s+(the\s+)?files?)\b", re.I)
WEB_ONLY = False  # set by _solve(): True when the prompt has a URL and does not ask for local files

# Recon mode: a web prompt about investigating a site (blue team, IOCs) has no flag to find.
RECON_SYSTEM = (
    "You are a blue team analyst doing PASSIVE reconnaissance of ONE website: {url}. There is no flag. "
    "Your goal is a findings report: indicators of compromise (domains and hosts, the redirect chain with "
    "each hop's URL and parameters, ID and token formats, script URLs with their sha256, server stack from "
    "headers, language and kit hints) and what each one suggests. Rules: only fetch URLs the site itself "
    "links to, loads or redirects to, starting from the given URL. Do NOT guess paths (no /.env, /flag, "
    "/admin, /api probing), do not submit forms and do not try to log in. Use http_fetch for pages, "
    "http_download for each script (it saves the file, hashes it and scans it locally, so you do not page "
    "big files), and cypress_inspect only if the page needs JavaScript. If cypress_inspect and http_fetch "
    "disagree (status, content), report that as a finding. State only what fetched evidence supports and "
    "label guesses as guesses. Hosts outside the site cannot be fetched: list them. A cloak check "
    "(same URL with four user agents) is run for you first; compare it with what cypress_inspect sees. "
    "Report indicators only: no generic filler such as framework names, CDN or DDoS-protection remarks, "
    "and do not list common services (Google, Cloudflare, jsDelivr .net, share links) as attacker "
    "infrastructure; do flag lookalike domains. Describe tracking precisely: a random ID kept in "
    "localStorage is a visitor ID, not fingerprinting; use that word only if the code shows canvas, WebGL, "
    "audio or hardware/user-agent hashing. Do not call a redirect target the 'primary destination' unless "
    "the evidence shows it is the main path. integrity=sha512-... values on third-party scripts are "
    "not indicators. Copy URLs exactly from the prompt or from fetched pages; never retype a long random "
    "path from memory. A redirect target found only inside a script is unverified. "
    "The tool builds the indicator tables itself and appends them to the report, so do not repeat them. "
    "When done, call report_findings once with a short analyst summary (6 to 12 sentences): what the site "
    "does, the evidence for each claim, what is unverified, and what to check next. Use sample_page once if "
    "the page content or redirect target might vary between visits."
)
_RECON_RE = re.compile(r"\b(recon\w*|blue\s*team|iocs?|indicators?|osint|threat\s*intel\w*)\b", re.I)
RECON = False  # set by _solve(): True only for recon/blue/red -- passive-only, hides active/C2 tools
FINDINGS_MODE = False  # set by _solve(): True for recon/blue/red AND pentest -- ends with report_findings,
                       # not report_flag. RECON implies FINDINGS_MODE; pentest is FINDINGS_MODE without RECON.
_findings_rejects = 0  # how many too-short report_findings calls were sent back this run

# Pentest mode: like CTF mode's full tool access (including nmap_scan/ffuf_scan), but for a target you
# own or are explicitly authorized to test rather than a flag to find. Only ever entered by the GUI's
# explicit [mode: pentest] tag -- never auto-detected from free text, since it is the most permissive
# mode and should require a deliberate choice, not an incidental keyword match.
PENTEST_SYSTEM = (
    "You are doing an authorized security assessment of ONE target: {url}. The person running this has "
    "told you they own it or are explicitly authorized to test it. There is no flag. Actively assess it: "
    "use http_fetch, cypress_inspect, security_headers, tls_info and tech_fingerprint to read what it "
    "serves, and nmap_scan and ffuf_scan to actively probe ports and hidden paths -- unlike a passive "
    "recon run, path discovery and active checks are exactly what this mode is for. Stay on the one host "
    "named (nmap_scan/ffuf_scan refuse anything else, including localhost, automatically). Do not guess "
    "at credentials, submit forms, or try to log in -- enumerate and identify exposure, don't attempt to "
    "break into anything. Build a structured findings report: for each issue, state what it is, the "
    "evidence for it, a severity (low/medium/high), and a concrete remediation step. The tool appends a "
    "table of hosts, downloads, redirects and tokens it collected automatically; do not repeat those "
    "verbatim, reference them. When you are done, call report_findings once with the full report."
)


def _collect_iocs():
    """Indicator tables built in code from the tool results, so a weak model cannot blank the report."""
    import urllib.parse
    hosts, files, hops, tokens, cloak, src_redirects, fragments = {}, [], [], [], [], [], {}
    host_re = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9-]+)*\.[a-z]{2,}$")
    for s in STEPS:
        res = s["result"]
        for line in res.splitlines():
            if re.match(r"^'.+' x\d+, first:", line):
                continue  # keyword snippets are cut mid-string, so URLs in them can be truncated
            for u in re.findall(r"https?://[^\s\"'<>\\)]{4,200}", line):
                h = (urllib.parse.urlsplit(u).hostname or "").lower()
                if h and h not in ("127.0.0.1", "localhost") and host_re.match(h):
                    tld = h.rsplit(".", 1)[-1]
                    if len(tld) == 2 or tld in _COMMON_TLDS:
                        hosts[h] = hosts.get(h, 0) + 1
                    else:
                        # e.g. hm.baid: a URL the script builds from pieces, cut off in the source
                        fragments[h] = fragments.get(h, 0) + 1
            m = re.search(r"source redirect \(UNVERIFIED, not followed\): (.+)", line)
            if m:
                src_redirects.append(m.group(1).strip()[:400])
            if "followed redirect to" in line or "redirect NOT followed" in line or line.startswith("Location:"):
                hops.append(line.strip()[:300])
            m = re.search(r"Cloudflare Web Analytics token: (\w+)", line)
            if m:
                tokens.append(m.group(1))
            # Also catch it in rendered HTML from cypress_inspect (single or double quotes, or &quot;).
            tokens += re.findall(r"token(?:\"|&quot;|')?\s*:\s*(?:\"|&quot;|')?([0-9a-f]{32})", line)
        if s["tool"] == "cloak_check":
            cloak.append(res)
        if s["tool"] == "http_download":
            url = re.search(r"^GET (\S+) -> (\d+)", res, re.M)
            size = re.search(r"^bytes: (\d+)", res, re.M)
            digest = re.search(r"^sha256: (\w+)", res, re.M)
            if url and digest:
                files.append((url.group(1), url.group(2), size.group(1) if size else "?", digest.group(1)))
    groups = {"review": [], "lookalike": [], "common": []}
    for h, n in sorted(hosts.items(), key=lambda kv: -kv[1]):
        groups[_classify_host(h)].append(f"- {h} ({n}x)")
    out = ["### Hosts to review (not a known common service)", ""] + (groups["review"][:40] or ["- (none)"])
    out += ["", "### Possible lookalikes of well-known brands (check WHOIS before concluding anything)", ""]
    out += groups["lookalike"] or ["- (none)"]
    out += ["", "### Common services seen (usually not attacker infrastructure)", ""] + (groups["common"][:25] or ["- (none)"])
    out += ["", "### Downloaded files", ""]
    out += [f"- {u} -> HTTP {st}, {sz} bytes, sha256 {d}" for u, st, sz, d in files] or ["- (none)"]
    out += ["", "### Redirects and Location headers seen on the wire", ""]
    out += [f"- {h}" for h in dict.fromkeys(hops)] or ["- (none observed)"]
    out += ["", "### Redirect targets written in page source or scripts (UNVERIFIED, not followed; query decoded)", ""]
    out += [f"- {r}" for r in dict.fromkeys(src_redirects)] or ["- (none found)"]
    out += ["", "### Possible truncated hosts (a script builds the URL from pieces; not confirmed as hosts)", ""]
    out += [f"- {h}" for h in sorted(fragments)] or ["- (none)"]
    out += ["", "### Cloudflare Web Analytics tokens (zone-level pivot)", ""]
    out += [f"- {t}" for t in dict.fromkeys(tokens)] or ["- (none)"]
    out += ["", "### Cloak check (same URL, different user agents)", ""]
    out += cloak or ["(not run)"]
    return "\n".join(out)


_COMMON_TLDS = {
    "com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "xyz", "top", "club", "site", "online",
    "shop", "store", "app", "dev", "io", "ai", "cloud", "live", "link", "click", "work", "icu", "vip", "fun",
    "pro", "tech", "website", "space", "life", "world", "today", "news", "media", "email", "name", "mobi",
    "asia", "tel", "cyou", "bond", "sbs", "rest", "cfd", "monster", "buzz", "ink", "wiki", "page", "one",
}
_COMMON_SUFFIXES = (
    "jsdelivr.net", "cloudflare.com", "cloudflareinsights.com", "googletagmanager.com", "google-analytics.com",
    "google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "t.me", "wa.me", "line.me",
    "baidu.com", "w3.org", "cdnjs.cloudflare.com", "unpkg.com", "jquery.com", "bootstrapcdn.com",
    "fontawesome.com", "facebook.com", "twitter.com", "x.com", "youtube.com", "sweetalert2.github.io",
)
_BRANDS = ("jsdelivr", "cloudflare", "google", "gstatic", "facebook", "microsoft", "amazon", "paypal", "apple")


def _classify_host(h):
    if any(h == s or h.endswith("." + s) for s in _COMMON_SUFFIXES):
        return "common"
    if any(b in h for b in _BRANDS):
        return "lookalike"
    return "review"


# The GUI mode buttons put "[mode: x]" at the start of the prompt. A mode changes the objective and
# how findings are written up. It never adds tools, widens scope or allows path guessing.
_MODE_RE = re.compile(r"\[mode:\s*(ctf|recon|blue|red|pentest)\]", re.I)
_MODE_FRAMING = {
    "recon": "Write the findings as a neutral indicator table.",
    "blue": ("Write the findings for a defender: for each indicator give severity, a detection or blocking "
             "idea (domain or URL patterns, headers, log signatures) and a recommended next step."),
    "red": ("Write the findings as an adversary-perspective analysis of how the site is built and what it is "
            "designed to do (stages, redirect logic, targeting, tracking). Analysis of fetched evidence only: "
            "do not try to exploit, probe or reach anything the site does not itself link to."),
}
C2_TOOL_NAMES = {
    "caldera_list_adversaries", "caldera_list_operations", "caldera_request_operation",
    "sliver_list_sessions", "sliver_list_jobs", "sliver_list_implants",
    "sliver_request_listener", "sliver_request_implant",
}
# Active enumeration: fine against a CTF's own target (CTF mode), never against a third-party site
# being passively investigated (recon/blue/red mode). See net_tools.py for the per-call scope/loopback guard.
ACTIVE_NET_TOOLS = {"nmap_scan", "ffuf_scan"}


# The GUI checkboxes add these tags to the prompt; they take priority over phrases in the text.
_FILES_TAG_RE = re.compile(r"\[files:\s*on\]", re.I)
_FOLLOW_TAG_RE = re.compile(r"\[follow:\s*(on|off)\]", re.I)


def wants_files(text):
    return bool(_FILES_TAG_RE.search(text or "")) or bool(_FILES_OK_RE.search(text or ""))


def _active_tools():
    hidden = set(_DISABLED)
    if WEB_ONLY:
        hidden |= FILE_TOOLS
    if RECON:  # passive-only: recon/blue/red. Pentest mode is FINDINGS_MODE but NOT RECON, so it keeps these.
        hidden |= C2_TOOL_NAMES | ACTIVE_NET_TOOLS
    hidden |= {"report_findings"} if not FINDINGS_MODE else {"report_flag"}
    return [t for t in TOOLS if t["function"]["name"] not in hidden]


TOOLS = [
    {"type": "function", "function": {
        "name": "list_files",
        "description": "List files in the challenge folder.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "read_file",
        "description": "Read a challenge file. Binary files come back as a hex dump.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "run_tool",
        "description": "Run an analysis tool on a challenge file. Allowed commands: file, strings, exiftool, binwalk, steghide (info only), zsteg, foremost, pngcheck, xxd, objdump (disassembly; use objdump -d -M intel; to read one function use --start-address=0x... --stop-address=0x...), readelf (headers/symbols; flags -h -S -s -l -a).",
        "parameters": {"type": "object", "properties": {
            "command": {"type": "string"}, "name": {"type": "string"}},
            "required": ["command", "name"]}}},
    {"type": "function", "function": {
        "name": "crack_zip",
        "description": "Crack a challenge ZIP with a dictionary. Optional wordlist is a challenge-local file; defaults to rockyou on Kali.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "wordlist": {"type": "string"}},
            "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "extract_steghide",
        "description": "Extract a steghide payload using a known password into a fresh challenge-local file, then read_file on the returned filename.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "password": {"type": "string"}},
            "required": ["name", "password"]}}},
    {"type": "function", "function": {
        "name": "extract_zip",
        "description": "Print the contents of a password-protected zip using a known password.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}, "password": {"type": "string"}}, "required": ["name", "password"]}}},
    {"type": "function", "function": {
        "name": "decompile_java",
        "description": "Decompile a .jar or .apk challenge file to Java source with jadx. Then read the .java files it lists.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "extract_plain_zip",
        "description": "Unzip an archive that has NO password into a folder next to it. Then read the extracted files, for example with name 'ch5_extracted/journal.jpg'.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "try_steghide",
        "description": "Try a list of passphrases with steghide extract on a JPEG, BMP, WAV or AU file. Returns the first passphrase that reveals hidden data, with a preview. Use an empty string as one of the passphrases.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"},
            "passwords": {"type": "array", "items": {"type": "string"}}},
            "required": ["name", "passwords"]}}},
    {"type": "function", "function": {
        "name": "read_range",
        "description": "Read part of a challenge file as a hex+ASCII dump (or decoded text) at a given byte offset. Use this for bytes beyond what read_file shows, up to 4096 bytes per call.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "offset": {"type": "integer"}, "length": {"type": "integer"},
            "mode": {"type": "string", "enum": ["hex", "text"]}},
            "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "grep_files",
        "description": "Search file contents under the challenges folder (or one sub-folder) for a pattern (plain text or regex). Shows the byte offset and surrounding context of each match.",
        "parameters": {"type": "object", "properties": {
            "pattern": {"type": "string"}, "path": {"type": "string"},
            "fixed": {"type": "boolean", "description": "true = treat pattern as literal text, not regex"},
            "ignore_case": {"type": "boolean"}},
            "required": ["pattern"]}}},
    {"type": "function", "function": {
        "name": "file_hashes",
        "description": "md5/sha1/sha256, size, Shannon entropy and printable-byte ratio for a challenge file. High entropy suggests compressed, encrypted or packed data.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "checksec",
        "description": "Exploit-mitigation facts for an ELF or Windows PE file read directly from the header (PIE/ASLR, NX/DEP, RELRO, stack canary, FORTIFY, Control Flow Guard). Nothing is run.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "notes",
        "description": "A scratchpad that survives tool-output trimming. action='add' with text to record a fact you want to remember later in the run; action='read' (default) to see everything noted so far; action='clear' to empty it.",
        "parameters": {"type": "object", "properties": {
            "action": {"type": "string", "enum": ["add", "read", "clear"]}, "text": {"type": "string"}},
            "required": []}}},
    {"type": "function", "function": {
        "name": "decode",
        "description": "Decode or decrypt text: method='auto' tries layered encodings (base64/hex/url/binary/decimal/rot13/atbash/morse/zlib/gzip) and reports the best guesses; or name a specific method (base64, base32, base58, hex, url, binary, decimal, rot13, rot_n for all 25 Caesar shifts, atbash, morse, zlib, gzip, reverse, xor_single to try all 256 single-byte keys, xor_key with a known key).",
        "parameters": {"type": "object", "properties": {
            "text": {"type": "string"}, "method": {"type": "string"}, "key": {"type": "string"}},
            "required": ["text"]}}},
    {"type": "function", "function": {
        "name": "hash_identify",
        "description": "Guess a hash's algorithm from its shape (length and format) and give the matching hashcat mode and John the Ripper format name, so you know what to pass to john_crack.",
        "parameters": {"type": "object", "properties": {"value": {"type": "string"}}, "required": ["value"]}}},
    {"type": "function", "function": {
        "name": "rsa_solve",
        "description": "Offline RSA attacks on n/e/c (decimal or 0x hex): given p and q, tiny e (integer root), small factors, Fermat (close primes), Wiener (small private exponent), and a shared factor with another modulus you provide. Returns the private key and decrypted plaintext when an attack succeeds.",
        "parameters": {"type": "object", "properties": {
            "n": {"type": "string"}, "e": {"type": "string"}, "c": {"type": "string"},
            "p": {"type": "string"}, "q": {"type": "string"},
            "extra_n": {"type": "array", "items": {"type": "string"}, "description": "other RSA moduli from the same challenge, to look for a shared prime factor"}},
            "required": ["n"]}}},
    {"type": "function", "function": {
        "name": "pcap",
        "description": "Analyse a network capture with tshark. action: summary (default), conversations, http (requests), dns (queries), tls_sni (TLS server names), follow (arg: stream number or 'udp:N', reassembles a stream), filter (arg: a Wireshark display filter), export_http (saves HTTP response bodies into a folder next to the file).",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"},
            "action": {"type": "string", "enum": ["summary", "conversations", "http", "dns", "tls_sni", "follow", "filter", "export_http"]},
            "arg": {"type": "string"}},
            "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "memory",
        "description": "Analyse a memory dump with Volatility 3. plugin must be one of: windows.info, windows.pslist, windows.pstree, windows.psscan, windows.cmdline, windows.netscan, windows.netstat, windows.filescan, windows.dlllist, windows.envars, windows.malfind, windows.registry.hivelist, windows.consoles, windows.svcscan, windows.handles, linux.pslist, linux.pstree, linux.bash, linux.lsof, linux.lsmod, banners.Banners. pid narrows dlllist/envars/handles/malfind/lsof to one process.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "plugin": {"type": "string"}, "pid": {"type": "integer"}},
            "required": ["name", "plugin"]}}},
    {"type": "function", "function": {
        "name": "disk",
        "description": "Analyse a disk image with the Sleuth Kit. action: mmls (list partitions, start here), fsstat (filesystem details, needs offset in sectors from mmls), fls (list files; recursive by default, or the contents of one directory given its inode), istat (details of one inode), icat (save one file by inode into the challenges folder, then previews it).",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "action": {"type": "string", "enum": ["mmls", "fsstat", "fls", "istat", "icat"]},
            "offset": {"type": "integer"}, "inode": {"type": "string"}},
            "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "r2_run",
        "description": "Static (read-only) radare2 analysis of a binary -- the file is never executed. commands is a list or ';'-separated string of: iI ii iE iS iz izz is iM (header/import/export/string/section info), afl aflc afi (function list/info), pdf pdc pdd pd (disassemble/decompile a function or N instructions), px pxw ps (hex/string dump), axt axf (cross-references), s f fs (seek/flag/flag-space), each optionally with '@ symbol-or-address'. Analysis (aa) runs first automatically.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "commands": {"type": "array", "items": {"type": "string"}}},
            "required": ["name", "commands"]}}},
    {"type": "function", "function": {
        "name": "gdb_static",
        "description": "Inspect a binary with gdb WITHOUT running it -- there is no tool that starts a challenge program. commands is a list or ';'-separated string of: 'info functions|variables|files|sharedlibrary|symbol <x>|address <x>|line <x>', 'disassemble [/r] [function]', 'x/<count><format> <address-or-symbol>' (e.g. x/20i main, x/8xg 0x4010a0), 'print[/x] <symbol>'. Anything that would run the program (run, start, call, set, shell) is refused.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "commands": {"type": "array", "items": {"type": "string"}}},
            "required": ["name", "commands"]}}},
    {"type": "function", "function": {
        "name": "stegseek_crack",
        "description": "Crack a steghide passphrase quickly with stegseek. mode='wordlist' (default; optional challenge-local wordlist, else rockyou) or mode='seed' (tries every steghide seed value, no wordlist needed -- good when the passphrase isn't in a dictionary).",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "wordlist": {"type": "string"}, "mode": {"type": "string", "enum": ["wordlist", "seed"]}},
            "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "john_crack",
        "description": "Crack a password hash, or a password-protected .zip/.rar/.pdf/.7z, with John the Ripper and a wordlist (default rockyou, or a challenge-local file). Use hash_identify first to pick fmt. Set is_file=true and hash_or_file=a challenge filename to crack a protected archive directly (its hash is extracted automatically); otherwise hash_or_file is the hash text itself.",
        "parameters": {"type": "object", "properties": {
            "hash_or_file": {"type": "string"}, "fmt": {"type": "string"}, "wordlist": {"type": "string"},
            "is_file": {"type": "boolean"}},
            "required": ["hash_or_file"]}}},
    {"type": "function", "function": {
        "name": "security_headers",
        "description": "Check the target's response for common security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy) and whether its cookies set Secure/HttpOnly/SameSite. One normal GET, same as a browser visiting the page -- available in every mode, including passive recon.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": []}}},
    {"type": "function", "function": {
        "name": "tls_info",
        "description": "Check the target's TLS: negotiated protocol version and cipher, certificate subject/issuer/expiry and subject alt names, and whether the chain and hostname verify. A normal TLS handshake, same as a browser connecting -- available in every mode, including passive recon.",
        "parameters": {"type": "object", "properties": {
            "host": {"type": "string"}, "port": {"type": "integer"}}, "required": []}}},
    {"type": "function", "function": {
        "name": "tech_fingerprint",
        "description": "Guess the target's stack from one normal GET: Server/X-Powered-By headers, a <meta generator> tag, cookie names (PHPSESSID, laravel_session, csrftoken, ...), and common framework markers (WordPress, Laravel, Django, Next.js, Angular, React, Vue, ...) in the HTML. Best-effort pattern matching, not definitive. Available in every mode, including passive recon.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": []}}},
    {"type": "function", "function": {
        "name": "nmap_scan",
        "description": "Scan the CTF target's ports with nmap. Only usable against the host named in this challenge's prompt (not any other address). mode: 'quick' (top 100 ports, fast, default), 'full' (all 65535 ports, slower), 'service' (version detection on given ports, or nmap's default set). CTF flag-hunt mode only -- unavailable in recon/blue/red mode.",
        "parameters": {"type": "object", "properties": {
            "host": {"type": "string"}, "mode": {"type": "string", "enum": ["quick", "full", "service"]},
            "ports": {"type": "string", "description": "e.g. '22,80,443' or '1-1000'"}},
            "required": ["host"]}}},
    {"type": "function", "function": {
        "name": "ffuf_scan",
        "description": "Discover hidden paths on the CTF target with ffuf (directory/content brute force). url should contain FUZZ where the wordlist goes, e.g. 'http://target/FUZZ'; FUZZ is appended for you if omitted. Only usable against the host named in this challenge's prompt. wordlist defaults to a small bundled list; extensions e.g. '.php,.txt,.bak' tries each word with those suffixes too. CTF flag-hunt mode only -- unavailable in recon/blue/red mode.",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string"}, "wordlist": {"type": "string"}, "extensions": {"type": "string"},
            "method": {"type": "string", "enum": ["GET", "POST", "HEAD"]}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "http_fetch",
        "description": "Send an HTTP request to the web challenge site (only that host is allowed). Use it to read page source, JS files, robots.txt, API endpoints, response headers and Set-Cookie. url may be a full URL or a path like /login. Long bodies are paged: pass offset to read further.",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string"},
            "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "OPTIONS"]},
            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
            "body": {"type": "string"},
            "offset": {"type": "integer"}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "http_download",
        "description": "Download one file from the web target (a script, stylesheet or page) to disk without showing it in full. Returns size, sha256, saved path, and a local scan: URLs and hosts mentioned and where location, hashchange, navigator and similar APIs appear. Use it for JavaScript instead of paging with http_fetch. Only the target host is allowed.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "cloak_check",
        "description": "Fetch one URL on the target with four different user agents (desktop Chrome, iPhone Safari, curl, Cypress), without following redirects, and compare status and body. Differences mean the site serves different content to different clients (cloaking or bot filtering). Only the target host is allowed.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "sample_page",
        "description": "Fetch the same target URL n times (default 10, max 20, one per second) as a single client and tally status, body hashes and the redirect target written in the page. Use it once to tell whether the page varies between visits (random assignment) or only between clients. Only the target host is allowed.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}, "n": {"type": "integer"}}, "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "report_findings",
        "description": "Recon/blue/red/pentest runs only: call once when done. Ends the run.",
        "parameters": {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]}}},
    {"type": "function", "function": {
        "name": "cypress_inspect",
        "description": "Open the web challenge page in a real browser through Cypress, optionally run actions, and return the rendered page, cookies, localStorage, sessionStorage, console output and network requests. Actions run in order: click {selector}, type {selector, text} (use {enter} to submit), eval {code} (JavaScript run in the page, returns its value), wait {ms}. Use this when the page depends on JavaScript. Only the challenge host is allowed.",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string"},
            "actions": {"type": "array", "items": {"type": "object", "properties": {
                "type": {"type": "string", "enum": ["click", "type", "eval", "wait"]},
                "selector": {"type": "string"}, "text": {"type": "string"},
                "code": {"type": "string"}, "ms": {"type": "integer"}},
                "required": ["type"]}}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "report_flag",
        "description": "Call this once you have found the flag.",
        "parameters": {"type": "object", "properties": {"flag": {"type": "string"}}, "required": ["flag"]}}},
    {"type": "function", "function": {
        "name": "caldera_list_adversaries",
        "description": "List adversary profiles on the lab Caldera server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "caldera_list_operations",
        "description": "List operations on the lab Caldera server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "caldera_request_operation",
        "description": "Request starting a Caldera operation against an adversary you name. This does NOT run it -- it only queues a request. A human must approve it in the C2 Lab Tools window before anything executes, and this run will not see the outcome. Only use this if the challenge prompt itself is specifically about adversary emulation in this lab; it is unrelated to normal CTF challenges.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "adversary_id": {"type": "string"}, "group": {"type": "string"}},
            "required": ["name", "adversary_id"]}}},
    {"type": "function", "function": {
        "name": "sliver_list_sessions",
        "description": "List active sessions on the lab Sliver server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "sliver_list_jobs",
        "description": "List listener jobs on the lab Sliver server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "sliver_list_implants",
        "description": "List implant profiles on the lab Sliver server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "sliver_request_listener",
        "description": "Request starting a Sliver listener (e.g. kind='mtls'). This does NOT run it -- it only queues a request. A human must approve it in the C2 Lab Tools window before anything executes, and this run will not see the outcome. Only use this if the challenge prompt itself is specifically about adversary emulation in this lab; it is unrelated to normal CTF challenges.",
        "parameters": {"type": "object", "properties": {
            "kind": {"type": "string"}, "lhost": {"type": "string"}, "lport": {"type": "integer"}},
            "required": ["kind"]}}},
    {"type": "function", "function": {
        "name": "sliver_request_implant",
        "description": "Request generating a Sliver implant. This does NOT run it -- it only queues a request. A human must approve it in the C2 Lab Tools window before anything executes, and this run will not see the outcome. Only use this if the challenge prompt itself is specifically about adversary emulation in this lab; it is unrelated to normal CTF challenges.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "os_name": {"type": "string"}, "arch": {"type": "string"}, "c2_url": {"type": "string"}},
            "required": ["name", "os_name", "arch", "c2_url"]}}},
]


def _post(model, messages, use_tools=True):
    payload = {"model": model, "messages": messages, "max_tokens": 1000}
    if use_tools:
        payload["tools"] = _active_tools()
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{OMNIROUTE_BASE_URL}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {OMNIROUTE_API_KEY}"},
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        return json.loads(resp.read().decode("utf-8"))


def chat(messages, use_tools=True):
    global LAST_MODEL
    last_error = None
    for model in MODELS:
        try:
            data = _post(model, messages, use_tools)
            LAST_MODEL = data.get("model", model)
            return data["choices"][0]["message"]
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError, ValueError) as e:
            last_error = e
            print(f"[fallback] {model} failed ({e}); trying next stack")
    raise RuntimeError(f"all stacks failed; last error: {last_error}")


TARGET = None  # set by solve(): the one challenge file this run may touch
CHALLENGE_TEXT = ""  # set by _solve(): the original prompt, for C2 request context
_doublechecked = set()  # suspicious flags the model has already been asked to re-check
_last_file = None  # the file the most recent tool call touched


_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DOMAIN_TOKEN_RE = re.compile(r"\b[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+\b")


def _looks_like_domain(token):
    """A plausible bare domain, e.g. ehpserver.dev -- distinguished from a challenge filename (ch15.exe,
    sample.txt) by (a) its last label being a real-looking TLD, same rule the IOC classifier uses
    (2-letter ccTLD, or in _COMMON_TLDS) and (b) not actually existing as a file in challenges/, which
    settles the genuinely ambiguous cases (a real file named, say, model.ai)."""
    tld = token.rsplit(".", 1)[-1].lower()
    if not (len(tld) == 2 or tld in _COMMON_TLDS):
        return False
    return not (CHALLENGES_DIR / token).is_file()


def find_bare_domain(text):
    """A domain with no http(s):// scheme, e.g. 'The challenge is ehpserver.dev' or 'test my site
    example.com'. Only looked at when find_web_url() found nothing -- an explicit scheme always wins."""
    for m in _DOMAIN_TOKEN_RE.finditer(text or ""):
        token = m.group(0)
        if "." in token and not _IPV4_RE.fullmatch(token) and _looks_like_domain(token):
            return token
    return None


def probe_scheme(host, timeout=5):
    """A bare domain (no http/https in the prompt) defaults to https, same as a modern browser address
    bar. Probed first rather than assumed, so a plain-HTTP-only site still works: any HTTP response
    (even an error status) counts as 'this scheme connects'; only a hard connection failure falls
    through to the other scheme. Never raises -- worst case it returns the https guess untested."""
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(f"{scheme}://{host}/", method="HEAD",
                                         headers={"User-Agent": "Mozilla/5.0 (CTF agent)"})
            urllib.request.urlopen(req, timeout=timeout)
            return f"{scheme}://{host}/"
        except urllib.error.HTTPError:
            return f"{scheme}://{host}/"  # the server answered at all, so this scheme is the right one
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return f"https://{host}/"  # neither connected; let the model's own http_fetch surface the real error


def pick_target(challenge_text):
    """Return the first filename-looking token in the prompt, e.g. ch15.exe or ch2/ch2.bin.
    Skips bare IPv4 addresses and domain-looking tokens (10.10.10.5, ehpserver.dev), which match the
    same shape but are network/web targets, not files."""
    for m in re.finditer(r"[\w\-./]+\.[A-Za-z0-9]+", challenge_text or ""):
        token = m.group(0)
        if _IPV4_RE.fullmatch(token) or _looks_like_domain(token):
            continue
        return token
    return None


def find_web_url(text):
    """Return the first http(s) URL in the prompt, or None. Web challenges are scoped to this site."""
    import re
    m = re.search(r"https?://[^\s\"'<>]+", text or "")
    return m.group(0).rstrip(".,;)") if m else None


def find_web_urls(text):
    """Every http(s) URL in the prompt, in order, without duplicates."""
    found = re.findall(r"https?://[^\s\"'<>]+", text or "")
    return list(dict.fromkeys(u.rstrip(".,;)") for u in found))


def find_network_target(text):
    """A bare host:port or 'nc host port' CTF network target with no http(s) scheme, e.g.
    'nc 10.10.10.5 31337' or '10.10.10.5:1337'. Returns (host, port) or (None, None)."""
    text = text or ""
    m = re.search(r"\bnc\s+([A-Za-z0-9][\w.\-]*\.[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})\s+(\d{1,5})\b", text, re.I)
    if not m:
        m = re.search(r"\b([A-Za-z0-9][\w\-]*(?:\.[A-Za-z0-9][\w\-]*)+|(?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\b", text)
    if m and 0 < int(m.group(2)) < 65536:
        return m.group(1).lower(), int(m.group(2))
    return None, None


_FOLLOW_ON_RE = re.compile(r"\bfollow\w*\s+(the\s+)?redirect|redirect\w*\s+(is|are)\s+in\s+scope|redirected\s+site", re.I)
_FOLLOW_OFF_RE = re.compile(
    r"(don'?t|do\s+not|never|no)\s+follow\w*\s+(the\s+)?redirect|stay\s+on\s+(that|this|the)\s+(site|host)|that\s+site\s+only", re.I)


_URL_TOOLS = ("http_fetch", "http_download", "cypress_inspect", "cloak_check", "sample_page",
             "security_headers", "tech_fingerprint", "ffuf_scan")


def _call_url(call):
    """The URL argument of a web tool call, for the log line (so a mistyped slug is visible)."""
    if call["function"]["name"] not in _URL_TOOLS:
        return ""
    try:
        return json.loads(call["function"].get("arguments") or "{}").get("url", "")
    except ValueError:
        return ""


def _pin_call(call):
    """If the model's URL is a near-miss of the target path, rewrite the call to the exact target."""
    if call["function"]["name"] not in _URL_TOOLS:
        return ""
    try:
        args = json.loads(call["function"].get("arguments") or "{}")
    except ValueError:
        return ""
    if not args.get("url"):
        return ""
    fixed, note = pin_url(args["url"])
    if note:
        args["url"] = fixed
        call["function"]["arguments"] = json.dumps(args)
    return note


def same_file(a, b):
    import os
    return os.path.basename(a or "") == os.path.basename(b or "")


# name -> (client module, function name). Checked lazily so a misconfigured or absent
# client never crashes the agent loop -- it returns an error string instead, same as
# every other tool in tools.py.
_C2_STATUS_CALLS = {
    "caldera_list_adversaries": ("caldera_client", "list_adversaries"),
    "caldera_list_operations": ("caldera_client", "list_operations"),
    "sliver_list_sessions": ("sliver_client", "list_sessions"),
    "sliver_list_jobs": ("sliver_client", "list_jobs"),
    "sliver_list_implants": ("sliver_client", "list_implants"),
}


def _c2_status_call(name):
    module_name, func_name = _C2_STATUS_CALLS[name]
    module = caldera_client if module_name == "caldera_client" else sliver_client
    if module is None:
        return f"{module_name} is not configured (see ADVERSARY_LAB.md)."
    try:
        return getattr(module, func_name)()
    except Exception as exc:
        return f"{name} failed: {type(exc).__name__}: {exc}"


def _c2_submit(kind, req_args):
    if c2_queue is None:
        return "c2_queue is not available."
    try:
        rid = c2_queue.submit(kind, req_args, context=CHALLENGE_TEXT)
    except Exception as exc:
        return f"could not queue request: {type(exc).__name__}: {exc}"
    return (f"Request queued (id={rid}). It will not run until a human approves it in the "
            "C2 Lab Tools window. This run will not see the outcome.")


def run_call(call):
    name = call["function"]["name"]
    args = json.loads(call["function"].get("arguments") or "{}")
    global _last_file
    if name in _DISABLED:
        return f"refused: {name} is turned off in Settings. Use the tools you were given."
    if WEB_ONLY and name in FILE_TOOLS:
        # Backstop: these tools are not offered in a web run, but a model can still name one.
        return (f"refused: {name} is disabled in this web run. Work only on the web target with "
                "http_fetch and cypress_inspect.")
    if RECON and name in ACTIVE_NET_TOOLS:
        # Backstop: not offered in recon/blue/red mode, but a model can still name one.
        return (f"refused: {name} is an active technique and this is a passive recon run. "
                "Use only http_fetch, http_download, cypress_inspect, cloak_check and sample_page.")
    if name in ("read_file", "run_tool", "crack_zip", "extract_zip", "decompile_java") and args.get("name"):
        _last_file = args["name"]
    if TARGET and name in ("read_file", "run_tool", "crack_zip", "extract_zip", "decompile_java"):
        if not same_file(args.get("name"), TARGET):
            print(f"[side trip] {name} on {args.get('name')} (main target is {TARGET})")
    if name == "list_files":
        return list_files()
    if name == "read_file":
        return read_file(args["name"])
    if name == "run_tool":
        return run_tool(args["command"], args["name"])
    if name == "crack_zip":
        return crack_zip(args["name"], args.get("wordlist"))
    if name == "extract_zip":
        return extract_zip(args["name"], args["password"])
    if name == "extract_steghide":
        return extract_steghide(args["name"], args["password"])
    if name == "decompile_java":
        return decompile_java(args["name"])
    if name == "extract_plain_zip":
        return extract_plain_zip(args["name"])
    if name == "try_steghide":
        return try_steghide(args["name"], args.get("passwords", []))
    if name == "read_range":
        return read_range(args["name"], args.get("offset", 0), args.get("length", 512), args.get("mode", "hex"))
    if name == "grep_files":
        return grep_files(args["pattern"], args.get("path", ""), args.get("fixed", False), args.get("ignore_case", True))
    if name == "file_hashes":
        return file_hashes(args["name"])
    if name == "checksec":
        return checksec(args["name"])
    if name == "notes":
        return notes(args.get("action", "read"), args.get("text", ""))
    if name == "decode":
        return decode(args["text"], args.get("method", "auto"), args.get("key"))
    if name == "hash_identify":
        return hash_identify(args["value"])
    if name == "rsa_solve":
        return rsa_solve(args["n"], args.get("e", 65537), args.get("c"), args.get("p"), args.get("q"), args.get("extra_n"))
    if name == "pcap":
        return pcap(args["name"], args.get("action", "summary"), args.get("arg"))
    if name == "memory":
        return memory(args["name"], args["plugin"], args.get("pid"))
    if name == "disk":
        return disk(args["name"], args.get("action", "mmls"), args.get("offset", 0), args.get("inode"))
    if name == "r2_run":
        return r2_run(args["name"], args["commands"])
    if name == "gdb_static":
        return gdb_static(args["name"], args["commands"])
    if name == "stegseek_crack":
        return stegseek_crack(args["name"], args.get("wordlist"), args.get("mode", "wordlist"))
    if name == "john_crack":
        return john_crack(args["hash_or_file"], args.get("fmt", "auto"), args.get("wordlist"), args.get("is_file", False))
    if name == "security_headers":
        return security_headers(args.get("url"))
    if name == "tls_info":
        return tls_info(args.get("host"), args.get("port", 443))
    if name == "tech_fingerprint":
        return tech_fingerprint(args.get("url"))
    if name == "nmap_scan":
        return nmap_scan(args["host"], args.get("mode", "quick"), args.get("ports"))
    if name == "ffuf_scan":
        return ffuf_scan(args["url"], args.get("wordlist"), args.get("extensions"), args.get("method", "GET"))
    if name == "http_fetch":
        return http_fetch(args["url"], args.get("method", "GET"), args.get("headers"), args.get("body"), args.get("offset", 0))
    if name == "http_download":
        return http_download(args["url"])
    if name == "cloak_check":
        return cloak_check(args["url"])
    if name == "sample_page":
        return sample_page(args["url"], args.get("n", 10))
    if name == "report_findings":
        global _findings_rejects
        summary = (args.get("summary") or "").strip()
        if len(summary) < 200 and _findings_rejects < 2:
            _findings_rejects += 1
            return ("REJECTED: the findings are too short or malformed. Write a compact IOC table with at least "
                    "one evidence line per indicator (hosts, redirect chain, script hashes, server stack), "
                    "then call report_findings again.")
        return summary
    if name == "cypress_inspect":
        return cypress_inspect(args["url"], args.get("actions"))
    if name in ("caldera_list_adversaries", "caldera_list_operations", "sliver_list_sessions",
                "sliver_list_jobs", "sliver_list_implants"):
        return _c2_status_call(name)
    if name == "caldera_request_operation":
        req_args = {"name": args["name"], "adversary_id": args["adversary_id"], "group": args.get("group", "lab")}
        return _c2_submit("caldera_operation", req_args)
    if name == "sliver_request_listener":
        req_args = {"kind": args["kind"], "lhost": args.get("lhost", "127.0.0.1"), "lport": args.get("lport")}
        return _c2_submit("sliver_listener", req_args)
    if name == "sliver_request_implant":
        req_args = {"name": args["name"], "os_name": args["os_name"], "arch": args["arch"], "c2_url": args["c2_url"]}
        return _c2_submit("sliver_implant", req_args)
    if name == "report_flag":
        flag = args.get("flag", "")
        # A flag read from a side file (not the target) gets the same soft double check.
        if TARGET and _last_file and not same_file(_last_file, TARGET) and flag not in _doublechecked:
            _doublechecked.add(flag)
            return (f'Double check before reporting: "{flag}" came from {_last_file}, not the main target {TARGET}. '
                    f"Go back to {TARGET} and confirm this is the value its check compares the input against. "
                    "If you are sure it is, call report_flag again with the same value.")
        # Program messages that appear inside the reported text (case insensitive).
        BAD_PHRASES = ("gratz", "congrat", "well done", "you win", "you won", "good job",
                       "wrong password", "usage:", "correct password", "success", "access granted")
        # Words that are only rejected when they are the whole answer.
        BAD_EXACT = {"pass", "password", "flag", "correct", "wrong", "yes", "no", "ok", "nice"}
        if (any(p in flag.lower() for p in BAD_PHRASES)
                or flag.strip().lower() in BAD_EXACT):
            if flag not in _doublechecked:
                _doublechecked.add(flag)
                return (f'Double check before reporting: "{flag}" looks like a program message or a common word. '
                        "Read the check function again and confirm this is the value the program compares the input against. "
                        "If you are sure it is, call report_flag again with the same value.")
            # Same value reported again after the double check: accept it.
        return f"flag reported: {args['flag']}"
    return f"unknown tool: {name}"


MAX_RESULT_CHARS = 4000  # cap on tool output stored in the conversation history
_seen_calls = {}         # (name, arguments) -> True once run, so repeats cost nothing


def trim_result(text):
    text = str(text)
    if len(text) <= MAX_RESULT_CHARS:
        return text
    head = text[:MAX_RESULT_CHARS]
    return head + f"\n...[trimmed {len(text) - MAX_RESULT_CHARS} chars]"


def _solve(challenge_text):
    global TARGET, CHALLENGE_TEXT, WEB_ONLY, RECON, FINDINGS_MODE, _findings_rejects, MAX_STEPS, _DISABLED
    cfg = app_settings.load() if app_settings else {}
    MAX_STEPS = int(cfg.get("max_steps", 20))
    _DISABLED = app_settings.disabled_tool_names(cfg) if app_settings else set()
    chosen = (cfg.get("model") or "").strip()
    MODELS[:] = [chosen] + [m for m in _DEFAULT_MODELS if m != chosen] if chosen else list(_DEFAULT_MODELS)
    _web.MAX_HOSTS = int(cfg.get("max_hosts", 5))
    if _DISABLED:
        print(f"[settings] tools turned off: {', '.join(sorted(_DISABLED))}")
    STEPS.clear()
    _findings_rejects = 0
    print(f"[steps] max {MAX_STEPS}")  # the GUI progress bar reads this
    TARGET = pick_target(challenge_text)
    CHALLENGE_TEXT = challenge_text
    web_url = find_web_url(challenge_text)
    if not web_url:
        bare = find_bare_domain(challenge_text)
        if bare:
            web_url = probe_scheme(bare)
            print(f"[web target] no scheme given for {bare}; probed and using {web_url.split('://')[0]}")
    WEB_ONLY = bool(web_url) and not wants_files(challenge_text)
    mode_match = _MODE_RE.search(challenge_text)
    mode = mode_match.group(1).lower() if mode_match else None  # set by the GUI mode buttons
    if mode:
        print(f"[mode] {mode}")
    if mode == "ctf":
        RECON = False
    elif mode == "pentest":
        RECON = False  # full tool access -- NOT auto-detectable from free text, only this explicit tag
    elif mode:  # recon, blue, red
        RECON = WEB_ONLY
    else:
        RECON = WEB_ONLY and bool(_RECON_RE.search(challenge_text))
    FINDINGS_MODE = RECON or mode == "pentest"
    web_tools.reset_scope()  # never let host scope leak between runs in the same process
    reset_notes()
    net_host, net_port = find_network_target(challenge_text)
    if net_host and not RECON:
        web_tools.add_network_host(net_host, net_port)
        print(f"[net target] {net_host}" + (f":{net_port}" if net_port else ""))
    if web_url:
        # Flag hunts follow redirects to other hosts (the flag can sit on the redirect target).
        # Recon runs stay strict unless the prompt says to follow. "don't follow redirects" turns it off.
        tag = _FOLLOW_TAG_RE.search(challenge_text)
        if tag:
            follow = tag.group(1).lower() == "on"
        elif _FOLLOW_OFF_RE.search(challenge_text):
            follow = False
        else:
            follow = bool(_FOLLOW_ON_RE.search(challenge_text)) or not RECON
        extras = find_web_urls(challenge_text)[1:]
        set_scope(web_url, follow_redirects=follow, extra_urls=extras, allow_x_headers=not RECON)
        TARGET = None  # a web challenge has no main file
        print(f"[web target] {web_url}" + (f" (also in scope: {', '.join(extras)})" if extras else ""))
        print(f"[scope] redirects to other hosts: {'followed' if follow else 'NOT followed'}")
        if WEB_ONLY:
            print("[web only] local challenge files are disabled for this run")
    if RECON:
        print("[recon] passive recon mode: no flag hunt, no path guessing, ends with report_findings")
    elif mode == "pentest":
        print("[pentest] full tool access, authorized-target assessment: no flag hunt, ends with report_findings")
    pentest_target = web_url or (f"{net_host}:{net_port}" if net_host else "the target named in the prompt")
    system = (PENTEST_SYSTEM.format(url=pentest_target) if mode == "pentest" else
             RECON_SYSTEM.format(url=web_url) if RECON else
             (WEB_SYSTEM.format(url=web_url) if WEB_ONLY else SYSTEM))
    if RECON and mode in _MODE_FRAMING:
        system += " " + _MODE_FRAMING[mode]
    if web_url and not WEB_ONLY:
        system += (
            f" This is a web challenge at {web_url}. Use http_fetch to read the raw source, scripts, "
            "robots.txt and headers, and cypress_inspect when the page needs JavaScript or clicks. "
            "You may only touch that one site. Look in page source, comments, JS, cookies, storage, "
            "console output and API responses for the flag."
        )
    if TARGET:
        system += (
            f" Your main target is {TARGET}. Work on it first and mostly stay on it. "
            "Only look at other files in the folder if the main target is stuck, "
            "or if another file might contain a flag or password for the main target."
        )
        print(f"[target] {TARGET}")
    user_text = challenge_text
    if FINDINGS_MODE and web_url:
        # Always compare user agents up front, so the cloaking finding does not depend on the model.
        pre = cloak_check(web_url)
        print(f"[cloak] {pre.splitlines()[-1]}")
        STEPS.append({"step": 0, "tool": "cloak_check", "args": web_url, "result": pre})
        user_text += "\n\nCloak check already run for you:\n" + pre
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": user_text},
    ]
    for step in range(1, MAX_STEPS + 1):
        msg = chat(messages)
        messages.append(msg)
        calls = msg.get("tool_calls") or []
        if not calls:
            print(f"[{step}] model: {msg.get('content')}")
            flags = find_flags(msg.get("content") or "")
            if flags:
                return flags[0]
            # The model stopped without calling report_flag. Nudge it to keep working
            # instead of ending the run with "no flag found".
            if RECON:
                nudge = ("Keep collecting indicators from the target with http_fetch and http_download "
                         "(follow only links, scripts and redirects the site itself shows). When the IOC "
                         "table is filled, call report_findings. Do not guess paths.")
            elif FINDINGS_MODE:  # pentest mode
                nudge = (f"You have not called report_findings yet. Keep assessing {pentest_target} with the "
                         "available tools -- http_fetch, cypress_inspect, security_headers, tls_info, "
                         "tech_fingerprint, nmap_scan, ffuf_scan -- then call report_findings with the full "
                         "findings report (issue, evidence, severity, remediation for each).")
            elif WEB_ONLY:
                nudge = (f"You have not called report_flag yet. Keep working on {web_url} only, with http_fetch "
                         "and cypress_inspect: page source, linked scripts, robots.txt, cookies, storage, "
                         "API endpoints. Do not use local files. Call report_flag when you find the flag.")
            else:
                nudge = ("You have not called report_flag yet. Keep going with tools. "
                         "For a binary, run objdump -d -M intel on it and read the check function, "
                         "then call report_flag with the password or flag you find.")
            messages.append({"role": "user", "content": nudge})
            continue
        for call in calls:
            name = call["function"]["name"]
            note = _pin_call(call)  # fixes a URL the model typed a few characters off the target
            key = (name, call["function"].get("arguments") or "")
            if key in _seen_calls:
                result = "Already ran this exact call earlier in the conversation. Use that output."
            else:
                _seen_calls[key] = True
                pre = _call_url(call)
                print(f"[step {step}] running {name}{f'({pre})' if pre else ''}")  # shown before a slow tool finishes
                result = run_call(call)
            if note:
                print(f"[pin] {note}")
                result = note + "\n" + str(result)
            shown = _call_url(call)
            print(f"[{step}] {name}{f'({shown})' if shown else ''} -> {str(result)[:200]}")
            STEPS.append({"step": step, "tool": name, "args": call["function"].get("arguments") or "", "result": str(result)})
            if name == "report_findings":
                if str(result).startswith("REJECTED"):
                    messages.append({"role": "tool", "tool_call_id": call["id"], "content": str(result)})
                    continue
                return str(result)
            if name == "report_flag":
                if str(result).startswith("Double check"):
                    messages.append({"role": "tool", "tool_call_id": call["id"], "content": str(result)})
                    continue
                return json.loads(call["function"].get("arguments") or "{}").get("flag")
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": trim_result(result)})
    print("stopped: hit the step limit")
    return None


def _report_name(challenge_text):
    import datetime
    import re
    web = find_web_url(challenge_text)
    if TARGET:
        base = TARGET
    elif web:
        base = web.split("://", 1)[1]
    else:
        base = "run"
    base = re.sub(r"[^\w.-]+", "_", base).strip("_")[:60] or "run"
    return f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}_{base}.md"


def _narrative(challenge_text, flag):
    """Ask the model for a short plain-English account of how the run went. Returns None if it can't."""
    steps = "\n\n".join(
        f"Step {s['step']}: {s['tool']} {s['args'][:300]}\nResult: {s['result'][:500]}" for s in STEPS
    ) or "(no tool calls)"
    if flag:
        ask = (f"The reported flag is: {flag}\n\nIn 4 to 8 sentences, explain how the flag was found. "
               "Name the key evidence (file, function, address, header, cookie, endpoint) and the order of the steps that mattered.")
    else:
        ask = ("No flag was found. In 3 to 6 sentences, say what was tried, what was learned, "
               "and what to try next.")
    prompt = f"Challenge prompt: {challenge_text}\n\nTool steps:\n{steps}\n\n{ask}\nPlain text only. Do not call tools."
    try:
        msg = chat([
            {"role": "system", "content": "You write short, factual CTF writeups."},
            {"role": "user", "content": prompt},
        ], use_tools=False)
        return (msg.get("content") or "").strip() or None
    except Exception:
        return None


def write_report(challenge_text, flag):
    import datetime
    from pathlib import Path
    out_dir = Path(__file__).parent.parent / "writeups" / "runs"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / _report_name(challenge_text)
    if FINDINGS_MODE:
        story = flag or "(the run ended without report_findings; see the steps below)"
        label = "RECON" if RECON else "PENTEST"
        title = f"{label} FINDINGS" if flag else f"{label} INCOMPLETE"
        result_line = "findings are in the section below" if flag else "no findings reported"
    else:
        story = _narrative(challenge_text, flag) or "(the model could not write a summary; see the steps below)"
        title = "SOLVED" if flag else "NOT SOLVED"
        result_line = flag or "no flag found"
    lines = [
        f"# Run report: {title}",
        "",
        f"- Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"- Challenge prompt: {challenge_text}",
        f"- Result: {result_line}",
        f"- Tool steps: {len(STEPS)}",
        f"- Model: {LAST_MODEL or 'unknown'}",
        f"- Full log: {LOG_PATH}" if LOG_PATH else "- Full log: (none)",
        "",
        "## How it went",
        "",
        story,
        "",
        *(["## Indicators collected by the tool", "", _collect_iocs(), ""] if FINDINGS_MODE else []),
        "## Steps",
        "",
    ]
    for s in STEPS:
        result = s["result"].replace("```", "` ` `")
        if len(result) > 800:
            result = result[:800] + f"\n...[{len(s['result']) - 800} more chars in the full log]"
        lines += [f"### {s['step']}. {s['tool']}", "", f"Arguments: `{s['args'][:300]}`", "", "```text", result, "```", ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def solve(challenge_text):
    """Run the agent, then always write a report of how the run went."""
    flag = None
    try:
        flag = _solve(challenge_text)
        return flag
    finally:
        try:
            print(f"[report] {write_report(challenge_text, flag)}")
        except Exception as e:
            print(f"[report] could not write report: {e}")


class _Tee:
    """Send console output to the terminal and to a log file at the same time."""
    def __init__(self, stream, log):
        self.stream, self.log = stream, log

    def write(self, data):
        self.stream.write(data)
        self.log.write(data)

    def flush(self):
        self.stream.flush()
        self.log.flush()


def start_run_log(target):
    global LOG_PATH
    import datetime
    from pathlib import Path
    out_dir = Path(__file__).parent.parent / "output"
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = (target or "run").replace("/", "_").replace("\\", "_")
    path = out_dir / f"{stamp}_{safe}.log"
    log = open(path, "w", encoding="utf-8")
    sys.stdout = _Tee(sys.stdout, log)
    LOG_PATH = path
    print(f"[log] {path}")
    return path


if __name__ == "__main__":
    challenge = sys.argv[1] if len(sys.argv) > 1 else "Find the flag in the challenge files. Start with list_files."
    start_run_log(pick_target(challenge))
    try:
        flag = solve(challenge)
    except urllib.error.HTTPError as e:
        print("HTTP error:", e.code)
        print(e.read().decode("utf-8", "replace"))
        raise SystemExit(1)
    print("RESULT:", flag or "no flag found")
    print("served by model:", LAST_MODEL or "unknown")
