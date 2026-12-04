"""Web tools for the CTF agent. Both tools are locked to the single challenge site.

http_fetch      raw HTTP request (headers, cookies, POST bodies), response paged by offset
cypress_inspect real browser via Cypress: renders JS, clicks, types, evals, dumps DOM/cookies/storage/console
"""
import datetime
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

WEB_DIR = (Path(__file__).parent.parent / "tools" / "web").resolve()
RESULTS = WEB_DIR / "results"
IS_WINDOWS = os.name == "nt"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
PAGE_CHARS = 3500
MAX_ACTIONS = 15
MAX_BODY_READ = 2_000_000
METHODS = {"GET", "HEAD", "POST", "PUT", "OPTIONS"}
# Response headers shown to the model. The rest (dates, cache and CDN noise) is dropped to save tokens.
KEEP_HEADERS = {
    "content-type", "content-length", "location", "set-cookie", "server", "x-powered-by", "via",
    "last-modified", "etag", "content-security-policy", "access-control-allow-origin",
    "www-authenticate", "refresh", "link", "cf-ray", "cf-cache-status", "x-frame-options",
}
DOWNLOADS = (Path(__file__).parent.parent / "output" / "web").resolve()
MAX_DOWNLOAD = 5_000_000
_IOC_KEYWORDS = ("location", "hashchange", "popstate", "pushState", "document.referrer", "navigator.",
                 "userAgent", "atob(", "eval(", "fingerprint", "localStorage", "sendBeacon")

_scope = None  # (hostname, port, base_url) of the main target
_hosts = set()  # (hostname, port) pairs this run may touch
_follow = False  # True: a redirect to another host is followed and that host joins the scope
CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
BROWSER_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
_best_headers = None  # headers that got the real page in cloak_check; used for later fetches
# Request headers the model may set. Anything else (a made-up "reason" header, say) is dropped, because
# it would be sent to the target. x-* headers are allowed in flag hunts but not in recon runs.
HEADER_ALLOW = {"accept", "accept-language", "accept-encoding", "content-type", "cookie", "referer",
                "origin", "authorization", "user-agent"}
_allow_x = True


def _source_redirects(text):
    """Redirect targets written into a page or script: location assignments, window.open, meta refresh.
    They are not followed. Each comes back with its query string decoded."""
    rx = re.compile(
        r"""(?:location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\(\s*|window\.open\(\s*|"""
        r"""content\s*=\s*["']\s*\d+\s*;\s*url=)\s*["']?(https?://[^"'\s)<>]+)""", re.I)
    out = []
    for m in rx.finditer(text or ""):
        u = m.group(1)
        q = urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query)
        out.append(f"{u}" + (f"  params: {', '.join(f'{k}={v}' for k, v in q)}" if q else ""))
    return list(dict.fromkeys(out))[:10]


def _default_headers():
    return dict(_best_headers) if _best_headers else {"User-Agent": CHROME_UA, **BROWSER_HEADERS}


def _edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def pin_url(url):
    """Fix a URL whose path is a near-miss of the target's path. Models often drop characters from
    random slugs. Returns (url, note); note is empty when nothing was changed."""
    if _scope is None:
        return url, ""
    target = urllib.parse.urlsplit(_scope[2])
    p = urllib.parse.urlsplit(urllib.parse.urljoin(_scope[2], url))
    if _hostkey(p) != _hostkey(target) or len(target.path) < 12 or p.path == target.path:
        return url, ""
    d = _edit_distance(target.path, p.path)
    limit = max(4, len(target.path) // 6)  # about 15% of the path: 40 characters allows 6 edits
    if 0 < d <= limit and abs(len(target.path) - len(p.path)) <= limit:
        fixed = urllib.parse.urlunsplit((target.scheme, target.netloc, target.path, p.query or target.query, ""))
        return fixed, f"[note] URL corrected to the exact target path (you sent {p.path}, {d} character(s) off): {fixed}"
    return url, ""
MAX_HOSTS = 5  # cap on hosts a run can reach, redirect targets included


def _port(parts):
    return parts.port or (443 if parts.scheme == "https" else 80)


def _hostkey(parts):
    return ((parts.hostname or "").lower(), _port(parts))


def reset_scope():
    """Clear all scope state. Called at the start of every run (agent.py), so leftover state from a
    hypothetical earlier run in the same process can never widen what a later run may touch."""
    global _scope, _follow, _best_headers
    _hosts.clear()
    _scope, _follow, _best_headers = None, False, None


def allowed_hostnames():
    """Hostnames currently in scope, regardless of port (nmap scans ports; it doesn't know one in advance)."""
    return {h for h, _ in _hosts}


def add_network_host(host, port=None):
    """Add a bare host (and optional port) to scope for a non-HTTP CTF target, e.g. 'nc host 1337'.
    Does not touch _scope/http(s) state, so http_fetch etc. are unaffected; used only by nmap_scan/ffuf_scan."""
    host = (host or "").strip().lower()
    if not host or len(_hosts) >= MAX_HOSTS:
        return
    _hosts.add((host, int(port)) if port else (host, 0))


def host_in_scope(host):
    return (host or "").strip().lower() in allowed_hostnames()


def set_scope(url, follow_redirects=False, extra_urls=(), allow_x_headers=True):
    """Lock both web tools to this site (same host and port).

    extra_urls: more sites the user named in the prompt; they are in scope too.
    follow_redirects: a redirect to a new host is followed and that host is added (up to MAX_HOSTS).
    """
    global _scope, _follow, _best_headers, _allow_x
    _best_headers = None
    _allow_x = allow_x_headers
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError(f"not a usable http(s) URL: {url}")
    _scope = (p.hostname.lower(), _port(p), url)
    _hosts.clear()
    _hosts.add(_hostkey(p))
    for extra in extra_urls:
        e = urllib.parse.urlsplit(extra)
        if e.scheme in ("http", "https") and e.hostname and len(_hosts) < MAX_HOSTS:
            _hosts.add(_hostkey(e))
    _follow = bool(follow_redirects)


def _resolve(url):
    if _scope is None:
        raise ValueError("no web target set for this run")
    full = urllib.parse.urljoin(_scope[2], url)
    p = urllib.parse.urlsplit(full)
    if p.scheme not in ("http", "https") or _hostkey(p) not in _hosts:
        allowed = ", ".join(f"{h}:{pt}" for h, pt in sorted(_hosts))
        raise ValueError(f"out of scope: {full} (this run may only touch {allowed})")
    return full


class _ScopedRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            _resolve(newurl)
        except ValueError:
            p = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
            if _follow and p.scheme in ("http", "https") and p.hostname and len(_hosts) < MAX_HOSTS:
                _hosts.add(_hostkey(p))
                print(f"[scope] following redirect to a new host: {p.hostname}:{_port(p)}")
            else:
                # Not allowed to leave the site: do not follow. Returning None makes urllib hand back
                # the 3xx response itself, so the caller still sees the status and Location header.
                return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _notes(status, headers, full, text):
    """Extra facts for the model: an unfollowed redirect, and the hosts the page pulls resources from."""
    notes = []
    loc = headers.get("Location")
    if 300 <= int(status) < 400 and loc:
        target = urllib.parse.urljoin(full, loc)
        try:
            _resolve(target)
        except ValueError:
            notes.append(f"redirect NOT followed (outside scope): {target}")
    for r in _source_redirects(text) if text else []:
        notes.append(f"source redirect (UNVERIFIED, not followed): {r}")
    if "html" in (headers.get("Content-Type") or "").lower() and text:
        tok = re.search(r"data-cf-beacon=['\"][^'\"]*?\"?token\"?\s*:\s*\"([0-9a-f]{16,})\"", text) or \
            re.search(r"token&quot;:&quot;([0-9a-f]{16,})", text)
        if tok:
            notes.append(f"Cloudflare Web Analytics token: {tok.group(1)} (the same token on another site links both to one Cloudflare account)")
        inside, outside = [], []
        for m in re.finditer(r"""(?:src|href)\s*=\s*["']([^"'#\s]+)""", text, re.I):
            u = urllib.parse.urljoin(full, m.group(1))
            if urllib.parse.urlsplit(u).scheme not in ("http", "https"):
                continue
            try:
                _resolve(u)
                inside.append(u)
            except ValueError:
                outside.append(u)
        dedupe = lambda xs: list(dict.fromkeys(xs))[:25]
        if inside:
            notes.append("in-scope resources (fetch the scripts with http_fetch):\n  " + "\n  ".join(dedupe(inside)))
        if outside:
            hosts = sorted({urllib.parse.urlsplit(u).hostname for u in outside})
            notes.append("out-of-scope resources (NOT fetchable in this run; report them as findings): "
                         + ", ".join(hosts) + "\n  " + "\n  ".join(dedupe(outside)))
    return "\n\n".join(notes)


def http_fetch(url, method="GET", headers=None, body=None, offset=0):
    try:
        full = _resolve(url)
    except ValueError as e:
        return f"refused: {e}"
    method = (method or "GET").upper()
    if method not in METHODS:
        return f"method not allowed: {method}. Allowed: {sorted(METHODS)}"
    data = body.encode("utf-8") if isinstance(body, str) and body else None
    req = urllib.request.Request(full, data=data, method=method)
    sent = _default_headers()  # browser-like headers; the model's own headers override them
    dropped = []
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk in HEADER_ALLOW or (_allow_x and lk.startswith("x-")):
            sent[str(k)] = str(v)
        else:
            dropped.append(str(k))  # e.g. a made-up "reason" header would be sent to the target
    for k, v in sent.items():
        req.add_header(k, v)
    opener = urllib.request.build_opener(_ScopedRedirects)
    try:
        resp = opener.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        resp = e  # still has status, headers and a body
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        return f"request failed: {e}"
    raw = resp.read(MAX_BODY_READ)
    status = getattr(resp, "status", None) or resp.getcode()
    final = resp.geturl()
    # A redirect inside the site is followed, so show both URLs; otherwise the label looks wrong.
    head = [f"{method} {full} -> {status}" + (f" (followed redirect to {final})" if final != full else "")]
    head += [f"{k}: {v}" for k, v in resp.headers.items() if k.lower() in KEEP_HEADERS]
    head.append("request headers sent: " + ", ".join(f"{k}={v[:40]}" for k, v in sent.items()))
    ctype = resp.headers.get("Content-Type", "")
    if raw and (b"\x00" in raw[:1024] or ctype.startswith(("image/", "application/octet"))):
        text = "(binary body, first 128 bytes as hex) " + raw[:128].hex(" ")
        total = len(raw)
    else:
        decoded = raw.decode("utf-8", errors="replace")
        total = len(decoded)
        start = max(int(offset or 0), 0)
        text = decoded[start:start + PAGE_CHARS]
        if start + PAGE_CHARS < total:
            text += f"\n...[showing {start}-{start + PAGE_CHARS} of {total} chars; call again with offset={start + PAGE_CHARS}]"
            if total > 20000:
                text += "\nThis file is large: use http_download on it (saves, hashes and scans it locally) instead of paging."
    notes = "" if offset else _notes(status, resp.headers, full, "" if text.startswith("(binary") else decoded)
    if dropped:
        notes = (notes + "\n\n" if notes else "") + (
            f"ignored headers (not sent, not on the allowed list): {', '.join(dropped)}")
    return "\n".join(head) + "\n\n" + text + (("\n\n" + notes) if notes else "")


def _ioc_summary(text):
    """Local scan of a downloaded file: URLs and hosts it mentions, and where risky APIs appear."""
    urls = list(dict.fromkeys(re.findall(r"https?://[^\s\"'<>\\)]{4,200}", text)))
    hosts = sorted({urllib.parse.urlsplit(u).hostname or "" for u in urls} - {""})
    lines = [f"urls mentioned ({len(urls)}):" + ("\n  " + "\n  ".join(urls[:40]) if urls else " (none)"),
             "hosts: " + (", ".join(hosts) or "(none)")]
    for r in _source_redirects(text):
        lines.append(f"source redirect (UNVERIFIED, not followed): {r}")
    for kw in _IOC_KEYWORDS:
        i = text.find(kw)
        if i >= 0:
            snippet = text[max(0, i - 50):i + 90].replace("\n", " ")
            lines.append(f"'{kw}' x{text.count(kw)}, first: ...{snippet}...")
    return "\n".join(lines)


def http_download(url):
    """GET one in-scope URL, save the body under output/web/ (never executed), return a local IOC summary."""
    import hashlib
    try:
        full = _resolve(url)
    except ValueError as e:
        return f"refused: {e}"
    req = urllib.request.Request(full, method="GET", headers=_default_headers())
    try:
        resp = urllib.request.build_opener(_ScopedRedirects).open(req, timeout=30)
    except urllib.error.HTTPError as e:
        resp = e
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        return f"request failed: {e}"
    raw = resp.read(MAX_DOWNLOAD)
    status = getattr(resp, "status", None) or resp.getcode()
    digest = hashlib.sha256(raw).hexdigest()
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    leaf = re.sub(r"[^\w.-]+", "_", urllib.parse.urlsplit(full).path.rsplit("/", 1)[-1] or "index")[:40]
    saved = DOWNLOADS / f"{digest[:12]}_{leaf}.txt"
    saved.write_bytes(raw)
    meta = [f"GET {full} -> {status}", f"bytes: {len(raw)}", f"sha256: {digest}", f"saved: {saved}"]
    for k in ("Content-Type", "Last-Modified", "ETag"):
        if resp.headers.get(k):
            meta.append(f"{k}: {resp.headers[k]}")
    return "\n".join(meta) + "\n\n" + _ioc_summary(raw.decode("utf-8", errors="replace"))


CLOAK_UAS = [
    ("chrome-desktop", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    ("iphone-safari", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"),
    ("curl", "curl/8.5.0"),
    ("cypress-default", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Cypress/16.2.1 Chrome/138.0.7204.251 Electron/37.7.0 Safari/537.36"),
]


CLOAK_HEADER_SETS = [
    ("bare", {}),
    ("browser", {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
                 "Accept-Language": "en-US,en;q=0.9"}),
]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None  # hand back the 3xx itself


def cloak_check(url):
    """Fetch one in-scope URL with several user agents, without following redirects, and compare the answers."""
    import hashlib
    try:
        full = _resolve(url)
    except ValueError as e:
        return f"refused: {e}"
    import difflib
    global _best_headers
    opener = urllib.request.build_opener(_NoRedirect)
    rows, seen, bodies, sent_by = [], set(), {}, {}
    attempts = [(label, ua, hlabel, extra) for label, ua in CLOAK_UAS for hlabel, extra in CLOAK_HEADER_SETS]
    for i, (label, ua, hlabel, extra) in enumerate(attempts):
        key = f"{label}/{hlabel}"
        print(f"[cloak] {i + 1}/{len(attempts)} {key} ...")  # this block is one long call with no other
        headers = {"User-Agent": ua, **extra}                # progress output, so show it's alive
        req = urllib.request.Request(full, method="GET", headers=headers)
        try:
            resp = opener.open(req, timeout=8)
        except urllib.error.HTTPError as e:
            resp = e
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            rows.append(f"{key:26} request failed: {e}")
            # A DNS/connection-level failure on the first attempt will repeat identically for every
            # other user agent and header set -- they change what is sent, not whether the host answers
            # at all. Stop instead of burning through the rest at the same timeout each.
            if i == 0:
                print(f"[cloak] {full} did not answer at all ({e}); skipping the rest of the cloak check")
                rows.append(f"(skipped the remaining {len(attempts) - 1} checks: the host itself did not "
                            "answer, so a different user agent or header set would not change that)")
                return f"cloak check for {full}\n" + "\n".join(rows)
            continue
        body = resp.read(200_000)
        status = getattr(resp, "status", None) or resp.getcode()
        digest = hashlib.sha256(body).hexdigest()[:12]
        seen.add((status, digest))
        bodies[key] = (status, digest, body)
        sent_by[key] = headers
        loc = resp.headers.get("Location")
        rows.append(f"{key:26} HTTP {status}  {len(body):>7} bytes  sha256 {digest}" + (f"  Location: {loc}" if loc else ""))
    extras = []
    # Save each distinct body so it can be diffed by hand, and show how the 200 bodies differ.
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    host = (urllib.parse.urlsplit(full).hostname or "host")
    saved = {}
    for key, (status, digest, body) in bodies.items():
        path = DOWNLOADS / f"cloak_{host}_{digest}.txt"
        path.write_bytes(body)
        saved[digest] = path
    ok = [(len(b), k) for k, (s, d, b) in bodies.items() if s == 200]
    if ok:
        best_key = max(ok, key=lambda t: t[0])[1]  # largest 200 body; ties keep the first (desktop Chrome)
        base = bodies[best_key][2].decode("utf-8", errors="replace").splitlines()
        for _, k in ok:
            if k != best_key and bodies[k][1] != bodies[best_key][1]:
                other = bodies[k][2].decode("utf-8", errors="replace").splitlines()
                diff = [l for l in difflib.unified_diff(base, other, best_key, k, lineterm="", n=0)][:12]
                extras.append(f"body diff {best_key} vs {k}:\n  " + "\n  ".join(l[:200] for l in diff))
        if len({s for s, _, _ in bodies.values()}) > 1:
            _best_headers = dict(sent_by[best_key])  # later fetches use the headers that got the real page
            extras.append(f"later http_fetch/http_download calls will send the headers of {best_key}")
    verdict = ("RESPONSES DIFFER by client: cloaking or bot filtering is likely (compare status, size and hash above)."
               if len(seen) > 1 else "Responses were identical for every client.")
    legend = ("headers sent: bare = User-Agent only; browser = User-Agent + Accept + Accept-Language. "
              f"Bodies saved under {DOWNLOADS} as cloak_{host}_<sha>.txt")
    return f"cloak check for {full}\n" + "\n".join(rows) + "\n" + legend + "\n" + verdict + ("\n" + "\n".join(extras) if extras else "")


def sample_page(url, n=10):
    """Fetch the same in-scope URL n times (1 per second, at most 20) as one client and tally what varies:
    status, body hash, and the redirect targets written in the page. Tells random assignment from per-client rules."""
    import hashlib
    import time
    try:
        full = _resolve(url)
    except ValueError as e:
        return f"refused: {e}"
    n = min(max(int(n or 1), 1), 20)
    opener = urllib.request.build_opener(_NoRedirect)
    hashes, targets, statuses = {}, {}, {}
    for i in range(n):
        if i:
            time.sleep(1)
        req = urllib.request.Request(full, method="GET", headers=_default_headers())
        try:
            resp = opener.open(req, timeout=20)
        except urllib.error.HTTPError as e:
            resp = e
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            statuses[f"failed: {e}"] = statuses.get(f"failed: {e}", 0) + 1
            continue
        body = resp.read(200_000)
        status = str(getattr(resp, "status", None) or resp.getcode())
        statuses[status] = statuses.get(status, 0) + 1
        h = hashlib.sha256(body).hexdigest()[:12]
        hashes[h] = hashes.get(h, 0) + 1
        found = _source_redirects(body.decode("utf-8", errors="replace"))
        host = (urllib.parse.urlsplit(found[0].split("  params:")[0]).hostname if found else None) or "(no redirect in page)"
        targets[host] = targets.get(host, 0) + 1
    fmt = lambda d: ", ".join(f"{k} x{v}" for k, v in sorted(d.items(), key=lambda kv: -kv[1]))
    return (f"sampled {full} {n} times as one client\nstatus: {fmt(statuses)}\n"
            f"distinct bodies (sha256): {fmt(hashes)}\nfirst redirect target in page: {fmt(targets)}\n"
            + ("One client saw more than one target: the assignment is random or depends on state (time, IP), not on the client."
               if len(targets) > 1 else "One client always saw the same target."))


def _npx():
    return shutil.which("npx.cmd" if IS_WINDOWS else "npx") or shutil.which("npx")


def _summarize(r):
    lines = [f"url: {r.get('url')}", f"title: {r.get('title')}"]
    if r.get("error"):
        lines.append(f"ERROR during run: {r['error']}")
    for a in r.get("actions", []):
        lines.append(f"action {a}")
    if r.get("docHeaders"):
        lines.append("page request headers Cypress sent (may be partial): " + json.dumps(r["docHeaders"]))
    cookies = r.get("cookies") or []
    lines.append("cookies: " + (", ".join(
        f"{c['name']}={c['value']}{' (httpOnly)' if c.get('httpOnly') else ''}" for c in cookies) or "(none)"))
    lines.append("localStorage: " + json.dumps(r.get("localStorage") or {}))
    lines.append("sessionStorage: " + json.dumps(r.get("sessionStorage") or {}))
    con = r.get("console") or []
    lines.append("console:" + ("\n  " + "\n  ".join(con[:20]) if con else " (empty)"))
    reqs = r.get("requests") or []
    lines.append("requests:" + ("\n  " + "\n  ".join(reqs[:25]) if reqs else " (none)"))
    html = r.get("html") or ""
    # Cypress injects its own script into <head>; hide it so the real page shows.
    html = re.sub(r"<script[^>]*>(?:(?!</script>).)*parent\.Cypress(?:(?!</script>).)*</script>", "", html, flags=re.S)
    lines.append(f"rendered html (first 2500 of {len(html)} chars, use http_fetch to page the raw source):\n{html[:2500]}")
    return "\n".join(lines)


def cypress_inspect(url, actions=None):
    try:
        full = _resolve(url)
    except ValueError as e:
        return f"refused: {e}"
    npx = _npx()
    if not npx:
        return "npx was not found. Install Node.js to use cypress_inspect."
    if not (WEB_DIR / "node_modules" / "cypress").exists():
        return "Cypress is not installed. Run: cd tools/web && npm install cypress"
    clean = []
    for a in (actions or [])[:MAX_ACTIONS]:
        t = a.get("type")
        if t not in ("click", "type", "eval", "wait"):
            return f"unknown action type: {t}. Allowed: click, type, eval, wait"
        clean.append({k: a.get(k) for k in ("type", "selector", "text", "code", "ms") if a.get(k) is not None})
    RESULTS.mkdir(exist_ok=True)
    out_file = RESULTS / "result.json"
    out_file.unlink(missing_ok=True)
    (RESULTS / "request.json").write_text(json.dumps({"url": full, "actions": clean}), encoding="utf-8")
    env = os.environ.copy()
    if IS_WINDOWS and "CYPRESS_CACHE_FOLDER" not in env:
        # Microsoft Store Python sandboxes AppData, so child processes cannot see the default
        # Cypress cache there. Keep the cache in a normal folder instead.
        env["CYPRESS_CACHE_FOLDER"] = str(Path.home() / ".cache" / "cypress")
    try:
        proc = subprocess.run(
            [npx, "cypress", "run", "--browser", "electron", "--spec", "cypress/e2e/inspect.cy.js"],
            cwd=WEB_DIR, capture_output=True, stdin=subprocess.DEVNULL, timeout=240, env=env,
            creationflags=NO_WINDOW if IS_WINDOWS else 0,
        )
    except subprocess.TimeoutExpired:
        return "cypress timed out after 240s"
    except OSError as e:
        return f"cypress could not start: {e}"
    if not out_file.exists():
        log = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
        return f"cypress produced no result (exit {proc.returncode}):\n{log[-1500:]}"
    return _summarize(json.loads(out_file.read_text(encoding="utf-8")))


# ------------------------------------------------------------------ passive pentest checks
# Read-only: a normal GET/HEAD and a normal TLS handshake, same as any browser visiting the site.
# Available in every mode, including recon/blue/red -- unlike nmap_scan/ffuf_scan these never probe
# anything the server wasn't already going to answer for an ordinary visitor.

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS: tells browsers to only ever use HTTPS for this site. Missing lets an attacker downgrade a visitor to plain HTTP.",
    "content-security-policy": "CSP: restricts which scripts/styles/frames the page may load. Missing makes stored/reflected XSS far more dangerous.",
    "x-frame-options": "Clickjacking protection: stops the page being embedded in another site's <iframe>. (CSP's frame-ancestors supersedes this if present.)",
    "x-content-type-options": "Should be 'nosniff'. Missing lets some browsers guess a file's type and execute it as something more dangerous than intended.",
    "referrer-policy": "Controls how much of this site's URL is leaked to other sites via the Referer header when a visitor clicks a link away.",
    "permissions-policy": "Restricts which browser features (camera, geolocation, etc.) the page may use.",
    "cross-origin-opener-policy": "Isolates this page's window from cross-origin popups/tabs (helps against some side-channel and tabnabbing attacks).",
}


def security_headers(url=None):
    """Check a page's response for common security headers (HSTS, CSP, X-Frame-Options, etc.) and for
    Secure/HttpOnly/SameSite flags on any cookies it sets. Passive: one normal GET, same as a browser."""
    try:
        full = _resolve(url or (_scope[2] if _scope else ""))
    except ValueError as e:
        return f"refused: {e}"
    req = urllib.request.Request(full, method="GET", headers=_default_headers())
    try:
        resp = urllib.request.build_opener(_ScopedRedirects).open(req, timeout=20)
    except urllib.error.HTTPError as e:
        resp = e
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        return f"request failed: {e}"
    present, missing = [], []
    for h, note in SECURITY_HEADERS.items():
        v = resp.headers.get(h)
        (present if v else missing).append(f"{h}: {v}" if v else f"{h} -- MISSING. {note}")
    cookie_lines = []
    for raw in resp.headers.get_all("Set-Cookie") or []:
        name = raw.split("=", 1)[0].strip()
        flags = [f for f in ("Secure", "HttpOnly", "SameSite") if f.lower() in raw.lower()]
        gaps = [f for f in ("Secure", "HttpOnly", "SameSite") if f not in flags]
        cookie_lines.append(f"{name}: has {', '.join(flags) or '(none)'}"
                            + (f"; missing {', '.join(gaps)}" if gaps else ""))
    out = [f"security headers for {full} (HTTP {getattr(resp, 'status', None) or resp.getcode()})", ""]
    out += ["-- present --"] + (present or ["(none)"])
    out += ["", "-- missing --"] + (missing or ["(none -- all checked headers present)"])
    out += ["", "-- cookies --"] + (cookie_lines or ["(no Set-Cookie on this response)"])
    return "\n".join(out)


def tls_info(host=None, port=443):
    """Check the site's TLS: protocol version, cipher, and certificate subject/issuer/expiry. A normal
    TLS handshake and certificate validation, same as a browser connecting -- nothing is sent beyond
    the standard TLS ClientHello. Only the in-scope host (or the main target's host) is allowed."""
    host = (host or (_scope[0] if _scope else "")).strip().lower()
    try:
        port = int(port or 443)
    except (TypeError, ValueError):
        return "port must be a number"
    if not host:
        return "no host given and no web target set for this run"
    if not host_in_scope(host):
        allowed = ", ".join(sorted(allowed_hostnames())) or "(none set)"
        return f"refused: {host} is not in scope for this run. In scope: {allowed}"
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                version = tls.version()
                cipher = tls.cipher()
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return f"TLS handshake reached {host}:{port} but certificate verification FAILED: {e}"
    except (socket.timeout, TimeoutError):
        return f"connection to {host}:{port} timed out"
    except (socket.gaierror, ConnectionRefusedError, OSError) as e:
        return f"could not connect to {host}:{port}: {e}"
    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        try:
            expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
            days_left = (expiry - datetime.datetime.now(datetime.timezone.utc)).days
        except ValueError:
            pass
    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    lines = [
        f"TLS for {host}:{port}",
        f"protocol: {version}",
        f"cipher: {cipher[0] if cipher else 'unknown'}",
        f"certificate subject: {subject.get('commonName', '(none)')}",
        f"certificate issuer: {issuer.get('organizationName', issuer.get('commonName', '(unknown)'))}",
        f"valid until: {not_after}" + (f" ({days_left} days left)" if days_left is not None else ""),
        f"subject alt names: {', '.join(sans) or '(none)'}",
        "certificate verification: PASSED (chain and hostname both check out)",
    ]
    if days_left is not None and days_left < 30:
        lines.append(f"WARNING: certificate expires in {days_left} days")
    return "\n".join(lines)


_GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
_TECH_SIGNATURES = [
    # (substring found in HTML/headers/cookies, what it suggests)
    ("wp-content", "WordPress"), ("wp-includes", "WordPress"), ("x-pingback", "WordPress"),
    ("laravel_session", "Laravel (PHP)"), ("csrftoken", "Django (Python)"), ("django", "Django (Python)"),
    ("phpsessid", "PHP"), ("jsessionid", "Java (Servlet/JSP)"), ("asp.net_sessionid", "ASP.NET"),
    ("x-aspnet-version", "ASP.NET"), ("x-drupal-cache", "Drupal"), ("shopify", "Shopify"),
    ("cf-ray", "behind Cloudflare"), ("__next_data__", "Next.js"), ("_app-", "React (bundled app)"),
    ("ng-version", "Angular"), ("data-react", "React"), ("vue", "Vue.js"), ("/_nuxt/", "Nuxt.js"),
]


def tech_fingerprint(url=None):
    """Guess the site's stack from a single normal GET: Server/X-Powered-By headers, a <meta
    generator> tag, cookie names, and common framework markers in the HTML. Passive and best-effort --
    this is pattern matching on a public response, not a definitive identification."""
    try:
        full = _resolve(url or (_scope[2] if _scope else ""))
    except ValueError as e:
        return f"refused: {e}"
    req = urllib.request.Request(full, method="GET", headers=_default_headers())
    try:
        resp = urllib.request.build_opener(_ScopedRedirects).open(req, timeout=20)
    except urllib.error.HTTPError as e:
        resp = e
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        return f"request failed: {e}"
    body = resp.read(MAX_BODY_READ).decode("utf-8", errors="replace")
    low = body.lower()
    cookie_names = [c.split("=", 1)[0].strip() for c in (resp.headers.get_all("Set-Cookie") or [])]
    hay = low + " " + " ".join(cookie_names).lower() + " " + str(resp.headers).lower()
    hits = sorted({label for needle, label in _TECH_SIGNATURES if needle in hay})
    gen = _GENERATOR_RE.search(body)
    lines = [f"tech fingerprint for {full}"]
    lines.append(f"Server header: {resp.headers.get('Server', '(not sent)')}")
    lines.append(f"X-Powered-By: {resp.headers.get('X-Powered-By', '(not sent)')}")
    if gen:
        lines.append(f"meta generator: {gen.group(1)}")
    lines.append("markers found: " + (", ".join(hits) if hits else "(none of the common markers matched)"))
    lines.append("cookies set: " + (", ".join(cookie_names) if cookie_names else "(none)"))
    lines.append("note: pattern matching on one page, not exhaustive or certain.")
    return "\n".join(lines)