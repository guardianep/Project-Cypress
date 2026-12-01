"""Web tools for the CTF agent. Both tools are locked to the single challenge site.

http_fetch      raw HTTP request (headers, cookies, POST bodies), response paged by offset
cypress_inspect real browser via Cypress: renders JS, clicks, types, evals, dumps DOM/cookies/storage/console
"""
import json
import os
import re
import shutil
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

_scope = None  # (scheme, hostname, port, base_url)


def _port(parts):
    return parts.port or (443 if parts.scheme == "https" else 80)


def set_scope(url):
    """Lock both web tools to this site (same host and port)."""
    global _scope
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError(f"not a usable http(s) URL: {url}")
    _scope = (p.hostname.lower(), _port(p), url)


def _resolve(url):
    if _scope is None:
        raise ValueError("no web target set for this run")
    full = urllib.parse.urljoin(_scope[2], url)
    p = urllib.parse.urlsplit(full)
    if p.scheme not in ("http", "https") or (p.hostname or "").lower() != _scope[0] or _port(p) != _scope[1]:
        raise ValueError(f"out of scope: {full} (this run may only touch {_scope[0]}:{_scope[1]})")
    return full


class _ScopedRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _resolve(newurl)  # raises if the redirect leaves the challenge site
        return super().redirect_request(req, fp, code, msg, headers, newurl)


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
    for k, v in (headers or {}).items():
        req.add_header(str(k), str(v))
    if "User-Agent" not in (headers or {}):
        req.add_header("User-Agent", "Mozilla/5.0 (CTF agent)")
    opener = urllib.request.build_opener(_ScopedRedirects)
    try:
        resp = opener.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        resp = e  # still has status, headers and a body
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        return f"request failed: {e}"
    raw = resp.read(MAX_BODY_READ)
    status = getattr(resp, "status", None) or resp.getcode()
    head = [f"{method} {resp.geturl()} -> {status}"]
    head += [f"{k}: {v}" for k, v in resp.headers.items()]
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
    return "\n".join(head) + "\n\n" + text


def _npx():
    return shutil.which("npx.cmd" if IS_WINDOWS else "npx") or shutil.which("npx")


def _summarize(r):
    lines = [f"url: {r.get('url')}", f"title: {r.get('title')}"]
    if r.get("error"):
        lines.append(f"ERROR during run: {r['error']}")
    for a in r.get("actions", []):
        lines.append(f"action {a}")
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