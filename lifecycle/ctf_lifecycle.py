#!/usr/bin/env python3
"""Authorized CTF lifecycle runner.

Replicates the manual steps a CTF team takes on a single authorized challenge
site, with human approval gates instead of an autonomous agent:

  scope -> recon -> collect -> triage -> analyze -> exploit -> verify -> report

Design rules (deliberate, do not weaken):
- Scope locks all network access to one authorized origin chosen by the
  operator. Recon and collect never leave that origin.
- The exploit stage runs only reviewed techniques from the fixed library in
  lifecycle/techniques.py, only on collected file copies, and only when the
  operator passes --confirm for that specific technique and file.
- Nothing here plans autonomously, pivots to other hosts, guesses credentials
  against services, executes challenge-provided code, or persists anywhere.
- verify is read-only: one GET of a challenge page on the locked origin.

Usage:
  python3 lifecycle/ctf_lifecycle.py scope --url https://challenge.example/ [--note "..."]
  python3 lifecycle/ctf_lifecycle.py recon
  python3 lifecycle/ctf_lifecycle.py collect
  python3 lifecycle/ctf_lifecycle.py triage
  python3 lifecycle/ctf_lifecycle.py analyze
  python3 lifecycle/ctf_lifecycle.py exploit --technique <id> --file <name> --confirm
  python3 lifecycle/ctf_lifecycle.py verify --flag 'CTF{...}' --page <challenge-page-path>
  python3 lifecycle/ctf_lifecycle.py report
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE_DIR = ROOT / "challenges" / "lifecycle"
FILES_DIR = STATE_DIR / "files"
OUT_DIR = STATE_DIR / "artifacts"
LEDGER = STATE_DIR / "ledger.jsonl"
STATE = STATE_DIR / "state.json"
INSPECTOR_JS = "results/request.json"
INSPECTOR_RESULT = "results/result.json"
VERIFY_TOOL = ROOT / "tools" / "flags" / "verify_flag.py"

sys.path.insert(0, str(ROOT / "lifecycle"))
import techniques  # noqa: E402

DOC_EXTENSIONS = {"html", "htm", "php", "asp", "aspx", "jsp"}


def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def ledger(event: dict):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
    with LEDGER.open("a") as fh:
        fh.write(json.dumps(event) + "\n")


def load_state() -> dict:
    if not STATE.exists():
        die("no scope set; run the scope stage first")
    return json.loads(STATE.read_text())


def save_state(state: dict):
    STATE.write_text(json.dumps(state, indent=2))


def _port(parts):
    return parts.port or (443 if parts.scheme == "https" else 80)


def _origin(url: str):
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        die(f"not a usable http(s) URL: {url}")
    return p.hostname.lower(), _port(p)


def in_scope(url: str) -> bool:
    return _origin(url) == tuple(load_state()["scope_origin"])


def page_like(href: str) -> bool:
    suffix = Path(urllib.parse.urlsplit(href).path).suffix.lstrip(".").lower()
    return suffix in DOC_EXTENSIONS or suffix == ""


def resolve(url: str) -> str:
    base = load_state()["scope_url"]
    full = urllib.request.urljoin(base, url)
    if not in_scope(full):
        die(f"out of scope: {full} (locked to {base})")
    return full


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------- stages ----------

def cmd_scope(args):
    url = args.url.rstrip("/") + "/"
    _origin(url)  # validate
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state = {
        "scope_url": url,
        "scope_origin": list(_origin(url)),
        "note": args.note or "",
        "authorized": True,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "pages": [],
        "files": {},
        "findings": [],
        "confirmed": [],
        "verified_flags": [],
    }
    save_state(state)
    ledger({"stage": "scope", "url": url, "note": args.note or ""})
    print(f"scope locked to {url}")
    print("confirm you are authorized to test this target before continuing.")


def run_inspector(url: str) -> dict:
    web = ROOT / "tools" / "web"
    (web / "results").mkdir(exist_ok=True)
    code = (
        "JSON.stringify({title:document.title,"
        "links:Array.from(document.querySelectorAll('a')).map(a=>({href:a.href,text:(a.textContent||'').trim().slice(0,120)})),"
        "text:document.body.innerText.slice(0,2500)})"
    )
    (web / INSPECTOR_JS).write_text(json.dumps({"url": url, "actions": [{"type": "eval", "code": code}]}))
    proc = subprocess.run(
        ["npx", "cypress", "run", "--spec", "cypress/e2e/inspect.cy.js"],
        cwd=web, capture_output=True, text=True,
    )
    result_path = web / INSPECTOR_RESULT
    if not result_path.exists():
        die(f"inspector produced no result (cypress exit {proc.returncode}); see tools/web output")
    result = json.loads(result_path.read_text())
    if result.get("error"):
        die(f"inspector failed on {url}: {result['error'][:200]}")
    try:
        return json.loads(result["actions"][0].split("eval returned ", 1)[1])
    except (KeyError, IndexError, ValueError):
        die(f"inspector returned no page data for {url}")


def cmd_recon(args):
    state = load_state()
    base = state["scope_url"]
    home = run_inspector(base)
    pages = [{"url": base, "title": home.get("title", ""), "text": home.get("text", "")}]
    seen = {base}
    for link in home.get("links", []):
        href = link.get("href", "")
        if not href or href.rstrip("/") == base.rstrip("/") or href.startswith("mailto:"):
            continue
        if page_like(href):
            if href not in seen and in_scope(href):
                seen.add(href)
                page = run_inspector(href)
                pages.append({"url": href, "title": page.get("title", ""),
                              "text": page.get("text", ""), "links": page.get("links", [])})
    state["pages"] = pages
    # flag-shaped strings already visible in page source count as a finding
    for page in pages:
        for hit in set(re.findall(r"[A-Za-z0-9_]{1,12}\{[ -~]{4,120}\}", json.dumps(page))):
            state["findings"].append({"source": page["url"], "technique": "page-source", "candidate": hit})
    save_state(state)
    ledger({"stage": "recon", "pages": [p["url"] for p in pages]})
    print(f"recon visited {len(pages)} in-scope page(s):")
    for page in pages:
        print(f"  - {page['title']}: {page['url']}")


def cmd_collect(args):
    state = load_state()
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    collected = state["files"]
    visited = {p["url"].rstrip("/") for p in state["pages"]}
    for page in state["pages"]:
        for link in page.get("links", []):
            href = link.get("href", "")
            if not href or not in_scope(href):
                continue
            name = Path(urllib.parse.urlsplit(href).path).name or "unnamed"
            if name in collected:
                continue
            if page_like(href):
                if href.rstrip("/") in visited:
                    continue  # already rendered as a page
                # page-like but never rendered: fetch once and keep only if
                # the server says it is not a document
                req = urllib.request.Request(href, headers={"User-Agent": "Mozilla/5.0 ctf-lifecycle"})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    ctype = resp.headers.get("Content-Type", "")
                    data = resp.read()
                if "html" in ctype.lower():
                    continue
            else:
                req = urllib.request.Request(href, headers={"User-Agent": "Mozilla/5.0 ctf-lifecycle"})
                data = urllib.request.urlopen(req, timeout=30).read()
            (FILES_DIR / name).write_bytes(data)
            collected[name] = {"url": href, "bytes": len(data),
                               "sha256": hashlib.sha256(data).hexdigest(), "page": page["url"]}
            print(f"collected {name} ({len(data)} bytes)")
    save_state(state)
    ledger({"stage": "collect", "files": {k: v["sha256"] for k, v in collected.items()}})


def cmd_triage(args):
    state = load_state()
    for name, meta in state["files"].items():
        info = techniques.file_info(FILES_DIR / name)
        meta.update(info)
        print(f"{name}: {info['magic']} / .{info['extension']} / {info['size']}B / {info['sha256'][:12]}")
    save_state(state)
    ledger({"stage": "triage", "files": {k: v["magic"] for k, v in state["files"].items()}})


def cmd_analyze(args):
    state = load_state()
    proposals = []
    for name, meta in state["files"].items():
        data = (FILES_DIR / name).read_bytes()
        meta.update(techniques.file_info(FILES_DIR / name))
        for tech_id, detector in techniques.DETECTORS.items():
            applies, reason = detector(meta, data)
            if applies:
                proposals.append({"file": name, "technique": tech_id, "reason": reason})
    state["proposals"] = proposals
    save_state(state)
    ledger({"stage": "analyze", "proposals": proposals})
    print(f"{len(proposals)} technique proposal(s):")
    for p in proposals:
        print(f"  {p['file']:22} -> {p['technique']:18} ({p['reason']})")
    print("\nrun a proposal with: exploit --technique <id> --file <name> --confirm")


def _apply_technique(state, technique_id, filename):
    if technique_id not in techniques.APPLIERS:
        die(f"unknown technique {technique_id}; library: {', '.join(techniques.APPLIERS)}")
    path = FILES_DIR / filename
    if not path.exists():
        die(f"{filename} was not collected")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    run_dir = OUT_DIR / f"{technique_id}-{path.stem}"
    run_dir.mkdir(exist_ok=True)
    result = techniques.APPLIERS[technique_id](path, run_dir)
    entry = {"file": filename, "technique": technique_id,
             "candidates": result["candidates"], "notes": result["notes"], "artifacts": str(run_dir)}
    state["confirmed"].append(entry)
    save_state(state)
    ledger({"stage": "exploit", **entry})
    print(f"technique {technique_id} applied to {filename}:")
    for note in result["notes"]:
        print(f"  - {note}")
    for cand in result["candidates"]:
        print(f"  candidate: {cand}")
    if result["candidates"]:
        print("verify with: verify --flag '<candidate>' --page <challenge-page-path>")
    return entry


def cmd_exploit(args):
    state = load_state()
    if not args.confirm:
        die("the exploit stage requires --confirm for the specific technique and file")
    _apply_technique(state, args.technique, args.file)


def cmd_run(args):
    """Semi-automatic: read-only stages chain, then each proposed technique
    waits for an explicit interactive yes before it runs."""
    if not STATE.exists() and not args.url:
        die("no scope set; pass --url for the authorized challenge site")
    if not STATE.exists():
        cmd_scope(argparse.Namespace(url=args.url, note=args.note))
    for fn in (cmd_recon, cmd_collect, cmd_triage, cmd_analyze):
        fn(argparse.Namespace())
    state = load_state()
    for prop in state.get("proposals", []):
        try:
            answer = input(f"apply {prop['technique']} to {prop['file']}? [y/N] ").strip().lower()
        except EOFError:
            answer = "n"
        if answer in ("y", "yes"):
            _apply_technique(load_state(), prop["technique"], prop["file"])
        else:
            print(f"skipped {prop['technique']} on {prop['file']}")
    print("\nnext: verify --flag '<candidate>' --page <challenge-page-path>, then report")


def cmd_verify(args):
    state = load_state()
    page = resolve(args.page)
    proc = subprocess.run([sys.executable, str(VERIFY_TOOL), page, args.flag], capture_output=True, text=True)
    print(proc.stdout.strip())
    verified = "VERIFIED" in proc.stdout
    entry = {"flag": args.flag, "page": page, "verified": verified}
    if verified:
        state["verified_flags"].append(entry)
    save_state(state)
    ledger({"stage": "verify", **entry})
    if not verified:
        sys.exit(2)


def cmd_report(args):
    state = load_state()
    report = [
        f"# CTF lifecycle report — {state['scope_url']}",
        "",
        f"- Scope: {state['scope_url']} ({state.get('note') or 'no note'})",
        f"- Started: {state['started']}",
        f"- Pages visited: {len(state['pages'])}",
        f"- Files collected: {len(state['files'])}",
        "",
        "## Collected files",
        "",
        "| file | magic | ext | size |",
        "|---|---|---|---|",
    ]
    for name, meta in state["files"].items():
        report.append(f"| {name} | {meta.get('magic')} | .{meta.get('extension')} | {meta.get('bytes')}B |")
    report += ["", "## Techniques applied", ""]
    for entry in state["confirmed"]:
        report.append(f"- **{entry['technique']}** on `{entry['file']}` — {'; '.join(entry['notes'])}")
        for cand in entry["candidates"]:
            report.append(f"  - candidate: `{cand}`")
    report += ["", "## Verified flags", ""]
    for entry in state["verified_flags"]:
        report.append(f"- `{entry['flag']}` verified against {entry['page']}")
    if not state["verified_flags"]:
        report.append("- none yet")
    report += ["", "## Evidence ledger", ""]
    report += [f"```\n{line}\n```" for line in LEDGER.read_text().splitlines()]
    out = ROOT / "writeups" / f"lifecycle-{state['scope_origin'][0]}-{time.strftime('%Y%m%d')}.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text("\n".join(report))
    print(f"report written to {out}")


def main():
    parser = argparse.ArgumentParser(description="Authorized CTF lifecycle runner")
    sub = parser.add_subparsers(dest="stage", required=True)

    p = sub.add_parser("run", help="semi-automatic: read-only stages chain, techniques need interactive approval")
    p.add_argument("--url", required=False, help="authorized challenge URL (if scope not yet set)")
    p.add_argument("--note", help="e.g. competition name")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("scope", help="lock the run to one authorized origin")
    p.add_argument("--url", required=True)
    p.add_argument("--note", help="e.g. competition name")
    p.set_defaults(func=cmd_scope)

    for name, help_ in (("recon", "enumerate in-scope pages via the browser inspector"),
                        ("collect", "download linked files into challenges/lifecycle/files"),
                        ("triage", "identify every collected file"),
                        ("analyze", "propose applicable techniques"),
                        ("report", "write the run report")):
        p = sub.add_parser(name, help=help_)
        p.set_defaults(func=globals()[f"cmd_{name}"])

    p = sub.add_parser("exploit", help="apply one fixed technique to one collected file")
    p.add_argument("--technique", required=True)
    p.add_argument("--file", required=True)
    p.add_argument("--confirm", action="store_true", help="explicit approval gate")
    p.set_defaults(func=cmd_exploit)

    p = sub.add_parser("verify", help="check a candidate flag against the site's own checker")
    p.add_argument("--flag", required=True)
    p.add_argument("--page", required=True, help="challenge page path (resolved against the scope)")
    p.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
