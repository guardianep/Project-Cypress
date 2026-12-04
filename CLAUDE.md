# Project Cypress: working notes for Claude Code

Start here: read HANDOFF.md first. It has the current state, which remotes to push to, and the open decisions.

## What this is
A CTF solver. A local model (via OmniRoute) picks tools, the Python runner executes them, and results go back to the model until it reports a flag. Repo: guardianep/Project-Cypress (private).

## Layout
- runner/    Python agent loop (agent.py), tool wrappers (tools.py), config (config.py), model notes (models.md), OmniRoute setup (OMNIROUTE_SETUP.md)
- challenges/ git ignored. Raw challenge files. Do not commit.
- output/    git ignored. Full tool output per run, kept as evidence for writeups.
- writeups/  One markdown writeup per solved challenge. Commit these.
- scripts/, tools/, app/, cves/  Helpers, tool wrappers, Electron GUI (not started), CVE notes.

## Setup
- `python set_up.py --check` reports what is installed (changes nothing); `python set_up.py` does the guided setup; `--yes` does the safe repo-local steps. System-wide installs need their own flag (`--install-omniroute`, `--install-kali-tools`, `--install-exiftool`, `--shortcut`, `--lock-omniroute`). It never prints the OmniRoute key.
- `AI_set_up.md` is the guide users hand to their AI agent. When a requirement or step changes, update `set_up.py`, `AI_set_up.md` and `README.md` together.

## Starting the GUI
- Desktop shortcut "CTF Agent", or `CTF Agent.exe` in the repo root, or `runner\run_gui.bat` (`run_gui_debug.bat` keeps a console for errors). The exe is a tiny launcher built by `tools\launcher\build.ps1` (uses the C# compiler that ships with Windows; it is git ignored). It only starts `runner\gui.py` with pythonw.
- The window starts OmniRoute itself if port 20128 is not answering (`runner/omniroute_launcher.py`: runs `omniroute --no-open` hidden and detached, so it keeps running after the window closes). The header shows "OmniRoute: running / starting / not running". Run also checks it and offers to continue if it cannot start.

- Settings button (header) opens the Settings window: start or stop OmniRoute with the window, starting mode, clear output per run, open report when done, font size, which tools the agent may use (file tools, each web tool, C2 lab tools), model or combo (list from OmniRoute), max steps, max hosts, and the "do you own it or have permission?" check with a trusted-hosts list. Saved to `runner/settings.json` (git ignored) by `runner/settings.py`; the agent reads it at the start of every run, so it also applies to `python agent.py`. Never add a setting that turns off the scope lock or the passive-recon rules.

## How to run the agent
From `runner/` on Windows:
```
python agent.py "The challenge is <file>, <short description>. <what to find>. <constraints>."
```
The first filename-looking token in the prompt is the main target (`[target] ...` is printed). Example: `The challenge is ch15.exe, a 32-bit Windows crackme. ...`

## Agent behavior (runner/agent.py)
- Main target first. Other files in `challenges/` can be read, but the system prompt says to work on the main target first and only open others when it is stuck or another file may hold the flag. Any read of another file prints `[side trip] ...`.
- A reply with no tool call no longer ends the run. The agent nudges the model to keep using tools and call `report_flag`. `MAX_STEPS = 20`.
- Tool output stored in history is capped at 4000 characters (`MAX_RESULT_CHARS`). Identical tool calls return "already ran" instead of re-running.
- `RESULT: no flag found` means the run ended without `report_flag`, either by hitting `MAX_STEPS` or by a model reply with no flag. Check the log above it.
- Known weakness: the model is bad at decoding raw binaries from hex dumps. For crackmes, add `objdump -d -M intel` to the allowed `run_tool` commands and have the model read the check function.
- agent.py.bak* and tools.py.bak* are old broken backups from a local model. They are git ignored. Ignore them or delete them.

## Allowed analysis commands (run_tool)
file, strings, exiftool, binwalk, steghide, zsteg, foremost, pngcheck, xxd, objdump, readelf. Plus `jadx` for .jar and .apk (`sudo apt install jadx` in Kali).

## Other analysis tools (runner/analysis_tools.py, runner/linux_tools.py)
- `analysis_tools.py`: pure Python, no subprocess, no network. read_range, grep_files, file_hashes, checksec, notes, decode, hash_identify, rsa_solve.
- `linux_tools.py`: external programs in Kali, started with `wsl --exec` (no shell, nothing interpreted). pcap (tshark), memory (Volatility 3, plugin allowlist excludes credential-dump plugins), disk (Sleuth Kit), r2_run (radare2) and gdb_static (gdb) are read-only/static — **neither ever runs the target binary**, by allowlist. stegseek_crack, john_crack use wordlists only.
- There is deliberately no tool that executes a challenge binary (no pwn/exploit runner). Do not add one without discussing it first — it is the one category excluded from "add every useful tool."
- Each of these has its own toggle in `settings.py` TOOL_GROUPS / the Settings window. `set_up.py --install-kali-tools` installs the apt packages (tshark, sleuthkit, radare2, gdb, stegseek, john) and pip-installs volatility3 via pipx.

## Web and recon runs (runner/agent.py, runner/web_tools.py)
- A URL in the prompt makes it a web run. File tools are not offered to the model unless the prompt says "also check the files", "local files" or "challenges folder". Passive tools (available in every mode): `http_fetch`, `http_download`, `cypress_inspect`, `cloak_check`, `sample_page`, `security_headers`, `tls_info`, `tech_fingerprint`. Active tools (`nmap_scan`, `ffuf_scan`): CTF and pentest mode only, never recon/blue/red.
- GUI mode buttons (run_gui.bat) put `[mode: ctf|recon|blue|red|pentest]` at the start of the prompt. Two independent axes, both driven by this tag, never by free-text keyword matching for pentest specifically (recon/blue/red still auto-detect from wording like "recon"/"blue team" when no tag is present, same as before; pentest never does, by design -- it is the most permissive mode and must be a deliberate button press):
  - `RECON` (passive-only): true for recon/blue/red. Hides `nmap_scan`/`ffuf_scan`/C2 tools, no path guessing, no flag hunt.
  - `FINDINGS_MODE` (ends with `report_findings`, not `report_flag`): true for recon/blue/red AND pentest. `RECON` implies `FINDINGS_MODE`; pentest is `FINDINGS_MODE` without `RECON` -- full tool access (same as ctf, including nmap_scan/ffuf_scan), but for a target the user has said they own, ending in a findings report (issue/evidence/severity/remediation) instead of a flag.
  - ctf is `RECON=False, FINDINGS_MODE=False`. The report gets code-built indicator tables (hosts, lookalikes, downloads, redirects, Cloudflare tokens, cloak check) whenever `FINDINGS_MODE` is true. Modes change the objective, tool set and wording; they never widen scope.
- Scope: the URL's host, plus any extra URLs in the prompt. Flag hunts and pentest follow redirects to new hosts by default (max 5 hosts). Recon/blue/red do not unless the prompt says "follow redirects". "don't follow redirects" or "that site only" turns it off. Scripts and redirect targets on other hosts are listed, not fetched.
- Recon/blue/red are passive by design: only URLs the site links, loads or redirects to. No path guessing (no /.env, /flag, /admin), no forms, no logins, no route probing. Do not add any of that to those modes for third-party hosts. Pentest mode is the place for active techniques against a site the user owns -- it still never guesses credentials, submits forms, or tries to log in; it enumerates and identifies exposure, nothing more.
- `http_fetch` only sends model-set headers from an allowlist (`HEADER_ALLOW`); `x-*` headers are allowed in flag hunts only. A URL a few characters off the target path is corrected to the target (`pin_url`).
- `cypress_inspect` needs `cd tools/web && npm install`. It runs the page's JavaScript on this machine, and the browser fetches whatever the page references, outside the scope lock. For hostile sites use a VM.
- Output: full log in `output/`, run report in `writeups/runs/`, downloaded scripts in `output/web/` (saved as .txt, never executed).

## Status
- Solved and accepted on Root-Me: ch1, ch2.
- Solved: ch15.exe (32-bit Windows crackme). Found by static analysis. The password is in the check function at 0x401726. Writeup still to do.
- Stego test image (ctf_lsb_test.png) and password-protected zip (secret.zip) are handled by the agent.
- Friend's repo (The-Grand-Combination-) is merged into this repo as of 2026-12-01. Push only to the remote named `cypress`. Never push to `origin` or `friend`.
- The agent now has lab C2 tools (Caldera/Sliver): read-only status calls run directly, but
  anything that changes server state only gets queued in `runner/c2_requests.json` and needs
  a human to approve it in the GUI's C2 Lab Tools window. See `runner/ADVERSARY_LAB.md`,
  `runner/c2_queue.py`. Never add a tool that lets the agent call `create_operation`,
  `start_listener`, or `generate_implant` directly.
- Optional: model combo cleanup, can wait.

## Next steps
1. Add a per-run log file to output/ (full tool output for each run).
2. Write writeups/ch15.md (include the disassembly excerpt for the check function).
3. Add Ghidra headless if objdump isn't enough.

## Rules for this repo
- Never commit challenge files or output/. Both are git ignored.
- Never commit flags or passwords in CLAUDE.md, README, or code. Put them in the writeup for that challenge.
- Never commit .env. It holds the OmniRoute key.
- Commit only when asked. Use the attribution lines from the session instructions.
