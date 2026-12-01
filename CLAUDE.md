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
