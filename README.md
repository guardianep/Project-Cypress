# Project Cypress

An open-source, AI-powered CTF (Capture the Flag) automation framework. A local agent loop routes challenges to an LLM through OmniRoute, picks tools, runs them via Python, and iterates until it captures a flag — no cloud dependency required.

Designed for CTF enthusiasts and security learners who want an AI teammate that can run stego, reverse-engineering, and forensics tools and reason about the output — without sending your challenge files to a third-party API.

---

## Features

- **AI agent loop** — sends challenge context to a local LLM, parses tool calls, executes them, feeds results back, and repeats until `report_flag` is called or the step limit is hit
- **OmniRoute backend** — routes requests to Claude, Gemini, OpenRouter free models, and others through one local endpoint with automatic fallback between models
- **Linux tools via WSL** — runs `strings`, `binwalk`, `steghide`, `zsteg`, `objdump`, `jadx`, and more through Kali Linux on WSL without leaving Windows
- **Duplicate-call deduplication** — identical tool calls return a cached "already ran" result instead of re-executing
- **Full run logging** — every tool output is saved to `output/` as evidence for writeups
- **Writeup-ready structure** — solved challenges get a markdown writeup in `writeups/`

---

## Folder layout

```
runner/         Python agent loop, tool wrappers, OmniRoute config
  agent.py        Main loop: model routing, tool dispatch, flag reporting
  tools.py        Tool wrappers: file, strings, binwalk, steghide, jadx, etc.
  config.py       Loads .env, sets OmniRoute URL and API key
  OMNIROUTE_SETUP.md  Full OmniRoute install and config guide
  models.md       Tested working models list (update after re-testing)

challenges/     Raw challenge files — git ignored, never committed
output/         Full tool output per run — git ignored
writeups/       One .md writeup per solved challenge — committed
scripts/        Helper and setup scripts
tools/          Additional tool wrappers (web, OSINT, stego, pwn, crypto)
cves/           CVE study notes and reproduction steps
app/            Electron desktop GUI (early stage)
website/        Project website files
```

---

## Prerequisites

| Requirement | Notes |
|---|---|
| **Windows 10/11** | The runner is tested on Windows. WSL handles the Linux tools. |
| **Python 3.10+** | For the agent loop |
| **WSL with Kali Linux** | `wsl --install -d kali-linux` — needed for stego and binary tools |
| **Node.js 22 or 24** | For OmniRoute (Node 23 is not supported) |
| **OmniRoute** | Local LLM gateway — see setup below |
| **At least one API key** | Anthropic, Google, or an OpenRouter account |

### Kali tools to install inside WSL

```bash
sudo apt update
sudo apt install -y binwalk steghide zsteg foremost pngcheck exiftool
sudo apt install -y jadx    # for .jar and .apk files
```

---

## Setup

### 1. Clone the repo

```powershell
git clone https://github.com/guardianep/Project-Cypress.git
cd "Project-Cypress"
```

### 2. Install Python dependencies

```powershell
cd runner
pip install openai python-dotenv
```

### 3. Install and configure OmniRoute

OmniRoute is a local gateway that routes your requests to whatever LLM you configure. It runs on your machine — your challenge files and prompts never leave localhost.

```powershell
npm install -g omniroute
omniroute --no-open
```

**Lock it down first** — before doing anything else, edit OmniRoute's config file:

```
notepad C:\Users\YOUR_USER\.omniroute\.env
```

Add these lines:

```
OMNIROUTE_SERVER_HOST=127.0.0.1
REQUIRE_API_KEY=true
```

Restart OmniRoute, then verify it requires a key:

```powershell
curl.exe -i http://localhost:20128/v1/models
# Should return 401 AUTH_002 — that's correct
```

Open the dashboard at `http://localhost:20128`, log in, and:
1. Add your provider API keys (Anthropic, Google, OpenRouter, etc.)
2. Create an **endpoint API key** for the runner — this is separate from your provider keys
3. Build a **combo** (a fallback chain of models) under "Combos" — set strategy to `priority`

For the full OmniRoute guide including WSL networking fixes and Claude Code integration, see [`runner/OMNIROUTE_SETUP.md`](runner/OMNIROUTE_SETUP.md).

A tested list of working models is in [`runner/models.md`](runner/models.md).

### 4. Create the runner's .env file

Create `runner/.env` (this file is git-ignored — never commit it):

```
OMNIROUTE_BASE_URL=http://localhost:20128/v1
OMNIROUTE_API_KEY=YOUR_ENDPOINT_KEY
```

### 5. Set the model

Open `runner/agent.py` and find the `MODEL` line near the top. Set it to your combo name or any model ID from your OmniRoute dashboard:

```python
MODEL = "high-availability"   # replace with your combo name
```

### 6. Test the connection

```powershell
cd runner
python test_omniroute.py
```

The output should show a `model:` line matching one of your combo's models.

---

## Getting sample challenges

This repo does not ship any challenge files, and it never will. Download your own and put them in the `challenges/` folder, which is git ignored.

Good places to get free practice challenges:

- **Root-Me** (root-me.org): large library of crackmes, stego, forensics and web challenges
- **picoCTF** (picoctf.org): beginner friendly, with a permanent practice archive
- **OverTheWire** (overthewire.org): wargames you play over SSH
- **CTFtime** (ctftime.org): links to past competitions, many with downloadable files and writeups
- Any other platform or event you are allowed to play on

Only use files you have the right to use, follow each platform's rules, and never commit the files, your flags or your passwords. Solved challenges get a writeup in `writeups/` instead.

## Running the agent

Place your challenge file in the `challenges/` folder (git-ignored), then run from `runner/`:

```powershell
python agent.py "The challenge is ch15.exe, a 32-bit Windows crackme. Find the password."
```

The first filename-looking token in the prompt is the main target. The agent will:

1. Print `[target] ch15.exe`
2. Start calling tools and feeding results back to the model
3. Stop when the model calls `report_flag` or when `MAX_STEPS` (20) is hit
4. Save the full tool output to `output/`

If the run ends without a flag, check the log above `RESULT: no flag found` — the tool outputs are there.

**Example prompts:**

```powershell
# Stego image
python agent.py "The challenge is suspicious.png. Find the hidden flag."

# Password-protected zip
python agent.py "The challenge is secret.zip, password-protected. The password might be in another file. Find the flag."

# Java/Android
python agent.py "The challenge is app.apk. Decompile and find the flag."
```

---

## Available tools

The model can call these tools during a run:

| Tool | What it does |
|---|---|
| `list_files` | List files in `challenges/` |
| `read_file` | Read a file (text or hex dump for binaries) |
| `run_tool` | Run an allowed analysis command via WSL Kali |
| `crack_zip` | Crack a zip with a wordlist |
| `decompile_java` | Run `jadx` on a .jar or .apk |
| `extract_zip` | Extract a zip with a known password |
| `extract_plain_zip` | Extract a zip with no password |
| `try_steghide` | Extract steghide payload with a password |
| `find_flags` | Search file content for `flag{...}` patterns |
| `report_flag` | Submit the found flag and end the run |

Allowed `run_tool` commands: `file`, `strings`, `exiftool`, `binwalk`, `steghide`, `zsteg`, `foremost`, `pngcheck`, `xxd`, `objdump`

---

## Writing writeups

After a solve, add a writeup to `writeups/`:

```
writeups/ch15.md
```

Include the challenge description, tools used, key observations, and the flag. Do **not** put the flag in `CLAUDE.md`, `README.md`, or code — only in the writeup for that challenge.

---

## Project rules

- **Never commit** `challenges/` or `output/` — both are git-ignored
- **Never commit** flags or passwords in `CLAUDE.md`, `README`, or code
- **Never commit** `runner/.env` — it holds your OmniRoute key
- Commit only when intentional — the agent loop runs frequently and intermediate states aren't worth versioning

---

## Solved challenges

| Challenge | Platform | Method |
|---|---|---|
| ch1 | Root-Me | Static analysis |
| ch2 | Root-Me | Static analysis |
| ch15.exe | Root-Me | 32-bit crackme — password found in check function at 0x401726 |

---

## Roadmap

- [ ] Per-run log file in `output/` (full tool output with timestamp)
- [ ] Ghidra headless integration for deeper reverse engineering
- [ ] Electron GUI (`app/`) for visual run management
- [ ] Challenge import from Root-Me and CTFd automatically
- [ ] Writeup generator from run log

---

## Contributing

This project is open to contributors — especially those working through CTF platforms like Root-Me, HackTheBox, or CTFd. PRs for new tool wrappers, model combos, or writeups are welcome.

If you find the agent getting stuck on a challenge type, open an issue describing the challenge category and what output the model produced.

---

## Security notes

- OmniRoute runs on `127.0.0.1` only — do not expose it to the network
- Your challenge files stay local — they are never sent to a cloud storage service
- Some OmniRoute routes may be backed by subscription logins rather than API keys — check the billing type before using them for sensitive work
- Keep `.env` out of git — the `.gitignore` already covers `runner/.env`
