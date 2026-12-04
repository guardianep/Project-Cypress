# The-Grand-Combination-

# Project Cypress. Code Name: (Decode)

An open-source, AI-powered CTF (Capture the Flag) automation framework. A local agent loop routes challenges to an LLM through OmniRoute, picks tools, runs them via Python, and iterates until it captures a flag — no cloud dependency required.

Designed for CTF enthusiasts and security learners who want an AI teammate that can run stego, reverse-engineering, and forensics tools and reason about the output — without sending your challenge files to a third-party API.

---

## Quick start

```powershell
git clone https://github.com/guardianep/Project-Cypress.git
cd Project-Cypress
python set_up.py --check     # see what is installed and what is missing, changes nothing
python set_up.py             # guided setup: asks before each step
```

`set_up.py` creates the folders and `runner/.env`, installs the Cypress browser the web tools use, builds a desktop launcher, and checks Node, WSL/Kali, OmniRoute and the analysis tools. It tells you the exact command for anything it cannot do itself (for example installing WSL, or creating your OmniRoute endpoint key). It never prints your key. Run `python set_up.py --help` for every option.

**Prefer to let an AI agent do it?** Open [`AI_set_up.md`](AI_set_up.md) with your coding agent (Claude Code, Codex, Cursor and similar). It walks the agent through the whole setup, tells it what to do alone and what to ask you first, and keeps your keys out of the chat.

Then start the window with `python runner/gui.py`, the `CTF Agent` shortcut, or `runner\run_gui.bat`. It starts OmniRoute for you.

---

## Features

- **GUI** — drop challenge files or enter a URL, pick a mode, watch step-by-step progress, and open the run report. Dark theme, a Settings window, and it starts OmniRoute when it opens
- **Web and recon runs** — give the agent a URL and it works only on that site (`http_fetch`, `http_download`, `cypress_inspect`, `cloak_check`, `sample_page`). Flag hunts follow redirects; recon modes are passive and end with a findings report
- **Settings** — turn tools on and off, pick the model, set step and host limits, ask for permission before a new host, and more
- **AI agent loop** — sends challenge context to a local LLM, parses tool calls, executes them, feeds results back, and repeats until `report_flag` is called or the step limit is hit
- **OmniRoute backend** — routes requests to Claude, Gemini, OpenRouter free models, and others through one local endpoint with automatic fallback between models
- **Linux tools via WSL** — runs `strings`, `binwalk`, `steghide`, `zsteg`, `objdump`, `jadx`, and more through Kali Linux on WSL without leaving Windows
- **Duplicate-call deduplication** — identical tool calls return a cached "already ran" result instead of re-executing
- **Full run logging** — every tool output is saved to `output/` as evidence for writeups
- **Writeup-ready structure** — solved challenges get a markdown writeup in `writeups/`

---

## Folder layout

```
set_up.py       One-command setup and environment check
AI_set_up.md    Setup guide to hand to your AI coding agent

runner/         Python agent loop, tool wrappers, OmniRoute config
  agent.py        Main loop: model routing, tool dispatch, modes, flag and findings reporting
  tools.py        File tool wrappers: file, strings, binwalk, steghide, objdump, jadx, etc.
  web_tools.py    Web tools: http_fetch, http_download, cypress_inspect, cloak_check, sample_page
  gui.py          The window (modes, progress, Settings); run_gui.bat starts it
  settings.py     Saved user settings (runner/settings.json, git ignored)
  omniroute_launcher.py  Starts OmniRoute when the window opens
  config.py       Loads .env, sets OmniRoute URL and API key
  OMNIROUTE_SETUP.md  Full OmniRoute install and config guide
  models.md       Tested working models list (update after re-testing)

challenges/     Raw challenge files — git ignored, never committed
output/         Full tool output per run — git ignored
writeups/       One .md writeup per solved challenge — committed
scripts/        Helper and setup scripts
tools/          Additional tools: web/ (Cypress project for cypress_inspect), launcher/ (builds CTF Agent.exe)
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

### Analysis tools

`python set_up.py --install-kali-tools` installs these for you. By hand, inside Kali:

```bash
sudo apt update
sudo apt install -y binutils binwalk steghide foremost pngcheck xxd file fcrackzip unzip
sudo apt install -y jadx    # for .jar and .apk files
sudo apt install -y ruby ruby-dev build-essential && sudo gem install zsteg
# For pcap/memory/disk/radare2/gdb/stegseek/john_crack (see Available tools below):
sudo apt install -y tshark sleuthkit radare2 gdb stegseek john
pipx install volatility3   # or: pip install --break-system-packages volatility3
```

`exiftool` runs natively on Windows (`winget install --id OliverBetz.ExifTool -e`, or `python set_up.py --install-exiftool`).

---

## Setup

The Quick start above does most of this. The manual steps are here for reference or when something needs fixing.

### 1. Clone the repo

```powershell
git clone https://github.com/guardianep/Project-Cypress.git
cd "Project-Cypress"
```

### 2. Python dependencies

None are required: the runner uses only the Python standard library. For drag and drop in the GUI:

```powershell
pip install tkinterdnd2
```

For the web tools, install the Cypress browser once:

```powershell
cd tools\web
npm install
npx cypress install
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

Open the GUI, click **Settings**, and type your combo name (or any model ID from your OmniRoute dashboard) into **Model or combo**; **Refresh list** loads the names from OmniRoute. Your choice is tried first and the built-in list in `runner/agent.py` (`MODELS`) is the fallback.

Without the GUI, edit the `MODELS` list near the top of `runner/agent.py`:

```python
MODELS = ["your-combo-name"]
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

## Using the window

Start it with `python runner/gui.py`, the `CTF Agent` desktop shortcut, or `runner\run_gui.bat`.

- **Target:** drop files onto the window (they are copied into `challenges/`), or type a URL and click **Use URL**.
- **Mode:** `CTF flag hunt` looks for a flag. `Passive recon`, `Blue team` and `Red team (analysis)` collect indicators from a site and end with a findings report; they only read what the site serves, never guess paths or submit forms. Modes change the objective and the wording, not the tools or the scope.
- **Options:** *Follow redirects to other hosts* (on by default for flag hunts) and *Also allow local challenge files* (web runs normally hide the file tools).
- **Run / Stop**, a progress bar with the current step, and an output log. **Last report** opens the report for the last run; reports are saved in `writeups/runs/`.
- **Settings:** start and stop OmniRoute with the window, which tools the agent may use, model, step and host limits, a permission question before a web run on a new host, and more. Saved in `runner/settings.json` (git ignored).

Only point the web tools at sites you own or have permission to test. `cypress_inspect` runs a page's JavaScript on your machine; for a site you do not trust, run it inside a virtual machine.

## Running the agent from the command line

Place your challenge file in the `challenges/` folder (git-ignored), then run from `runner/`:

```powershell
python agent.py "The challenge is ch15.exe, a 32-bit Windows crackme. Find the password."
```

The first filename-looking token in the prompt is the main target. The agent will:

1. Print `[target] ch15.exe`
2. Start calling tools and feeding results back to the model
3. Stop when the model calls `report_flag` or when the step limit (20 by default, changeable in Settings) is hit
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

**File tools** (work inside `challenges/`):

| Tool | What it does |
|---|---|
| `list_files` | List files in `challenges/` |
| `read_file` | Read a file (text or hex dump for binaries) |
| `run_tool` | Run an allowed analysis command via WSL Kali |
| `crack_zip` | Crack a zip with a wordlist |
| `decompile_java` | Run `jadx` on a .jar or .apk |
| `extract_zip` | Extract a zip with a known password |
| `extract_plain_zip` | Extract a zip with no password |
| `try_steghide` / `extract_steghide` | Try passphrases, or extract with a known one |
| `report_flag` | Submit the found flag and end the run |

Allowed `run_tool` commands: `file`, `strings`, `exiftool`, `binwalk`, `steghide` (info only), `zsteg`, `foremost`, `pngcheck`, `xxd`, `objdump`, `readelf` (objdump and readelf accept a fixed set of flags).

**Built-in helpers** (pure Python, no external programs, `runner/analysis_tools.py`):

| Tool | What it does |
|---|---|
| `read_range` | Hex+ASCII dump or decoded text at any byte offset, beyond what `read_file` shows |
| `grep_files` | Search file contents under `challenges/` (text or regex) with byte offsets and context |
| `file_hashes` | md5/sha1/sha256, size, Shannon entropy, printable-byte ratio |
| `checksec` | PIE/ASLR, NX/DEP, RELRO, stack canary, FORTIFY, Control Flow Guard — read from the file header, nothing is run |
| `notes` | A scratchpad that survives output trimming, so the agent can record facts mid-run |
| `decode` | Layered auto-decode (base64/hex/url/binary/decimal/rot13/atbash/morse/zlib/gzip), or a named method including `xor_single` (all 256 keys) and `rot_n` (all 25 Caesar shifts) |
| `hash_identify` | Guess a hash's algorithm from its shape; gives the hashcat mode and John format name |
| `rsa_solve` | Offline RSA attacks: given p/q, tiny e, small factors, Fermat, Wiener, shared factor with another modulus |

**External-program tools** (`runner/linux_tools.py`, run in Kali):

| Tool | What it does |
|---|---|
| `pcap` | Network capture analysis with tshark: summary, conversations, http, dns, tls_sni, stream follow, display filter, HTTP object export |
| `memory` | Memory-dump analysis with Volatility 3 (a fixed plugin allowlist; credential-dump plugins are excluded) |
| `disk` | Disk-image analysis with the Sleuth Kit: mmls, fsstat, fls, istat, icat |
| `r2_run` | Static radare2 analysis (info, function list, disassembly/decompile, hex/string dump, cross-references) — **the binary is never executed** |
| `gdb_static` | gdb used only to read a binary's symbols and disassembly — **there is no tool that runs a challenge program**; `run`/`start`/`call`/`shell`/`set` are refused |
| `stegseek_crack` | Fast steghide passphrase cracking (wordlist or seed mode) |
| `john_crack` | Crack a hash or a password-protected zip/rar/pdf/7z with John the Ripper |

Every tool can be switched off individually in **Settings**. None of them execute a challenge binary; reverse-engineering tools (`r2_run`, `gdb_static`, `objdump`, `readelf`, `checksec`) are static-analysis only.

**Web tools** (used when the prompt has a URL; locked to that site):

| Tool | What it does |
|---|---|
| `http_fetch` | Fetch a page, with headers, redirects and the scripts and links the page uses |
| `http_download` | Save a script to `output/web/`, hash it, and scan it locally for hosts and redirect code |
| `cypress_inspect` | Open the page in a real browser through Cypress: rendered HTML, cookies, storage, console, requests |
| `cloak_check` | Fetch the same URL with several user agents and header sets and compare the answers |
| `sample_page` | Fetch the same URL several times to see what changes between visits |
| `report_findings` | Recon modes only: submit the findings and end the run |

Any tool can be switched off in **Settings**. The Caldera/Sliver lab tools are described in `runner/ADVERSARY_LAB.md`.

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
- **Never commit** `runner/settings.json` or `CTF Agent.exe` — both are git-ignored
- **Only test sites you own or have permission to test.** Recon modes are passive by design (no path guessing, no forms, no logins) and the web tools stay on the target host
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

- [x] Per-run log file in `output/` (full tool output with timestamp)
- [x] Desktop launcher, Settings window and one-command setup (`set_up.py`)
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
- `set_up.py` never prints your OmniRoute key; it only writes it to `runner/.env`
- `cypress_inspect` runs a page's JavaScript on your computer and the browser fetches whatever the page references, outside the host lock. Use a virtual machine for sites you do not trust
