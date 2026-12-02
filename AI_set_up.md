# AI-assisted setup

Give this file to your AI coding agent (Claude Code, Codex, Cursor, Copilot agent, anything that can run
terminal commands) and it will set Project Cypress up for you, doing what it can on its own and telling you
exactly what you have to do by hand.

## Paste this to your agent

```
Read AI_set_up.md in this repository and follow it to set up Project Cypress on my computer.
Run what you can yourself. Ask me before installing anything system-wide. Tell me exactly what I
have to do by hand (like entering my API key) and wait for me. Do not commit or push anything.
```

---

## Rules for the agent (read first)

1. **Never ask the user to paste an API key, password or token into the chat**, and never print the contents of
   `runner/.env` or `~/.omniroute/.env`. The user enters the OmniRoute endpoint key themselves: either the hidden
   prompt in `python set_up.py` (the user runs it in their own terminal) or by editing `runner/.env`.
2. **Ask before anything system-wide:** `npm install -g`, `apt install` in WSL, `winget install`, installing WSL,
   editing `~/.omniroute/.env`, creating a Desktop shortcut. Say what it does and what it downloads, then wait for a yes.
3. **Do not commit, push, or edit `.gitignore`.** Never stage `runner/.env`, `runner/settings.json`, `challenges/`
   or `output/`.
4. **Use only targets the user owns or has permission to test.** Setup never needs to contact any third-party site.
   Do not run the agent against a website or challenge unless the user names it and confirms it is theirs or allowed.
5. **Do not work around errors with admin tricks.** If something needs administrator rights, a reboot, or a login,
   stop and tell the user the exact step.
6. Prefer `python set_up.py` over hand-written commands. It checks first, is safe to rerun, and never prints the key.

---

## Step 0: Orient

- Read `README.md` (what the project is) and `CLAUDE.md` (project rules).
- Find out the operating system. Windows 10/11 is the main target. Linux works for the file tools; the `.exe`
  launcher and WSL steps are Windows-only.
- Work from the repository root (the folder that contains `set_up.py`).

## Step 1: Look before changing anything

```
python set_up.py --check
```

This changes nothing. Each line is `OK`, `TODO` (a step to do), `WARN`, `FAIL` or `SKIP`. Summarize it for the user in
plain words before continuing. If Python is older than 3.10 or `tkinter` is missing, that is the first thing to fix.

## Step 2: Safe, repo-local steps (the agent can do these alone)

```
python set_up.py --yes
```

This creates `challenges/`, `output/` and `writeups/runs/`, makes `runner/.env` from the template, runs
`npm install` in `tools/web` and downloads the Cypress browser (about 200 MB), installs the optional
`tkinterdnd2` package for drag and drop, builds `CTF Agent.exe` (Windows), and compile-checks the Python files.
Tell the user about the download before running it.

## Step 3: Things that need the user or their approval

Work through these in order. After each, rerun `python set_up.py --check` and confirm the line turned `OK`.

| # | What | Who | How |
|---|------|-----|-----|
| 3a | **Node.js 22 or 24** (Node 23 is not supported by OmniRoute) | User | Install from https://nodejs.org, then open a new terminal. |
| 3b | **WSL + Kali Linux** (Windows only; the stego, binary and forensics tools run here) | User | In an **administrator** PowerShell: `wsl --install -d kali-linux`. Reboot, open Kali once and create a user. The agent cannot do this part. |
| 3c | **Kali analysis tools** | Agent, after a yes | `python set_up.py --install-kali-tools` (runs `apt-get` as root inside Kali; no sudo password needed). |
| 3d | **exiftool** (Windows) | Agent, after a yes | `python set_up.py --install-exiftool` (uses winget). Restart the terminal afterwards. |
| 3e | **OmniRoute** | Agent, after a yes | `python set_up.py --install-omniroute --omniroute-version <version>`. Ask the user which version to pin; without one it installs the latest and prints a warning. |
| 3f | **Lock OmniRoute to this machine** | Agent, after a yes | Start OmniRoute once (`python set_up.py --start-omniroute`), then `python set_up.py --lock-omniroute`. It adds `OMNIROUTE_SERVER_HOST=127.0.0.1` and `REQUIRE_API_KEY=true` to `~/.omniroute/.env`. Restart OmniRoute afterwards. |
| 3g | **OmniRoute dashboard** | User | Open http://localhost:20128, log in, add provider keys (Anthropic, Google, OpenRouter...), create an **endpoint API key**, and build a **combo** with strategy `priority`. Details: `runner/OMNIROUTE_SETUP.md`, tested models: `runner/models.md`. |
| 3h | **Put the endpoint key in `runner/.env`** | User | Run `python set_up.py` in their own terminal and paste the key at the hidden prompt, or edit `runner/.env` and set `OMNIROUTE_API_KEY=`. The agent must not see the key. |
| 3i | **Desktop shortcut** (optional) | Agent, after a yes | `python set_up.py --shortcut` |

## Step 4: Verify

1. `python set_up.py --check` should show no `FAIL` and no `TODO` except optional ones.
2. Test the model connection (the user must have finished 3g and 3h):
   ```
   python runner/test_omniroute.py
   ```
   It prints a `model:` line. A `401` from OmniRoute at `http://localhost:20128/v1/models` with no key is **correct**:
   it means the key requirement works.
3. Start the window: `python runner/gui.py` (or `CTF Agent.exe`, or `runner\run_gui.bat`). The header should show
   `OmniRoute: running`. The window starts OmniRoute itself when it is not running (Settings can turn that off).
4. Run a harmless self-made test. Create `challenges/hello.txt` containing `flag{setup_test}` and run:
   ```
   python runner/agent.py "The challenge is hello.txt. Find the flag."
   ```
   The run should end with the flag reported. Delete the file afterwards.

## Step 5: Report back

Give the user a short summary: what is now working, what you changed (files created, packages installed), and
anything still manual. Remind them of the project rules: challenge files, `output/`, flags and `runner/.env` are
never committed, and the tool is for challenges and sites they own or may test.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `python` not found, or opens the Microsoft Store | Install Python 3.10+ from python.org and tick "Add to PATH", or use `py -3`. |
| `tkinter` missing | Windows: reinstall Python with "tcl/tk". Linux: `sudo apt install python3-tk`. |
| `Cypress is not installed` in a run | `cd tools/web && npm install`, then `npx cypress install`. `set_up.py` does both. |
| `cypress produced no result` on Windows with Microsoft Store Python | Store Python cannot see the default Cypress cache in AppData. The runner uses `%USERPROFILE%\.cache\cypress`; `set_up.py` installs the binary there. |
| npm says a postinstall script was not approved | npm skipped Cypress' own download. `npx cypress install` in `tools/web` fetches the binary. |
| WSL error `0x8007054f` | The Windows proxy is set to `localhost:1080`. Turn off the system proxy, or set `networkingMode=nat` in `%USERPROFILE%\.wslconfig`. |
| WSL cannot reach OmniRoute | In mirrored networking mode, allow WSL through the Hyper-V firewall (administrator PowerShell): `Set-NetFirewallHyperVVMSetting -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -DefaultInboundAction Allow` |
| Kali shuts down between runs | Set `vmIdleTimeout=-1` in `%USERPROFILE%\.wslconfig`. |
| `RuntimeError: Set OMNIROUTE_API_KEY in runner/.env` | The key is missing or still the placeholder. Step 3h. |
| OmniRoute says not running in the header | `omniroute` is not installed or Node is not 22 or 24. Run `omniroute --no-open` by hand to see the error. |
| `401 AUTH_002` from `curl.exe -i http://localhost:20128/v1/models` | Correct without a key. Use the endpoint key to test: `curl.exe -H "Authorization: Bearer <key>" ...` (the user types that, not the agent). |
| A tool says "not installed (or wsl is missing)" | Kali tools missing. Step 3c, or `python set_up.py --check` to see which. |

## What `set_up.py` can and cannot do

| It does | It never does |
|---|---|
| Report status without changing anything (`--check`) | Print or log your API key |
| Create folders, `.env`, Cypress, the launcher | Install WSL, change Windows settings or reboot |
| Install system tools **only** with the matching flag or a yes | Contact any website except package downloads and `localhost` |
| Show the exact command when it cannot do something itself | Commit or push anything |

Every flag: `python set_up.py --help`.
