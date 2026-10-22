# OmniRoute setup (Windows laptop)

OmniRoute is a local gateway. Your tools talk to one endpoint on your laptop, and OmniRoute forwards the request to Claude, Gemini, or other providers. It also fails over to the next model in a combo when one errors or runs out of quota.

## Video guide

Initial setup: https://www.youtube.com/watch?v=idCMfl5x-70

The first half covers install and first login. The second half covers connecting it to Claude. This file describes the setup we used, so if the video's Claude steps differ, check them against this file and the notes below.

## 1. Install

Pick one. We used npm.

Requirements: Node.js 22 or 24 (Node 23 is not supported).

```powershell
npm install -g omniroute
omniroute --no-open
```

Or with Docker Desktop:

```powershell
docker run -d --name omniroute --restart unless-stopped -p 127.0.0.1:20128:20128 -v omniroute-data:/app/data -e INITIAL_PASSWORD="YOUR_STRONG_PASSWORD" -e REQUIRE_API_KEY=true diegosouzapw/omniroute:TAG
```

Replace `TAG` with a specific version from Docker Hub instead of `latest`.

## 2. Lock it down (do this before anything else)

On first start, OmniRoute warns if it listens on `0.0.0.0` with no API key. Fix that by editing OmniRoute's own config file, which updates don't overwrite:

```
notepad C:\Users\YOUR_USER\.omniroute\.env
```

Add these lines and save:

```
OMNIROUTE_SERVER_HOST=127.0.0.1
REQUIRE_API_KEY=true
```

Restart OmniRoute. Then confirm:

```powershell
curl.exe -i http://localhost:20128/v1/models
```

A `401` with `AUTH_002` is correct. It means the key requirement works.

Note: `curl` in PowerShell is an alias. Always use `curl.exe`.

## 3. Create an endpoint key

Open the dashboard at `http://localhost:20128` and log in. Create an endpoint API key for your tools. This is different from your Claude or Gemini provider keys. Don't use the dashboard password as an API key.

Test with your key:

```powershell
curl.exe -H "Authorization: Bearer YOUR_ENDPOINT_KEY" http://localhost:20128/v1/models
```

## 4. Add provider keys

In the dashboard, add providers with API keys where you have them. Avoid subscription logins for tools like this. Some routes (names starting with `agy/`, `dva/`) may be backed by subscriptions, so check before relying on them.

## 5. Build a combo (the fallback chain)

A combo is an ordered list of models. OmniRoute tries them in order and falls through when one fails or runs out of quota.

- Set the strategy to priority, or check the sort method. A `score` sort ranks models by health and ignores your order.
- Remove any model you don't want, and any that show a red failure.
- The working model list is in `runner/models.md`.

## 6. Connect the runner

The runner reads its settings from `runner/.env`, which is git ignored:

```
OMNIROUTE_BASE_URL=http://localhost:20128/v1
OMNIROUTE_API_KEY=YOUR_ENDPOINT_KEY
```

Then set the combo name in `runner/test_omniroute.py` and `runner/agent.py` (the `MODEL` line near the top) and run:

```powershell
cd "C:\project Cypress\runner"
python test_omniroute.py
```

The `model:` line shows which model answered.

## 7. Claude Code through OmniRoute

This lets Claude Code use OmniRoute as its backend. Run these in PowerShell before starting `claude`. They only last for that window:

```powershell
$env:CLAUDE_CONFIG_DIR = "$HOME\.claude-omniroute"
$env:ANTHROPIC_BASE_URL = "http://localhost:20128"
$env:ANTHROPIC_AUTH_TOKEN = "YOUR_OMNIROUTE_KEY"
$env:ANTHROPIC_API_KEY = ""
$env:ANTHROPIC_MODEL = "YOUR_COMBO_NAME"
```

What each line does:

- **`CLAUDE_CONFIG_DIR`:** uses a separate config folder, so your normal Claude Code login and settings aren't touched.
- **`ANTHROPIC_BASE_URL`:** points Claude Code at OmniRoute on your laptop. Note there's no `/v1` here. Claude Code adds its own path.
- **`ANTHROPIC_AUTH_TOKEN`:** your OmniRoute endpoint key, not an Anthropic key.
- **`ANTHROPIC_API_KEY` (empty):** stops Claude Code from sending a real Anthropic key.
- **`ANTHROPIC_MODEL`:** the combo name, or any model ID from your list.

Then start it:

```powershell
claude
```

Check that it's using OmniRoute by sending a short message. The `model:` info in the output should match one of your combo's models.

Caution: some routes in your list may be backed by subscription logins rather than API keys. Anthropic's terms may not allow routing Claude Code through a subscription login. Use API-key routes for this.

## Troubleshooting (WSL)

Kali runs through WSL for the Linux-only tools. We had these issues:

- **WSL network error `0x8007054f`:** the Windows proxy was set to `localhost:1080`. Turn off the system proxy, or set `networkingMode=nat` in `%USERPROFILE%\.wslconfig`.
- **WSL can't reach OmniRoute:** in mirrored mode, allow WSL through the Hyper-V firewall (admin PowerShell):
  ```powershell
  Set-NetFirewallHyperVVMSetting -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -DefaultInboundAction Allow
  ```
- **Debug window keeps opening:** set `debugConsole=false` in `.wslconfig`.
- **Kali shuts down between runs:** set `vmIdleTimeout=-1` in `.wslconfig`, or let the tool keep it alive in the background (it does this already).

## Security notes

- Keep `.env` out of git. The `.gitignore` already covers it.
- Keep OmniRoute bound to `127.0.0.1`. Don't tunnel it to the internet.
- Pin the OmniRoute version instead of `latest`. An earlier version had an unpatched route.
- Requests and responses pass through OmniRoute and the provider. Don't send anything you wouldn't send to that provider.
