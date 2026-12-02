# Adversary emulation lab rules

Tools: Caldera (MITRE adversary emulation) and Sliver (C2). Both run only inside Kali WSL,
bound to 127.0.0.1. Neither has implants, listeners, or operations created against a real
target yet.

## Scope
- Targets are only lab VMs you own, on an isolated network.
- Never point these tools at ehpserver.dev, the Oracle server, the school or work networks, or any host you don't own.
- Competition targets only when the event rules allow it.

## Setup rules
- Caldera runs on its own VM, bound to a private address, never on a public interface.
- Caldera's default credentials are changed before first use.
- The API key lives in an environment variable or `runner/.env`. Never commit it or paste it into chat.
- Snapshot the target VM before each emulation run so it can be rolled back.

## Client rules (caldera_client.py)
- Refuses any Caldera URL that is not a private or loopback address unless `CALDERA_ALLOW_REMOTE=1` is set.
- Only exposes read calls and creating an operation against an adversary you name. It does not run arbitrary abilities.
- `create_operation` is only ever called by `c2_queue.resolve()` after a human clicks Approve
  in the GUI. The LLM agent cannot call it directly -- see "Agent access" below.

## Agent access (agent.py, c2_queue.py)
- The CTF agent has direct, unsupervised access to read-only status calls only:
  `caldera_list_adversaries`, `caldera_list_operations`, `sliver_list_sessions`,
  `sliver_list_jobs`, `sliver_list_implants`. These can't start, create, or generate
  anything.
- For anything that changes server state (`caldera_request_operation`,
  `sliver_request_listener`, `sliver_request_implant`), the agent can only *submit a
  request* to `c2_requests.json` (git ignored, like `output/`). Submitting never executes
  anything, and the agent run ends without seeing the outcome.
- A pending request only runs after a human opens the GUI's C2 Lab Tools window, ticks its
  session checkbox, reviews the request's `context` field (the challenge prompt that
  produced it -- read it; a hostile challenge file could try to prompt-inject a plausible-
  looking request), and clicks Approve. That click is itself the confirmation; nothing
  double-confirms an approval beyond the one dialog already in the GUI.
- This exists because the agent reads untrusted challenge-file content into the model's
  context with no human in the loop for up to 20 steps. Do not add any tool that lets the
  agent call `create_operation`, `start_listener`, or `generate_implant` directly -- that
  removes the only thing standing between a malicious challenge file and real C2 actions.

## Running Caldera through WSL
- Start, stop, and check it with `python caldera_wsl.py start|stop|status` from the runner folder.
- Caldera runs in Kali WSL and must listen on 127.0.0.1 only. Verified on this install:
  package `caldera` 5.3.0-0kali2, config at `/var/lib/caldera/conf/local.yml`, already set to
  `host: 127.0.0.1` / `port: 8888`. The `caldera` command on PATH matches `caldera_wsl.py`.
- Default credentials (api_key_red, api_key_blue, encryption_key, crypt_salt, user passwords
  in local.yml) are still the ones generated at install. Rotate them before any real use;
  this has not been done yet.

## Client rules (sliver_client.py)
- Sliver has no REST API like Caldera. The client shells out to `sliver-client --config
  <profile> --rc <script>` inside Kali WSL (verified against sliver-client v1.7.9 /
  sliver-server devel installed there), which only works with a valid operator profile.
- Generate that profile yourself, once, with the daemon running: `sliver-server operator
  -n <name> -l 127.0.0.1 -p 31337 -s ~/.sliver/configs/lab.cfg`. The file holds a private
  key. Never commit it, paste it into chat, or copy it off the lab machine. Point
  `SLIVER_CONFIG` at it.
- Refuses to run against a profile whose `lhost` is not loopback/private, unless
  `SLIVER_ALLOW_REMOTE=1` is set.
- `list_sessions`, `list_jobs`, `list_implants` are read-only. `start_listener` and
  `generate_implant` change server state and require `confirm=True`. Only
  `c2_queue.resolve()` ever passes `confirm=True`, and only after a human clicks Approve
  in the GUI -- see "Agent access" above.
- Known gaps, unverified: the Sliver daemon is currently stopped, no operator profile
  exists yet, and the `--rc` script behavior has not been exercised end-to-end against a
  live session. Confirm all three before relying on this for a real run.
- The server binary at `/usr/bin/sliver-server` is unverified (not the one flagged
  verified in PROJECT_CONTEXT.md at `/root/sliver-server`); remove it once that's resolved.
