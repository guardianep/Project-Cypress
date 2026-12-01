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
- The LLM agent does not get direct access to create operations until we add a human approval step.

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
  `generate_implant` change server state and require `confirm=True` from a human-driven
  call. Neither this module nor any other code in the repo calls them automatically, and
  nothing here is wired into agent.py or tools.py — the LLM agent has no access to Sliver
  or Caldera. Giving it access is a separate decision that still needs the human-approval
  step described above, not yet built.
- Known gaps, unverified: the Sliver daemon is currently stopped, no operator profile
  exists yet, and the `--rc` script behavior has not been exercised end-to-end against a
  live session. Confirm all three before relying on this for a real run.
- The server binary at `/usr/bin/sliver-server` is unverified (not the one flagged
  verified in PROJECT_CONTEXT.md at `/root/sliver-server`); remove it once that's resolved.
