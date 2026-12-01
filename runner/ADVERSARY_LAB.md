# Adversary emulation lab rules

Tools: Caldera (MITRE adversary emulation). Sliver (C2) is not set up yet.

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
- Caldera runs in Kali WSL and must listen on 127.0.0.1 only (`host: 127.0.0.1` in its conf/local.yml).
- The WSL start command and config path are unverified against the Kali package. Confirm them on your install.
