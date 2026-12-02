# Project context (handoff)

Last updated: 2026-11-05. Written so a new Claude Code session can pick up without re-deriving the setup. Contains no keys, passwords, or flags. Read CLAUDE.md for the CTF solver rules; this file covers everything around it.

## Folder layout

* Outer folder: `C:\Project cypress (the merge)`. Not a git repo.
  * `The-Grand-Combination-\`: the git repo (shared with a friend, josiahdavegilbert-alt).
  * `_old\`: holds `cypress.config.js` (a stray default config moved out). The outer `cypress\` folder still needs to be moved here by hand.

## Repo layout: The-Grand-Combination-

* `runner/`: CTF solver. `agent.py` (agent loop), `tools.py` (file tool wrappers), `web_tools.py` (web and recon tools), `gui.py` and `run_gui.bat` (GUI), `caldera_client.py` and `caldera_wsl.py` (Caldera helpers, uncommitted), `ADVERSARY_LAB.md` (lab rules, uncommitted), `integration-context.md` (how the model consumes tools).
* `challenges/`: raw challenge files. Git ignored. Never commit.
* `output/`: per-run evidence. Git ignored. Never commit.
* `writeups/`: one markdown writeup per solved challenge. Commit these.
* `scripts/`, `tools/`, `app/` (Electron GUI, not started), `cves/`, `tests/` (Python tests).
* `website/`: separate Cypress project for competition-readiness gates (acceptance, capabilities, rehearsal configs and docs). See the rules below before running or changing anything in it.
* Root `cypress.config.js` and `cypress/e2e/`: the root Cypress setup. Example specs only, targeting `https://example.cypress.io`. `projectId` is `bqcsk9` (Cypress Cloud).

## Current status

* CTF: ch1 and ch2 solved and accepted on Root-Me. ch15.exe solved by static analysis (check function at 0x401726); writeup still to do.
* Cypress Cloud: `projectId` set in the repo config. The first recorded run has not succeeded yet. The record key must come from the `CYPRESS_RECORD_KEY` environment variable, never a file or chat.
* Caldera: Apache source build at `~/caldera-src` in Kali WSL, bound to 127.0.0.1:8888. The Windows client (`runner/caldera_client.py`) lists adversaries. Default credentials are still in use and must be rotated (red/blue passwords, api keys, `encryption_key`, `crypt_salt` in `conf/default.yml`).
* Sliver: verified v1.7.9 server at `/root/sliver-server` (Kali WSL), daemon bound to 127.0.0.1:31337, systemd service stopped and disabled. An unverified `/usr/bin/sliver-server` is still on disk and should be removed. The client connects. No implants or listeners have been created.
* Server status script (`c2_status.py`, read-only): written in chat, not yet saved to the repo.

## Decisions and boundaries

* No C2 integration (Caldera or Sliver) in the CTF solver or in the shared repo. Any control layer would live outside the shared repo, be lab-only, use a target allowlist, and require confirmation for each action.
* No C2, scanning, or attacks against third-party hosts. The host `20260914.gm.neu-ctf.club` belongs to a friend according to the user, which is not independently verified. Only the homepage check in `website/cypress/targets/authorized.cy.js` may run, and only after the spec's `baseUrl` is set for that run and the user names the spec explicitly. No connector, target adapter, or flag submission work for that host.
* Local models with safety training removed (abliterated) are not set up for this work.
* Commit only when asked. Branch and PR, no pushes to main without approval.

## Changes made 2026-11-05 (uncommitted)

* `cypress.config.js` (root): kept `projectId`, added `video: false` and an explicit `specPattern`.
* `.gitignore`: added `_old/`, `_quarantine/`, `cypress/screenshots/`, `cypress/videos/`, `cypress/downloads/`.
* `package.json` and `package-lock.json`: Cypress 16.2.1 added as a dev dependency.
* `PROJECT_CONTEXT.md`: this file.

## Open items

1. Move the outer `cypress\` folder into `_old\` (PowerShell: `Move-Item "C:\Project cypress (the merge)\cypress" "C:\Project cypress (the merge)\_old\"`).
2. Set `baseUrl` for `authorized.cy.js` only, after written confirmation from the host owner.
3. Rotate all Caldera credentials, then update `CALDERA_API_KEY` on Windows.
4. Remove the unverified `/usr/bin/sliver-server`.
5. Run the first recorded Cypress run with the real key from `CYPRESS_RECORD_KEY`.
6. CTF: write `writeups/ch15.md`, add `objdump` to the `run_tool` allowlist, add a per-run log.
7. Decide the merge plan with the friend's repo (waiting on GitHub access).

## Useful commands

* Caldera (Kali): `cd ~/caldera-src && source .calderavenv/bin/activate && python3 server.py --insecure --build`
* Sliver server (Kali, verified binary only): `sudo /root/sliver-server daemon -l 127.0.0.1 -p 31337`
* Sliver client (Kali): `sliver-client`
* Cypress recorded run (repo root, PowerShell): `$env:CYPRESS_RECORD_KEY = "<key>"` then `npx cypress run --record --config projectId=bqcsk9`
* CTF agent (from `runner/`): `python agent.py "The challenge is <file>, <description>. <goal>. <constraints>."`
