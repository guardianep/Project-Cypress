# Handoff for Claude Code

Last updated: 2026-12-01. Written so a new Claude Code session can continue without re-deriving anything. It contains no keys, passwords or flags. Read CLAUDE.md for the CTF solver rules and PROJECT_CONTEXT.md (dated 2026-11-05, partly outdated) for lab boundaries.

## Where things are

* Main working folder: `C:\Project cypress (the merge)\The-Grand-Combination-`. This is the git repo, with Cypress and node_modules installed (root and `website/`).
* GitHub: `guardianep/Project-Cypress`, branch `main`. Local `main` tracks the remote named `cypress`.
* Remotes in this folder:
  * `cypress` = guardianep/Project-Cypress. Push here only.
  * `origin` = josiahdavegilbert-alt/The-Grand-Combination- (friend's repo). Never push.
  * `friend` = josiahdavegilbert-alt/cypress-lab-cloud (friend's repo). Never push.
* Local branch `backup/friend-history-merge` holds the friend's full history, including a challenge zip. Keep it local. Never push it.
* `C:\project Cypress` is an older small clone of the same GitHub repo. It is a duplicate and can be deleted.
* The outer folder `C:\Project cypress (the merge)` is not a git repo. Its stray `cypress\` folder still needs to move into `_old\`.

## What happened on 2026-11-30 and 2026-12-01

* The friend's repo content was merged into Project-Cypress. History is flattened, so the friend's individual commits are not on GitHub.
* README rewritten as a full setup and usage guide, with a "Getting sample challenges" section (Root-Me, picoCTF, OverTheWire, CTFtime). No challenge files are in the repo.
* The 12 workflows in `.github/workflows/` were copied over. Every actor guard now says `guardianep`, and `readiness-evidence.yml` checks for `guardianep/Project-Cypress`.
* `.gitignore` now ignores `challenges/` entirely, `*.bak*`, `.claude/`, `.qwen/`, `_old/`, `_quarantine/` and Cypress screenshots, videos and downloads.
* Untracked local files were committed: the Caldera and C2 helpers, `PROJECT_CONTEXT.md`, `runner/integration-context.md`, `cypress/e2e/ctf-solve.cy.js` and one run report. See the open decisions below.
* Key commits on `main`: f5e4c2a (workflows), 87af678 (sync and README), 4cc30c7 and 6fb1646 (workflow guards).
* Syntax and import checks passed for the Python files. Nothing else was tested.

## Rules to keep following

* Never commit challenge files, `output/`, flags, passwords, `.env` or `.bak` files.
* Commit only when the user asks. Use the attribution lines from the session instructions.
* Commit as `guardianep`. The cloud sandbox and the device bridge shell have no GitHub login, so set `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME` and `GIT_COMMITTER_EMAIL` for commits, then push from PowerShell on the PC (for example `git push cypress main` through Desktop Commander).
* Never enter keys or passwords for the user. Secrets are added by the user in the GitHub web page.
* Stay inside the scope the user names. The web tools are limited to one host per run.

## Environment notes

* Windows 10/11 laptop with Kali under WSL (`kali-linux`). Linux tools run through WSL.
* OmniRoute runs locally at `http://localhost:20128/v1`. Settings are in `runner/.env`, which is git ignored. Combo names are in `runner/models.md`.
* Cypress 16.2.1 and Node 24. Three Cypress projects: repo root, `website/`, and `tools/web/` (used by `runner/web_tools.py`). Each needs its own `npm install`.

## GitHub Actions and secrets

* Needed: `CYPRESS_RECORD_KEY`. The user pastes it into GitHub (Settings, Secrets and variables, Actions). It comes from the Record key on the Cypress app Settings page for project `bqcsk9`.
* Optional: `CTF_SAMPLE_PASSPHRASE` (only for `analyze-challenge.yml` demos).
* Skipped on purpose: `DATA_EXTRACT_API` (only for the manual Cypress Cloud report workflow).
* Nearly all workflows are manual (`workflow_dispatch`). `cypress-cloud.yml` and `cypress-cloud-report.yml` also run on pushes to `feat/cypress-cloud-recording` and `feat/cloud-report`. `acceptance`, `authorized-site` and `cypress` also trigger from issues with specific titles.
* `analyze-challenge.yml` only works with the `demo` source, because `challenges/inbox` is not in the repo.
* No workflow has been run yet.

## Open decisions for the user

1. `cypress/e2e/ctf-solve.cy.js` submits flags to a live CTF site. It sits in `cypress/e2e/`, which the root `specPattern` runs, so a plain `npx cypress run` or a CI run would hit that site. It also conflicts with the boundary in PROJECT_CONTEXT.md (only the homepage check may run on that host). Recommend moving it out of the default spec pattern or removing it, once the user decides.
2. The Caldera and C2 helpers (`runner/caldera_client.py`, `caldera_wsl.py`, `c2_status.py`, `ADVERSARY_LAB.md`) are now on GitHub. PROJECT_CONTEXT.md said no C2 integration in the shared repo, and this repo is meant to go public. Ask the user whether to keep them or move them out of the repo.
3. The Cypress Cloud project `bqcsk9` may still link to the old GitHub repo. Check its GitHub integration in Cypress Cloud.
4. `writeups/runs/` holds one failed run report. Keep or drop.

## Next steps

1. The user adds `CYPRESS_RECORD_KEY`, then runs the record workflow once and confirms a run appears in Cypress Cloud.
2. Check the Cypress tools start: `npx cypress open` at the root and `npm run test:e2e` in `website/`.
3. Live check of the agent: run `python test_omniroute.py` in `runner/` with OmniRoute running, then run the agent on a sample challenge.
4. Write `writeups/ch15.md` (include the disassembly excerpt of the check function; put the password only there).
5. Confirm the per-run log works. `agent.py` has `start_run_log` and `write_report`, so this looks done.
6. Optional: a `download_file` tool for web challenges (saves into `challenges/`, stays inside the named host), a GitHub workflow that downloads a file and analyzes it offline, Ghidra headless support, and a hosted model endpoint so the agent can run on GitHub.
7. Cleanup: delete the `.bak` files with `Remove-Item "C:\project Cypress\runner\*.bak*"` and the same for this folder's `runner\`, delete `scripts/make_test_png.py.local_keep` in the duplicate folder, and move the test flag out of `scripts/make_test_png.py` into a writeup.
8. Rotate the default Caldera credentials and remove the unverified `/usr/bin/sliver-server` (see PROJECT_CONTEXT.md).
