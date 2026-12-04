# CTF lifecycle runner

`lifecycle/ctf_lifecycle.py` replicates the manual steps a team takes on a
single authorized challenge site, with human approval gates instead of an
autonomous agent. It exists for hackathon CTFs and training labs you are
authorized to test.

## Stages

| Stage | Command | What it does |
|---|---|---|
| scope | `scope --url URL [--note ...]` | Locks the run to one origin. Every later network call is checked against this lock. |
| recon | `recon` | Visits the scope page and linked in-scope pages using the `tools/web` Cypress inspector; records titles, text, links. |
| collect | `collect` | Downloads non-page file links into `challenges/lifecycle/files/` with hashes. |
| triage | `triage` | Identifies every file by magic bytes, extension, size and SHA-256. |
| analyze | `analyze` | Proposes applicable techniques from the fixed library, with reasons. Proposals only; nothing runs. |
| exploit | `exploit --technique ID --file NAME --confirm` | Applies one reviewed technique to one collected file copy. Requires the explicit `--confirm` flag every time. |
| verify | `verify --flag 'CTF{...}' --page /path` | Checks a candidate against the challenge page's own client-side checker (`tools/flags/verify_flag.py`). Read-only. |
| report | `report` | Writes a writeup with the ledger into `writeups/`. |

## Technique library

Fixed and reviewed, in `lifecycle/techniques.py`:
`strings-flag`, `wrong-extension`, `appended-data`, `metadata-fields`,
`xor-header`, `encoding-layers`, `pixel-threshold`.

The analyze stage ranks which techniques fit each collected file and explains
why, but a technique only runs when the operator names it and passes
`--confirm`. Adding a technique means adding reviewed code and a pull request.

## Security model — deliberate limits

- All network access stays on the locked origin. Out-of-scope links fail hard.
- Techniques operate on collected file copies only; nothing executes
  challenge-provided code.
- No autonomous planning agents, no pivoting or lateral movement, no credential
  guessing against services, no persistence. These are non-goals by design.
- The verify stage performs a single GET of a challenge page.
- Run data lives under `challenges/lifecycle/`, which is git-ignored; check the
  ledger before sharing anything.

## GitHub Actions wrapper

`.github/workflows/ctf-lifecycle.yml` runs the read-only stages (scope, recon,
collect, triage, analyze) in CI for a given URL and uploads the findings as an
artifact. The exploit and verify stages are intentionally local-only: they
require a human `--confirm` decision and are never run by CI.
