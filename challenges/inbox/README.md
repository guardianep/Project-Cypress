# Authorized challenge inbox

Place only challenge files that you have permission to upload and analyze here.
Do not upload `.env` files, personal documents, live credentials, or material
whose competition rules prohibit cloud analysis. This repository is private,
but files and recovered outputs remain visible to its authorized collaborators.

Run the **Authorized challenge file analysis** workflow with:

- `source`: `inbox`
- `sample`: a path relative to this folder, such as `puzzle.png`
- `profile`: `triage`, `stego`, `java`, `elf`, `zip`, `carve`, or `gpg`
- `authorized`: `true`
- `wordlist`: optional inbox-relative dictionary for ZIP/GPG, at most 1 MiB
- `key_file`: optional inbox-relative GPG challenge key, at most 1 MiB
- `gpg_attempts`: default `1` (no dictionary search); explicit hard cap `10000`

Samples must be regular, nonempty files no larger than 25 MiB. Paths may contain
letters, numbers, underscores, hyphens, dots and slashes; hidden paths, symlinks,
URLs and shell syntax are rejected.

For a known steghide/ZIP passphrase, set the optional repository Actions secret
`CTF_SAMPLE_PASSPHRASE`. Never put a real password in dispatch inputs, issues,
filenames, or a committed dictionary. See `runner/CHALLENGE_ANALYSIS.md`.
