# Authorized challenge file analysis

This workflow accepts a selected file, not just the built-in capability tests.
It runs fixed static-analysis profiles on GitHub without depending on the
laptop's unfinished WSL setup. It does not run submitted programs, an interactive
debugger, an exploit, or an autonomous LLM agent.

## Analyze a real challenge

1. Confirm that the challenge rules allow cloud analysis and that you may share
   the sample with this private repository's collaborators. Do not upload personal
   documents, real credentials, `.env` files, or unrelated evidence.
2. Add only the intended sample under `challenges/inbox/` on `main`. GitHub's
   **Add file → Upload files** UI works. For a local clone, sample files remain
   ignored by default, so deliberately stage a single file:
   ```bash
   git add -f -- challenges/inbox/puzzle.png
   git commit -m "Add authorized challenge sample"
   git push origin main
   ```
   Do not force-add the entire folder. Committed files stay in Git history even
   after ordinary deletion.
3. Dispatch the workflow, using a path relative to `challenges/inbox/`:
   ```bash
   gh workflow run analyze-challenge.yml \
     --repo josiahdavegilbert-alt/The-Grand-Combination- --ref main \
     -f source=inbox -f sample=puzzle.png -f profile=stego -f authorized=true
   ```
4. Read the run summary and download its `challenge-analysis-<run>-<attempt>`
   artifact. `analysis.json` records the sample hash, fixed tool arguments,
   bounded output, explicit tool failures, skipped work and recovered-file hashes.
   Recovered data uses safe `.bin` filenames; Java output is UTF-8 source text
   stored in those files and identified in the manifest.

The workflow is owner-gated and main-only. Adding a file does not automatically
start analysis; an explicit dispatch is required. No existing local challenge
files are uploaded automatically.

## Profiles

| Profile | Additional behavior after bounded format/text/signature/hex triage |
| --- | --- |
| `triage` | `file`, `strings`, `binwalk`, `xxd`; `exiftool` when a supported metadata container is recognized |
| `stego` | PNG integrity/LSB checks, BMP LSB checks, and noninteractive steghide inspection/extraction for BMP/JPEG/WAV/AU; uses the known passphrase or a single empty-passphrase attempt |
| `java` | JADX decompilation of a JAR/APK ZIP container; fixture validation covers JAR, not arbitrary APK compatibility |
| `elf` | Static `readelf` headers/symbols and `objdump` disassembly |
| `zip` | Listing, optional bounded dictionary recovery, and known/empty-passphrase extraction to stdout; multiple members are concatenated into one recovered blob, not unpacked to paths |
| `carve` | Foremost carving into a disposable working directory; bounded recovered files are exported |

`source=demo` requires no upload. `profile=demo-suite` runs ten cases: all six
profiles, a second PNG-steganography case, and passwordless steghide/ZIP cases,
plus a ZIP-wrapped stego fixture, asserting expected markers and exact recovered
bytes. Submitted inputs cannot select `demo-suite` or the demo compiler helpers.

For `stego` and `elf`, a ZIP containing exactly one regular file is automatically
unwrapped in disposable storage before analysis. Both the original ZIP hash and
the inner file hash/name are recorded. The uncompressed file has the same 25 MiB
limit; traversal paths, symlinks and multi-file bundles are rejected. The inner
file is never committed to the repository or executed.

## Passwords and dictionaries

For a known steghide/ZIP passphrase, optionally configure the repository Actions
secret `CTF_SAMPLE_PASSPHRASE`. It is passed only to the analysis container and
redacted from tool arguments/output in the report. Do not send real passphrases
through dispatch input fields, issues, filenames or committed wordlists.
Without a secret, extraction tries the empty passphrase once, which supports
unencrypted ZIPs and passwordless steghide payloads without any secret setup.

For an authorized ZIP dictionary test, add a small challenge-specific wordlist
under the inbox and set `wordlist=words.txt`. Its size is capped at 1 MiB; there is
no default RockYou download and no unbounded brute force. A recovered dictionary
password can appear in the private analysis artifact, as that is the requested
result. Dictionary recovery does not automatically rerun extraction with the
recovered password.

## Containment and limits

- Inputs are regular, nonempty files no larger than 25 MiB; URLs, hidden paths,
  symlinks, traversal and shell syntax are rejected.
- Only the selected sample and optional dictionary enter the container. The
  build context contains allowlisted source files, not the inbox, `.git`, API
  credentials, or the rest of the repository.
- Analysis runs as UID 10001, with a read-only root/input, no network, dropped
  Linux capabilities, no privilege escalation, a non-executable 384 MiB temporary
  filesystem, a 3 GiB memory ceiling, two CPUs and a 256-process limit.
- The program verifies key runtime isolation properties and saves `runtime.json`.
  Child processes have wall-time limits; their groups are killed on completion
  or timeout, and output is spooled to OS-size-limited files instead of unbounded
  in-memory pipes.
- Per-tool text previews are capped at 24,000 bytes. Recovered exports are capped
  at 100 files and 16 MiB total; generated per-file size is limited to 8 MiB.
- The full container has a 15-minute wall limit. Artifacts expire after seven
  days. Treat recovered files as untrusted, even though their artifact names end
  in `.bin`; do not execute them on the everyday Windows machine.

These controls reduce risk; they are not a guarantee against vulnerabilities in
analysis tools or container escape. This is for authorized CTF/lab samples, not
an unrestricted malware detonation service.

## Interpreting results

Workflow completion means analysis ran, not that a flag was recovered or that
every parser accepted the input. Inspect each tool's `status`, exit code, preview
truncation flag, and the report's `tool_errors` count. Unsupported/corrupt inputs
may produce `completed_with_tool_errors`; unavailable tools and timeouts are
explicit rather than counted as successful analysis. Raw sample text and parser
output never become shell commands or job-summary markup.
