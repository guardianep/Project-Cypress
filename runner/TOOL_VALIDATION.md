# CTF tool validation on GitHub

The `CTF tool capability self-test` workflow runs the actual Python tool wrappers
on a disposable Ubuntu runner. It is manually dispatched, owner-gated, needs no
API keys, and accepts no targets, passwords, commands, or challenge uploads as
workflow inputs. Your local Kali WSL setup is not required.

## Run it

```bash
gh workflow run tool-selftest.yml \
  --repo josiahdavegilbert-alt/The-Grand-Combination- --ref main
gh run list --repo josiahdavegilbert-alt/The-Grand-Combination- \
  --workflow tool-selftest.yml --limit 5
```

The job summary and `tool-validation-<run_id>-<attempt>` artifact contain
per-test results. `summary.json` records tool output, fixture hashes and the
commit; `inventory.json` records executable locations and hashes. Missing
dependencies fail tests rather than being counted as successful skips.

## Coverage

| Capability | Functional fixture |
| --- | --- |
| steghide | Embed/extract a synthetic BMP payload, compare every recovered byte, and reject a wrong password |
| zsteg | Recover a known payload from red-channel PNG least-significant bits |
| exiftool | Recover a known PNG metadata marker |
| binwalk | Detect an appended ZIP archive |
| foremost | Carve a PNG from padded bytes and compare its exact contents |
| file, strings, pngcheck, xxd | Identify real formats, recover text/hex, accept a valid PNG and reject a truncated one |
| fcrackzip, unzip | Recover a fixture ZIP password from a three-entry wordlist, verify extracted bytes, reject a wrong password |
| JADX | Decompile a generated Java JAR and reconstruct an XOR checker input from the recovered source |
| objdump, readelf | Statically inspect a generated ELF and locate a known function/symbol; never execute that ELF |
| Runner helpers | List/read fixtures and identify a flag-shaped candidate |

Nineteen separate contract tests verify path containment, output containment,
command allowlisting, argument-list execution without a shell, error reporting,
bounded reads, and Windows versus Linux command construction. Mocked contract
tests are not counted as proof that external tools execute.

## Backend and fixes

On Windows, Linux tools still run through `wsl -d kali-linux -- ...`. On Linux,
the same functions invoke the tools directly. WSL starts its distribution on
demand; the runner no longer launches a detached infinite sleep process.

`run_tool("steghide", name)` now uses a real, noninteractive `info` command.
For a known password, use `extract_steghide(name, password)` and then `read_file`
on the returned filename. Extraction refuses to overwrite an existing output.
`run_tool("foremost", name)` writes to a separate challenge-local carving directory.
Nonzero external exit codes are reported explicitly rather than appearing as
ordinary output.

`crack_zip(name, wordlist="tiny-wordlist.txt")` accepts an optional challenge-local
dictionary. The default remains Kali's `/usr/share/wordlists/rockyou.txt`; the
GitHub workflow intentionally does not download or depend on that large wordlist.
Custom dictionary paths are relative to the challenge directory to avoid
fcrackzip's short filename buffer. Paths longer than 39 UTF-8 bytes are rejected
with a request to use a shorter challenge-local name.

## Boundaries

The suite generates all inputs itself. Java and C samples are compiled but never
executed, no local challenge files or `.env` values are uploaded, and there are no
network scans or external challenge targets. Package/release downloads happen
only during dependency installation. JADX is version-pinned and its release ZIP
is SHA-256 checked.

Passing these fixtures does not establish APK support, native-binary decompilation,
GDB/pwn capability, an autonomous AI solver, or working WSL on the Windows laptop.
Only Java JAR decompilation and static ELF disassembly/header/symbol inspection are
covered by the reverse-engineering checks.
