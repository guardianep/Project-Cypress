# How the agent calls tools

`agent.py` offers the model a list of tools. When the model calls one, `run_call()` in `agent.py` runs it and the result goes back into the conversation (trimmed to `MAX_RESULT_CHARS`, 4000). An identical repeat call returns "already ran" instead of running again.

## File tools (`tools.py`)

All paths are resolved inside `challenges/` (`_safe_path`); anything outside is refused.

`run_tool(command, name)`:
- Splits `command` with `shlex`. The first word must be on the allowlist (`exiftool` runs natively on Windows; `file`, `strings`, `binwalk`, `steghide`, `zsteg`, `foremost`, `pngcheck`, `xxd`, `objdump`, `readelf` run through `wsl -d kali-linux`).
- Extra arguments are accepted only for `objdump` and `readelf`, and only from fixed flag lists (`OBJDUMP_FLAGS`, `READELF_FLAGS`, plus `--start-address=0x...` and `--stop-address=0x...` for objdump). `-Mintel` and `-Matt` are normalized to `-M intel` and `-M att`.
- `readelf` on a file that starts with `MZ` (a Windows PE) returns a short explanation instead of running.
- `steghide` only runs `info`. Passphrase work goes through `try_steghide` or `extract_steghide`.
- Output is decoded as UTF-8 with NUL bytes removed (WSL writes UTF-16 warnings), capped at `MAX_TOOL_OUTPUT` (16000). A nonzero exit returns `<tool> failed (exit N):` followed by the output.

Other file tools: `list_files`, `read_file`, `crack_zip`, `extract_zip`, `extract_plain_zip`, `extract_steghide`, `try_steghide`, `decompile_java`.

## Web tools (`web_tools.py`)

Used when the prompt contains a URL. See the "Web and recon runs" section in `CLAUDE.md` for modes and scope rules. File tools are not offered to the model in web runs unless the prompt asks for them.

## Modes

The GUI's mode buttons put `[mode: ctf|recon|blue|red]` at the start of the prompt, and `agent.py` reads it. A mode changes the objective and the report wording. It does not add tools or widen scope.
