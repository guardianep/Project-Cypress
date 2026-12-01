"""Integration context: how the model consumes tools

This file documents the `run_tool` handler and how the CTF agent model
interacts with the tools. The model sees a function signature that takes
a `command` string and a `name` of the challenge file to analyze.

## The run_tool handler

The handler parses the model's command string using `shlex.split` to
handle spaces in arguments like `file challenges/ch15.exe`. It then:

1. **Validates the tool name** against `ALLOWED_COMMANDS` (which combines
   Windows-native tools, WSL tools, and C2 tools)
2. **Handles WSL path conversion** for tools that live in Linux/GitHub Actions
3. **Applies special argument logic** for steghide (info), foremost (carves),
   objdump (disassembly), and readelf (headers)
4. **Executes** via `_run` which safely decodes stdout/stderr as UTF-8
   after stripping NUL bytes from WSL's stderr warnings

## Model-facing output format

The handler returns text that the model can parse:

- **Success:** The tool's output, truncated to 16KiB, prefixed with the tool name for easy parsing
- **Nonzero exit code:** Parsed as "tool failed (exit N):" prefix
- **No output:** "(no output)" as a hint the tool is a directory scanner
- **Tool not found:** "tool is not installed (or wsl is missing)"
- **Shlex parse error:** "could not parse command: ..."
- **Already cached:** "already ran" for identical consecutive calls

## WSL path magic

When on Windows, the handler prepends `/mnt/<drive>` to challenge paths
so WSL can find files. Example:
`C:/Project cypress/challenges/x.png` → `/mnt/c/Project cypress/challenges/x.png`

## Special cases

| Tool | Special handling |
|------|-----------------|
| `steghide info` | Runs with `["info", path, "-p", ""]` to inspect metadata |
| `steghide extract` | Uses `-f` (force) to avoid interactive prompts |
| `foremost` | Carves to a separate `_carved/` folder |
| `objdump` | Defaults to `-d` for disassembly; flags must be in `OBJDUMP_FLAGS` |
| `readelf` | Defaults to `-h -S -s` for full section/symbol view |
| `file` | Just passes the path, identifies file format |

## Edge cases

- **Empty output:** Returns `"(no output)"` so the model doesn't think
  a directory scanner failed
- **Long paths:** WSL tolerates long paths; the handler uses Python's
  `pathlib` to manage them gracefully
- **Binary files:** `_run` catches `UnicodeDecodeError` and falls back to
  a hex dump of the first 512 bytes (in `read_file`)
- **Tool name prefix:** For non-WSL tools and when output starts with a tool
  name that isn't the actual tool (like "file:" prefix), prepend the tool name
  so the model can easily identify the source in its reply
"""
