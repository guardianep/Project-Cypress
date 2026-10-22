"""CTF agent loop: the model picks tools, we run them, feed results back, until it reports a flag."""
import json
import sys
import urllib.error
import urllib.request

from config import OMNIROUTE_API_KEY, OMNIROUTE_BASE_URL
from tools import (
    crack_zip, decompile_java, extract_plain_zip, extract_steghide, extract_zip, find_flags,
    list_files, read_file, run_tool, try_steghide,
)

# Combo names (or model IDs) to try in order. If one fails, the next one is used.
MODELS = ["high-availability", "freessstack"]
MAX_STEPS = 20
LAST_MODEL = None  # name of the model that sent the latest reply

SYSTEM = (
    "You are a CTF solver. Inspect the challenge files with the tools, one step at a time. "
    "When you find the flag, call report_flag with the exact flag text. "
    "Only work on the files in the challenge folder. "
    "Before you call report_flag, double check the value. If it looks like a congratulations "
    "or success message (for example Gratz, Congrats, Correct, Well done, You win), it is probably "
    "a message the program prints, not the flag. Go back and find the value the program compares the input against."
)

TOOLS = [
    {"type": "function", "function": {
        "name": "list_files",
        "description": "List files in the challenge folder.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "read_file",
        "description": "Read a challenge file. Binary files come back as a hex dump.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "run_tool",
        "description": "Run an analysis tool on a challenge file. Allowed commands: file, strings, exiftool, binwalk, steghide (info only), zsteg, foremost, pngcheck, xxd, objdump (disassembly; use objdump -d -M intel; to read one function use --start-address=0x... --stop-address=0x...), readelf (headers/symbols; flags -h -S -s -l -a).",
        "parameters": {"type": "object", "properties": {
            "command": {"type": "string"}, "name": {"type": "string"}},
            "required": ["command", "name"]}}},
    {"type": "function", "function": {
        "name": "crack_zip",
        "description": "Crack a challenge ZIP with a dictionary. Optional wordlist is a challenge-local file; defaults to rockyou on Kali.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "wordlist": {"type": "string"}},
            "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "extract_steghide",
        "description": "Extract a steghide payload using a known password into a fresh challenge-local file, then read_file on the returned filename.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "password": {"type": "string"}},
            "required": ["name", "password"]}}},
    {"type": "function", "function": {
        "name": "extract_zip",
        "description": "Print the contents of a password-protected zip using a known password.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}, "password": {"type": "string"}}, "required": ["name", "password"]}}},
    {"type": "function", "function": {
        "name": "decompile_java",
        "description": "Decompile a .jar or .apk challenge file to Java source with jadx. Then read the .java files it lists.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "extract_plain_zip",
        "description": "Unzip an archive that has NO password into a folder next to it. Then read the extracted files, for example with name 'ch5_extracted/journal.jpg'.",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "try_steghide",
        "description": "Try a list of passphrases with steghide extract on a JPEG, BMP, WAV or AU file. Returns the first passphrase that reveals hidden data, with a preview. Use an empty string as one of the passphrases.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"},
            "passwords": {"type": "array", "items": {"type": "string"}}},
            "required": ["name", "passwords"]}}},
    {"type": "function", "function": {
        "name": "report_flag",
        "description": "Call this once you have found the flag.",
        "parameters": {"type": "object", "properties": {"flag": {"type": "string"}}, "required": ["flag"]}}},
]


def _post(model, messages):
    body = json.dumps({
        "model": model,
        "messages": messages,
        "tools": TOOLS,
        "max_tokens": 1000,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{OMNIROUTE_BASE_URL}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {OMNIROUTE_API_KEY}"},
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        return json.loads(resp.read().decode("utf-8"))


def chat(messages):
    global LAST_MODEL
    last_error = None
    for model in MODELS:
        try:
            data = _post(model, messages)
            LAST_MODEL = data.get("model", model)
            return data["choices"][0]["message"]
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError, ValueError) as e:
            last_error = e
            print(f"[fallback] {model} failed ({e}); trying next stack")
    raise RuntimeError(f"all stacks failed; last error: {last_error}")


TARGET = None  # set by solve(): the one challenge file this run may touch
_doublechecked = set()  # suspicious flags the model has already been asked to re-check
_last_file = None  # the file the most recent tool call touched


def pick_target(challenge_text):
    """Return the first filename-looking token in the prompt, e.g. ch15.exe or ch2/ch2.bin."""
    import re
    m = re.search(r"[\w\-./]+\.[A-Za-z0-9]+", challenge_text)
    return m.group(0) if m else None


def same_file(a, b):
    import os
    return os.path.basename(a or "") == os.path.basename(b or "")


def run_call(call):
    name = call["function"]["name"]
    args = json.loads(call["function"].get("arguments") or "{}")
    global _last_file
    if name in ("read_file", "run_tool", "crack_zip", "extract_zip", "decompile_java") and args.get("name"):
        _last_file = args["name"]
    if TARGET and name in ("read_file", "run_tool", "crack_zip", "extract_zip", "decompile_java"):
        if not same_file(args.get("name"), TARGET):
            print(f"[side trip] {name} on {args.get('name')} (main target is {TARGET})")
    if name == "list_files":
        return list_files()
    if name == "read_file":
        return read_file(args["name"])
    if name == "run_tool":
        return run_tool(args["command"], args["name"])
    if name == "crack_zip":
        return crack_zip(args["name"], args.get("wordlist"))
    if name == "extract_zip":
        return extract_zip(args["name"], args["password"])
    if name == "extract_steghide":
        return extract_steghide(args["name"], args["password"])
    if name == "decompile_java":
        return decompile_java(args["name"])
    if name == "extract_plain_zip":
        return extract_plain_zip(args["name"])
    if name == "try_steghide":
        return try_steghide(args["name"], args.get("passwords", []))
    if name == "report_flag":
        flag = args.get("flag", "")
        # A flag read from a side file (not the target) gets the same soft double check.
        if TARGET and _last_file and not same_file(_last_file, TARGET) and flag not in _doublechecked:
            _doublechecked.add(flag)
            return (f'Double check before reporting: "{flag}" came from {_last_file}, not the main target {TARGET}. '
                    f"Go back to {TARGET} and confirm this is the value its check compares the input against. "
                    "If you are sure it is, call report_flag again with the same value.")
        # Program messages that appear inside the reported text (case insensitive).
        BAD_PHRASES = ("gratz", "congrat", "well done", "you win", "you won", "good job",
                       "wrong password", "usage:", "correct password", "success", "access granted")
        # Words that are only rejected when they are the whole answer.
        BAD_EXACT = {"pass", "password", "flag", "correct", "wrong", "yes", "no", "ok", "nice"}
        if (any(p in flag.lower() for p in BAD_PHRASES)
                or flag.strip().lower() in BAD_EXACT):
            if flag not in _doublechecked:
                _doublechecked.add(flag)
                return (f'Double check before reporting: "{flag}" looks like a program message or a common word. '
                        "Read the check function again and confirm this is the value the program compares the input against. "
                        "If you are sure it is, call report_flag again with the same value.")
            # Same value reported again after the double check: accept it.
        return f"flag reported: {args['flag']}"
    return f"unknown tool: {name}"


MAX_RESULT_CHARS = 4000  # cap on tool output stored in the conversation history
_seen_calls = {}         # (name, arguments) -> True once run, so repeats cost nothing


def trim_result(text):
    text = str(text)
    if len(text) <= MAX_RESULT_CHARS:
        return text
    head = text[:MAX_RESULT_CHARS]
    return head + f"\n...[trimmed {len(text) - MAX_RESULT_CHARS} chars]"


def solve(challenge_text):
    global TARGET
    TARGET = pick_target(challenge_text)
    system = SYSTEM
    if TARGET:
        system += (
            f" Your main target is {TARGET}. Work on it first and mostly stay on it. "
            "Only look at other files in the folder if the main target is stuck, "
            "or if another file might contain a flag or password for the main target."
        )
        print(f"[target] {TARGET}")
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": challenge_text},
    ]
    for step in range(1, MAX_STEPS + 1):
        msg = chat(messages)
        messages.append(msg)
        calls = msg.get("tool_calls") or []
        if not calls:
            print(f"[{step}] model: {msg.get('content')}")
            flags = find_flags(msg.get("content") or "")
            if flags:
                return flags[0]
            # The model stopped without calling report_flag. Nudge it to keep working
            # instead of ending the run with "no flag found".
            messages.append({"role": "user", "content": (
                "You have not called report_flag yet. Keep going with tools. "
                "For a binary, run objdump -d -M intel on it and read the check function, "
                "then call report_flag with the password or flag you find.")})
            continue
        for call in calls:
            name = call["function"]["name"]
            key = (name, call["function"].get("arguments") or "")
            if key in _seen_calls:
                result = "Already ran this exact call earlier in the conversation. Use that output."
            else:
                _seen_calls[key] = True
                result = run_call(call)
            print(f"[{step}] {name} -> {str(result)[:200]}")
            if name == "report_flag":
                if str(result).startswith("Double check"):
                    messages.append({"role": "tool", "tool_call_id": call["id"], "content": str(result)})
                    continue
                return json.loads(call["function"].get("arguments") or "{}").get("flag")
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": trim_result(result)})
    print("stopped: hit the step limit")
    return None


class _Tee:
    """Send console output to the terminal and to a log file at the same time."""
    def __init__(self, stream, log):
        self.stream, self.log = stream, log

    def write(self, data):
        self.stream.write(data)
        self.log.write(data)

    def flush(self):
        self.stream.flush()
        self.log.flush()


def start_run_log(target):
    import datetime
    from pathlib import Path
    out_dir = Path(__file__).parent.parent / "output"
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = (target or "run").replace("/", "_").replace("\\", "_")
    path = out_dir / f"{stamp}_{safe}.log"
    log = open(path, "w", encoding="utf-8")
    sys.stdout = _Tee(sys.stdout, log)
    print(f"[log] {path}")
    return path


if __name__ == "__main__":
    challenge = sys.argv[1] if len(sys.argv) > 1 else "Find the flag in the challenge files. Start with list_files."
    start_run_log(pick_target(challenge))
    try:
        flag = solve(challenge)
    except urllib.error.HTTPError as e:
        print("HTTP error:", e.code)
        print(e.read().decode("utf-8", "replace"))
        raise SystemExit(1)
    print("RESULT:", flag or "no flag found")
    print("served by model:", LAST_MODEL or "unknown")
