"""CTF agent loop: the model picks tools, we run them, feed results back, until it reports a flag."""
import json
import sys
import urllib.error
import urllib.request

from config import OMNIROUTE_API_KEY, OMNIROUTE_BASE_URL
from tools import (
    crack_zip, decompile_java, extract_steghide, extract_zip, find_flags,
    list_files, read_file, run_tool,
)

# Set this to your combo name (or any model ID from your list).
MODEL = "high-availability"
MAX_STEPS = 10

SYSTEM = (
    "You are a CTF solver. Inspect the challenge files with the tools, one step at a time. "
    "When you find the flag, call report_flag with the exact flag text. "
    "Only work on the files in the challenge folder."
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
        "description": "Run an analysis tool on a challenge file. Allowed commands: file, strings, exiftool, binwalk, steghide (info only), zsteg, foremost, pngcheck, xxd, objdump (disassembly), readelf (headers/symbols).",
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
        "name": "report_flag",
        "description": "Call this once you have found the flag.",
        "parameters": {"type": "object", "properties": {"flag": {"type": "string"}}, "required": ["flag"]}}},
]


def chat(messages):
    body = json.dumps({
        "model": MODEL,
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
        return json.loads(resp.read().decode("utf-8"))["choices"][0]["message"]


def run_call(call):
    name = call["function"]["name"]
    args = json.loads(call["function"].get("arguments") or "{}")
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
    if name == "report_flag":
        return f"flag reported: {args['flag']}"
    return f"unknown tool: {name}"


def solve(challenge_text):
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": challenge_text},
    ]
    for step in range(1, MAX_STEPS + 1):
        msg = chat(messages)
        messages.append(msg)
        calls = msg.get("tool_calls") or []
        if not calls:
            print(f"[{step}] model: {msg.get('content')}")
            flags = find_flags(msg.get("content") or "")
            return flags[0] if flags else None
        for call in calls:
            name = call["function"]["name"]
            result = run_call(call)
            print(f"[{step}] {name} -> {str(result)[:200]}")
            if name == "report_flag":
                return json.loads(call["function"].get("arguments") or "{}").get("flag")
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": str(result)})
    print("stopped: hit the step limit")
    return None


if __name__ == "__main__":
    challenge = sys.argv[1] if len(sys.argv) > 1 else "Find the flag in the challenge files. Start with list_files."
    try:
        flag = solve(challenge)
    except urllib.error.HTTPError as e:
        print("HTTP error:", e.code)
        print(e.read().decode("utf-8", "replace"))
        raise SystemExit(1)
    print("RESULT:", flag or "no flag found")
