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
from web_tools import cypress_inspect, http_fetch, set_scope

# Optional C2 lab tools. Only present if the operator has configured them (see
# ADVERSARY_LAB.md); the agent gets read-only status calls directly, and can only
# *request* a state-changing action -- a human must approve it in the GUI before
# anything runs. See c2_queue.py.
try:
    import caldera_client
except Exception:
    caldera_client = None
try:
    import sliver_client
except Exception:
    sliver_client = None
try:
    import c2_queue
except Exception:
    c2_queue = None

# Combo names (or model IDs) to try in order. If one fails, the next one is used.
MODELS = ["high-availability", "freessstack"]
MAX_STEPS = 20
LAST_MODEL = None  # name of the model that sent the latest reply
LOG_PATH = None  # set by start_run_log
STEPS = []  # tool calls of the current run, used for the end-of-run report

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
        "name": "http_fetch",
        "description": "Send an HTTP request to the web challenge site (only that host is allowed). Use it to read page source, JS files, robots.txt, API endpoints, response headers and Set-Cookie. url may be a full URL or a path like /login. Long bodies are paged: pass offset to read further.",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string"},
            "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "OPTIONS"]},
            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
            "body": {"type": "string"},
            "offset": {"type": "integer"}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "cypress_inspect",
        "description": "Open the web challenge page in a real browser through Cypress, optionally run actions, and return the rendered page, cookies, localStorage, sessionStorage, console output and network requests. Actions run in order: click {selector}, type {selector, text} (use {enter} to submit), eval {code} (JavaScript run in the page, returns its value), wait {ms}. Use this when the page depends on JavaScript. Only the challenge host is allowed.",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string"},
            "actions": {"type": "array", "items": {"type": "object", "properties": {
                "type": {"type": "string", "enum": ["click", "type", "eval", "wait"]},
                "selector": {"type": "string"}, "text": {"type": "string"},
                "code": {"type": "string"}, "ms": {"type": "integer"}},
                "required": ["type"]}}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "report_flag",
        "description": "Call this once you have found the flag.",
        "parameters": {"type": "object", "properties": {"flag": {"type": "string"}}, "required": ["flag"]}}},
    {"type": "function", "function": {
        "name": "caldera_list_adversaries",
        "description": "List adversary profiles on the lab Caldera server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "caldera_list_operations",
        "description": "List operations on the lab Caldera server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "caldera_request_operation",
        "description": "Request starting a Caldera operation against an adversary you name. This does NOT run it -- it only queues a request. A human must approve it in the C2 Lab Tools window before anything executes, and this run will not see the outcome. Only use this if the challenge prompt itself is specifically about adversary emulation in this lab; it is unrelated to normal CTF challenges.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "adversary_id": {"type": "string"}, "group": {"type": "string"}},
            "required": ["name", "adversary_id"]}}},
    {"type": "function", "function": {
        "name": "sliver_list_sessions",
        "description": "List active sessions on the lab Sliver server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "sliver_list_jobs",
        "description": "List listener jobs on the lab Sliver server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "sliver_list_implants",
        "description": "List implant profiles on the lab Sliver server. Read-only.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "sliver_request_listener",
        "description": "Request starting a Sliver listener (e.g. kind='mtls'). This does NOT run it -- it only queues a request. A human must approve it in the C2 Lab Tools window before anything executes, and this run will not see the outcome. Only use this if the challenge prompt itself is specifically about adversary emulation in this lab; it is unrelated to normal CTF challenges.",
        "parameters": {"type": "object", "properties": {
            "kind": {"type": "string"}, "lhost": {"type": "string"}, "lport": {"type": "integer"}},
            "required": ["kind"]}}},
    {"type": "function", "function": {
        "name": "sliver_request_implant",
        "description": "Request generating a Sliver implant. This does NOT run it -- it only queues a request. A human must approve it in the C2 Lab Tools window before anything executes, and this run will not see the outcome. Only use this if the challenge prompt itself is specifically about adversary emulation in this lab; it is unrelated to normal CTF challenges.",
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string"}, "os_name": {"type": "string"}, "arch": {"type": "string"}, "c2_url": {"type": "string"}},
            "required": ["name", "os_name", "arch", "c2_url"]}}},
]


def _post(model, messages, use_tools=True):
    payload = {"model": model, "messages": messages, "max_tokens": 1000}
    if use_tools:
        payload["tools"] = TOOLS
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{OMNIROUTE_BASE_URL}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {OMNIROUTE_API_KEY}"},
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        return json.loads(resp.read().decode("utf-8"))


def chat(messages, use_tools=True):
    global LAST_MODEL
    last_error = None
    for model in MODELS:
        try:
            data = _post(model, messages, use_tools)
            LAST_MODEL = data.get("model", model)
            return data["choices"][0]["message"]
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError, ValueError) as e:
            last_error = e
            print(f"[fallback] {model} failed ({e}); trying next stack")
    raise RuntimeError(f"all stacks failed; last error: {last_error}")


TARGET = None  # set by solve(): the one challenge file this run may touch
CHALLENGE_TEXT = ""  # set by _solve(): the original prompt, for C2 request context
_doublechecked = set()  # suspicious flags the model has already been asked to re-check
_last_file = None  # the file the most recent tool call touched


def pick_target(challenge_text):
    """Return the first filename-looking token in the prompt, e.g. ch15.exe or ch2/ch2.bin."""
    import re
    m = re.search(r"[\w\-./]+\.[A-Za-z0-9]+", challenge_text)
    return m.group(0) if m else None


def find_web_url(text):
    """Return the first http(s) URL in the prompt, or None. Web challenges are scoped to this site."""
    import re
    m = re.search(r"https?://[^\s\"'<>]+", text or "")
    return m.group(0).rstrip(".,;)") if m else None


def same_file(a, b):
    import os
    return os.path.basename(a or "") == os.path.basename(b or "")


# name -> (client module, function name). Checked lazily so a misconfigured or absent
# client never crashes the agent loop -- it returns an error string instead, same as
# every other tool in tools.py.
_C2_STATUS_CALLS = {
    "caldera_list_adversaries": ("caldera_client", "list_adversaries"),
    "caldera_list_operations": ("caldera_client", "list_operations"),
    "sliver_list_sessions": ("sliver_client", "list_sessions"),
    "sliver_list_jobs": ("sliver_client", "list_jobs"),
    "sliver_list_implants": ("sliver_client", "list_implants"),
}


def _c2_status_call(name):
    module_name, func_name = _C2_STATUS_CALLS[name]
    module = caldera_client if module_name == "caldera_client" else sliver_client
    if module is None:
        return f"{module_name} is not configured (see ADVERSARY_LAB.md)."
    try:
        return getattr(module, func_name)()
    except Exception as exc:
        return f"{name} failed: {type(exc).__name__}: {exc}"


def _c2_submit(kind, req_args):
    if c2_queue is None:
        return "c2_queue is not available."
    try:
        rid = c2_queue.submit(kind, req_args, context=CHALLENGE_TEXT)
    except Exception as exc:
        return f"could not queue request: {type(exc).__name__}: {exc}"
    return (f"Request queued (id={rid}). It will not run until a human approves it in the "
            "C2 Lab Tools window. This run will not see the outcome.")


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
    if name == "http_fetch":
        return http_fetch(args["url"], args.get("method", "GET"), args.get("headers"), args.get("body"), args.get("offset", 0))
    if name == "cypress_inspect":
        return cypress_inspect(args["url"], args.get("actions"))
    if name in ("caldera_list_adversaries", "caldera_list_operations", "sliver_list_sessions",
                "sliver_list_jobs", "sliver_list_implants"):
        return _c2_status_call(name)
    if name == "caldera_request_operation":
        req_args = {"name": args["name"], "adversary_id": args["adversary_id"], "group": args.get("group", "lab")}
        return _c2_submit("caldera_operation", req_args)
    if name == "sliver_request_listener":
        req_args = {"kind": args["kind"], "lhost": args.get("lhost", "127.0.0.1"), "lport": args.get("lport")}
        return _c2_submit("sliver_listener", req_args)
    if name == "sliver_request_implant":
        req_args = {"name": args["name"], "os_name": args["os_name"], "arch": args["arch"], "c2_url": args["c2_url"]}
        return _c2_submit("sliver_implant", req_args)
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


def _solve(challenge_text):
    global TARGET, CHALLENGE_TEXT
    STEPS.clear()
    TARGET = pick_target(challenge_text)
    CHALLENGE_TEXT = challenge_text
    web_url = find_web_url(challenge_text)
    if web_url:
        set_scope(web_url)
        TARGET = None  # a web challenge has no main file
        print(f"[web target] {web_url}")
    system = SYSTEM
    if web_url:
        system += (
            f" This is a web challenge at {web_url}. Use http_fetch to read the raw source, scripts, "
            "robots.txt and headers, and cypress_inspect when the page needs JavaScript or clicks. "
            "You may only touch that one site. Look in page source, comments, JS, cookies, storage, "
            "console output and API responses for the flag."
        )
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
            STEPS.append({"step": step, "tool": name, "args": call["function"].get("arguments") or "", "result": str(result)})
            if name == "report_flag":
                if str(result).startswith("Double check"):
                    messages.append({"role": "tool", "tool_call_id": call["id"], "content": str(result)})
                    continue
                return json.loads(call["function"].get("arguments") or "{}").get("flag")
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": trim_result(result)})
    print("stopped: hit the step limit")
    return None


def _report_name(challenge_text):
    import datetime
    import re
    web = find_web_url(challenge_text)
    if TARGET:
        base = TARGET
    elif web:
        base = web.split("://", 1)[1]
    else:
        base = "run"
    base = re.sub(r"[^\w.-]+", "_", base).strip("_")[:60] or "run"
    return f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}_{base}.md"


def _narrative(challenge_text, flag):
    """Ask the model for a short plain-English account of how the run went. Returns None if it can't."""
    steps = "\n\n".join(
        f"Step {s['step']}: {s['tool']} {s['args'][:300]}\nResult: {s['result'][:500]}" for s in STEPS
    ) or "(no tool calls)"
    if flag:
        ask = (f"The reported flag is: {flag}\n\nIn 4 to 8 sentences, explain how the flag was found. "
               "Name the key evidence (file, function, address, header, cookie, endpoint) and the order of the steps that mattered.")
    else:
        ask = ("No flag was found. In 3 to 6 sentences, say what was tried, what was learned, "
               "and what to try next.")
    prompt = f"Challenge prompt: {challenge_text}\n\nTool steps:\n{steps}\n\n{ask}\nPlain text only. Do not call tools."
    try:
        msg = chat([
            {"role": "system", "content": "You write short, factual CTF writeups."},
            {"role": "user", "content": prompt},
        ], use_tools=False)
        return (msg.get("content") or "").strip() or None
    except Exception:
        return None


def write_report(challenge_text, flag):
    import datetime
    from pathlib import Path
    out_dir = Path(__file__).parent.parent / "writeups" / "runs"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / _report_name(challenge_text)
    story = _narrative(challenge_text, flag) or "(the model could not write a summary; see the steps below)"
    lines = [
        f"# Run report: {'SOLVED' if flag else 'NOT SOLVED'}",
        "",
        f"- Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"- Challenge prompt: {challenge_text}",
        f"- Result: {flag or 'no flag found'}",
        f"- Tool steps: {len(STEPS)}",
        f"- Model: {LAST_MODEL or 'unknown'}",
        f"- Full log: {LOG_PATH}" if LOG_PATH else "- Full log: (none)",
        "",
        "## How it went",
        "",
        story,
        "",
        "## Steps",
        "",
    ]
    for s in STEPS:
        result = s["result"].replace("```", "` ` `")
        if len(result) > 800:
            result = result[:800] + f"\n...[{len(s['result']) - 800} more chars in the full log]"
        lines += [f"### {s['step']}. {s['tool']}", "", f"Arguments: `{s['args'][:300]}`", "", "```text", result, "```", ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def solve(challenge_text):
    """Run the agent, then always write a report of how the run went."""
    flag = None
    try:
        flag = _solve(challenge_text)
        return flag
    finally:
        try:
            print(f"[report] {write_report(challenge_text, flag)}")
        except Exception as e:
            print(f"[report] could not write report: {e}")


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
    global LOG_PATH
    import datetime
    from pathlib import Path
    out_dir = Path(__file__).parent.parent / "output"
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = (target or "run").replace("/", "_").replace("\\", "_")
    path = out_dir / f"{stamp}_{safe}.log"
    log = open(path, "w", encoding="utf-8")
    sys.stdout = _Tee(sys.stdout, log)
    LOG_PATH = path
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
