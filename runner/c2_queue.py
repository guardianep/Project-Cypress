"""File-based approval queue for C2 actions requested by the CTF agent.

The agent (agent.py) can only *submit* a request through here -- it never executes
anything. A human reviews each pending request in the GUI's C2 Lab Tools window
(gui.py: C2ToolsWindow) and explicitly approves or denies it. Only approve() ever
calls into caldera_client / sliver_client's state-changing functions.

Storage: runner/c2_requests.json, git ignored (local run state, like output/ and .env).
Not safe for heavy concurrent writers -- fine for one agent run plus one GUI, which is
the only use case here.
"""
import json
import os
import time
import uuid
from pathlib import Path

PATH = Path(__file__).parent / "c2_requests.json"

# kind -> (module name, function name) resolved lazily so this module has no hard
# dependency on caldera_client/sliver_client being importable.
_DISPATCH = {
    "caldera_operation": ("caldera_client", "create_operation"),
    "sliver_listener": ("sliver_client", "start_listener"),
    "sliver_implant": ("sliver_client", "generate_implant"),
}


def _load():
    if not PATH.exists():
        return []
    try:
        return json.loads(PATH.read_text(encoding="utf-8")).get("requests", [])
    except (json.JSONDecodeError, OSError):
        return []


def _save(requests):
    tmp = PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"requests": requests}, indent=2), encoding="utf-8")
    os.replace(tmp, PATH)


def submit(kind, args, context=""):
    """Called by the agent. Queues the request and returns immediately -- nothing runs.

    context: a short note on where this came from (e.g. the challenge prompt), so a human
    reviewing the queue can judge whether the request is legitimate or looks injected.
    """
    if kind not in _DISPATCH:
        raise ValueError(f"unknown request kind: {kind}")
    requests = _load()
    entry = {
        "id": uuid.uuid4().hex[:12],
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "kind": kind,
        "args": args,
        "context": context[:500],
        "status": "pending",
        "result": None,
    }
    requests.append(entry)
    _save(requests)
    return entry["id"]


def list_requests(status=None):
    requests = _load()
    return [r for r in requests if status is None or r["status"] == status]


def resolve(request_id, approve):
    """Called only from the human-operated GUI. approve=False just marks it denied."""
    requests = _load()
    entry = next((r for r in requests if r["id"] == request_id), None)
    if entry is None:
        raise ValueError(f"no such request: {request_id}")
    if entry["status"] != "pending":
        raise ValueError(f"request {request_id} is already {entry['status']}")
    if not approve:
        entry["status"] = "denied"
        _save(requests)
        return entry
    module_name, func_name = _DISPATCH[entry["kind"]]
    import importlib
    try:
        module = importlib.import_module(module_name)
        func = getattr(module, func_name)
        result = func(**entry["args"], confirm=True) if "confirm" in func.__code__.co_varnames else func(**entry["args"])
        entry["status"] = "executed"
        entry["result"] = str(result)[:2000]
    except Exception as exc:
        entry["status"] = "failed"
        entry["result"] = f"{type(exc).__name__}: {exc}"
    _save(requests)
    return entry
