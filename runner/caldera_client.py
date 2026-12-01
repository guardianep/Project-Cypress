"""Small client for a Caldera server in your own lab.

Config (environment variables, never committed):
  CALDERA_URL      e.g. http://10.0.0.20:8888
  CALDERA_API_KEY  the red team API key from the Caldera server
  CALDERA_ALLOW_REMOTE=1  only if you really need a non-private address (see ADVERSARY_LAB.md)

Endpoints used here follow Caldera's v2 REST API. Check them against your server version before relying on them.
"""
import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request


def _config():
    url = os.environ.get("CALDERA_URL", "").rstrip("/")
    key = os.environ.get("CALDERA_API_KEY", "")
    if not url or not key:
        raise RuntimeError("Set CALDERA_URL and CALDERA_API_KEY first (see ADVERSARY_LAB.md).")
    host = urllib.parse.urlparse(url).hostname or ""
    allow_remote = os.environ.get("CALDERA_ALLOW_REMOTE") == "1"
    if not allow_remote and not _is_private(host):
        raise RuntimeError(f"Refusing non-private Caldera host {host}. See ADVERSARY_LAB.md.")
    return url, key


def _is_private(host):
    if host in ("localhost",):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # hostnames are refused unless CALDERA_ALLOW_REMOTE=1
    return ip.is_private or ip.is_loopback


def _call(method, path, body=None):
    url, key = _config()
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{url}{path}",
        data=data,
        method=method,
        headers={"KEY": key, "Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8") or "null")
    except urllib.error.HTTPError as exc:
        # Show the server's own message so errors are readable. Never prints the key.
        body = exc.read().decode("utf-8", "replace")[:800]
        raise RuntimeError(f"Caldera returned HTTP {exc.code} for {method} {path}: {body}") from None


def list_adversaries():
    """Adversary profiles the server knows about."""
    return _call("GET", "/api/v2/adversaries")


def list_operations():
    """Operations that exist on the server (running or finished)."""
    return _call("GET", "/api/v2/operations")


def create_operation(name, adversary_id, group="lab"):
    """Start an operation against an adversary you chose. Only call this after a human approves it."""
    body = {"name": name, "adversary": {"adversary_id": adversary_id}, "group": group, "planner": {"id": "atomic"}}
    return _call("POST", "/api/v2/operations", body)


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "adversaries":
        print(json.dumps(list_adversaries(), indent=2))
    elif len(sys.argv) > 1 and sys.argv[1] == "operations":
        print(json.dumps(list_operations(), indent=2))
    else:
        print("usage: python caldera_client.py adversaries | operations")
