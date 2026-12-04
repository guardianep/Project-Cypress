"""Smoke test: send one question to OmniRoute and print the answer."""
import json
import urllib.error
import urllib.request

from config import OMNIROUTE_API_KEY, OMNIROUTE_BASE_URL

# Change this to any model ID from your OmniRoute list, or an auto/* route.
MODEL = "free-stack"  # freAI still routes through the broken Antigravity provider; free-stack confirmed working 2026-12-01


def ask(prompt, model=MODEL):
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 200,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{OMNIROUTE_BASE_URL}/chat/completions",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {OMNIROUTE_API_KEY}",
        },
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    try:
        data = ask("Reply with one short sentence confirming you are reachable.")
    except urllib.error.HTTPError as e:
        print("HTTP error:", e.code)
        print(e.read().decode("utf-8", "replace"))
        raise SystemExit(1)
    print("model:", data.get("model"))
    print("answer:", data["choices"][0]["message"]["content"])
