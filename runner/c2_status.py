"""Check server status for both Caldera and Sliver.
Used from the runner folder on Windows/WSL to see if the C2 servers are running.
"""
import os
import sys


def check_server(name, url, timeout=5):
    try:
        import urllib.request
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")[:200]
            return f"{name} answered at {url} ({resp.status}):\n{body or '(empty)'}"
    except Exception as exc:
        return f"{name} not reachable at {url}: {exc}"


def main():
    C2_URLS = {
        "caldera": "http://127.0.0.1:8888",
        "sliver": "http://127.0.0.1:31337",
    }
    
    results = []
    for name, url in C2_URLS.items():
        results.append(check_server(name, url))
    
    print("=".ljust(60, "="))
    print("C2 SERVER STATUS".center(60, "-"))
    print("=".ljust(60, "="))
    for result in results:
        print(result)


if __name__ == "__main__":
    main()
