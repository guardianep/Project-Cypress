#!/usr/bin/env python3
"""Verify candidate flags against a challenge page's client-side checker.

Many CTF sites validate flags in the browser with a salted SHA-256 hash
embedded in the page JavaScript (FLAG_SALT and FLAG_TARGET constants). This
tool extracts them and checks candidates locally, so exact formatting
(spaces, underscores, case, transforms) is confirmed without submitting
anything to the site. Read-only: it performs one GET of the challenge page.

Usage:
  python3 tools/flags/verify_flag.py <challenge_url> '<candidate_flag>' ['<candidate2>' ...]

Prints VERIFIED or MISMATCH per candidate.
Exit codes: 0 at least one verified, 1 no checker found, 2 all candidates failed.
Only use against challenge sites you are authorized to access.
"""
import hashlib
import re
import sys
import urllib.request


def extract_checker(html: str):
    salt_m = re.search(r'FLAG_SALT\s*=\s*Uint8Array\.from\("([0-9a-f]+)"', html)
    tgt_m = re.search(r'FLAG_TARGET\s*=\s*"([0-9a-f]+)"', html)
    if not (salt_m and tgt_m):
        return None
    return bytes.fromhex(salt_m.group(1)), tgt_m.group(1)


def verify(url: str, candidates):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 ctf-verify"})
    html = urllib.request.urlopen(req).read().decode("utf-8", "replace")
    checker = extract_checker(html)
    if checker is None:
        return None
    salt, target = checker
    results = []
    for cand in candidates:
        digest = hashlib.sha256(salt + cand.encode()).hexdigest()
        results.append((cand, digest == target))
    return results


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__.strip())
    results = verify(sys.argv[1], sys.argv[2:])
    if results is None:
        print("no client-side FLAG_SALT/FLAG_TARGET checker found on this page")
        sys.exit(1)
    any_ok = False
    for cand, ok in results:
        print(("VERIFIED  " if ok else "MISMATCH  ") + repr(cand))
        any_ok = any_ok or ok
    sys.exit(0 if any_ok else 2)


if __name__ == "__main__":
    main()
