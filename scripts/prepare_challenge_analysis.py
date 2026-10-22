#!/usr/bin/env python3
"""Validate an inbox request and stage only the requested sample and dictionary."""
import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path, PurePosixPath

PROFILES = ("triage", "stego", "java", "elf", "zip", "carve")
MAX_SAMPLE = 25 * 1024 * 1024
MAX_WORDLIST = 1024 * 1024


def inbox_file(root, name, maximum):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,159}", name):
        raise ValueError("Use an inbox-relative filename containing letters, numbers, _, -, . or /")
    parts = PurePosixPath(name).parts
    if any(part.startswith(".") for part in parts):
        raise ValueError("Hidden files and traversal are not allowed")
    root = root.resolve()
    candidate = root
    for part in parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError("Symlink inputs are not allowed")
    candidate = candidate.resolve(strict=True)
    if not candidate.is_relative_to(root) or not candidate.is_file():
        raise ValueError("Input must be a regular file inside challenges/inbox")
    if not 0 < candidate.stat().st_size <= maximum:
        raise ValueError(f"Input size must be between 1 and {maximum} bytes")
    return candidate


def prepare(repo, stage, source, sample, profile, wordlist="", authorized=False):
    if source not in ("demo", "inbox"):
        raise ValueError("Unknown input source")
    if profile not in (*PROFILES, "demo-suite"):
        raise ValueError("Unknown analysis profile")
    if source == "inbox" and (not authorized or profile == "demo-suite"):
        raise ValueError("Inbox analysis requires authorization and a real analysis profile")
    if wordlist and profile != "zip":
        raise ValueError("A dictionary is only accepted for the ZIP profile")
    if stage.exists() and any(stage.iterdir()):
        raise ValueError("Staging directory must be empty")
    stage.mkdir(parents=True, exist_ok=True)
    request = {"source": source, "profile": profile}
    if source == "inbox":
        original = inbox_file(repo / "challenges/inbox", sample, MAX_SAMPLE)
        suffix = original.suffix.lower()
        staged_name = "sample" + (suffix if re.fullmatch(r"\.[a-z0-9]{1,12}", suffix) else ".bin")
        shutil.copyfile(original, stage / staged_name)
        request.update({
            "sample": staged_name, "inbox_name": sample,
            "bytes": original.stat().st_size,
            "sha256": hashlib.sha256(original.read_bytes()).hexdigest(),
        })
        if wordlist:
            dictionary = inbox_file(repo / "challenges/inbox", wordlist, MAX_WORDLIST)
            shutil.copyfile(dictionary, stage / "words.txt")
            request["wordlist"] = "words.txt"
    (stage / "request.json").write_text(json.dumps(request, indent=2) + "\n")
    return request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--sample", default="")
    parser.add_argument("--profile", required=True)
    parser.add_argument("--wordlist", default="")
    parser.add_argument("--authorized", choices=("true", "false"), default="false")
    args = parser.parse_args()
    prepare(args.repo, args.stage, args.source, args.sample, args.profile,
            args.wordlist, args.authorized == "true")
    print("Request validated and staged; no sample contents printed.")


if __name__ == "__main__":
    main()
