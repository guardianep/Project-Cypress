#!/usr/bin/env python3
"""Fixed-profile, static file analysis. Run in the constrained analysis container."""
import argparse
import hashlib
import json
import os
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

PROFILES = ("triage", "stego", "java", "elf", "zip", "carve", "gpg")
TOOLS = {
    "file", "strings", "exiftool", "binwalk", "xxd", "pngcheck", "zsteg",
    "steghide", "jadx", "objdump", "readelf", "unzip", "fcrackzip", "foremost",
    "gpg", "gpgconf",
}
FIXTURE_BUILDERS = {"gcc", "javac", "jar", "zip"}
MAX_CAPTURE = 8 * 1024 * 1024
MAX_PREVIEW = 24000
MAX_EXPORT = 16 * 1024 * 1024
MAX_EXPORT_FILES = 100
MAX_SAMPLE = 25 * 1024 * 1024
FIXTURE_PASSWORD = "fixture-pass-527"


def redact(value, password):
    return value.replace(password, "[REDACTED]") if password else value


def child_limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_CAPTURE, MAX_CAPTURE))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def execute(args, cwd, password="", timeout=120, fixture=False, capture_to=None,
            stdin_bytes=None, separate_stderr=False):
    if not args or args[0] not in (TOOLS | FIXTURE_BUILDERS if fixture else TOOLS):
        raise ValueError("Command is not in the fixed analysis allowlist")
    start = time.monotonic()
    result = {
        "tool": args[0], "arguments": [redact(str(a), password) for a in args[1:]],
    }
    with (tempfile.TemporaryFile(dir=cwd) as capture,
          tempfile.TemporaryFile(dir=cwd) as errors,
          tempfile.TemporaryFile(dir=cwd) as input_file):
        if stdin_bytes is not None:
            input_file.write(stdin_bytes)
            input_file.seek(0)
        try:
            process = subprocess.Popen(
                [str(a) for a in args], cwd=cwd,
                stdin=input_file if stdin_bytes is not None else subprocess.DEVNULL,
                stdout=capture, stderr=errors if (capture_to or separate_stderr) else subprocess.STDOUT,
                start_new_session=True, preexec_fn=child_limits,
            )
        except OSError as exc:
            return {**result, "status": "unavailable", "output": str(exc), "seconds": 0}
        try:
            process.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            # Also stop descendants if a parser exits before its child does.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        errors.seek(0)
        diagnostics = errors.read(MAX_PREVIEW) if (capture_to or separate_stderr) else b""
        size = capture.tell()
        capture.seek(0)
        preview = capture.read(MAX_PREVIEW)
        if capture_to and not timed_out and process.returncode == 0:
            capture.seek(0)
            with capture_to.open("wb") as destination:
                shutil.copyfileobj(capture, destination)
    output = preview.decode("utf-8", errors="replace")
    if diagnostics and not separate_stderr:
        output += "\n" + diagnostics[:MAX_PREVIEW].decode("utf-8", errors="replace")
    return {
        **result, "status": "timeout" if timed_out else ("ok" if process.returncode == 0 else "tool_error"),
        "exit": process.returncode, "seconds": round(time.monotonic() - start, 3),
        "output": redact(output, password), "captured_bytes": size,
        "preview_truncated": size > MAX_PREVIEW,
        **({"stderr_preview": redact(diagnostics.decode("utf-8", errors="replace"), password)}
           if separate_stderr else {}),
    }


def detect_kind(sample):
    with sample.open("rb") as handle:
        header = handle.read(16)
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith(b"BM"):
        return "bmp"
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if header.startswith(b"\x7fELF"):
        return "elf"
    if header.startswith(b"PK"):
        return "zip-container"
    if header.startswith(b".snd") or (header.startswith(b"RIFF") and header[8:12] == b"WAVE"):
        return "audio"
    return "other"


def unwrap_single_file(bundle, work, password=""):
    """Read one bounded archive member into a fixed name; never extract paths."""
    with zipfile.ZipFile(bundle) as archive:
        infos = archive.infolist()
        members = [item for item in infos if not item.is_dir()]
        if len(infos) > 128 or len(members) != 1:
            raise ValueError("Bundled stego/ELF input must contain exactly one regular file")
        item = members[0]
        name = PurePosixPath(item.filename)
        mode = stat.S_IFMT(item.external_attr >> 16)
        if (name.is_absolute() or ".." in name.parts or "\\" in item.filename
                or mode not in (0, stat.S_IFREG)):
            raise ValueError("Unsafe ZIP member path or non-regular file")
        if not 0 < item.file_size <= MAX_SAMPLE:
            raise ValueError("Unwrapped sample exceeds the 25 MiB limit or is empty")
        suffix = name.suffix.lower()
        if not re.fullmatch(r"\.[a-z0-9]{1,12}", suffix):
            suffix = ".bin"
        target = work / ("member" + suffix)
        count = 0
        with archive.open(item, pwd=password.encode() if password else None) as source:
            with target.open("xb") as destination:
                while True:
                    chunk = source.read(min(65536, MAX_SAMPLE + 1 - count))
                    if not chunk:
                        break
                    count += len(chunk)
                    if count > MAX_SAMPLE:
                        raise ValueError("Decompression exceeded the unwrapped sample limit")
                    destination.write(chunk)
        return target, {
            "member": redact(item.filename, password),
            "member_bytes": count,
            "member_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        }


def export_files(work, paths, output, password):
    recovered = output / "recovered"
    manifest = []
    total = 0
    for path in paths:
        if len(manifest) >= MAX_EXPORT_FILES:
            break
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(work):
            continue
        size = path.stat().st_size
        if size > MAX_EXPORT - total:
            continue
        recovered.mkdir(exist_ok=True)
        # Plain .bin names cannot recreate an untrusted archive path.
        target = recovered / f"item-{len(manifest) + 1:04d}.bin"
        shutil.copyfile(path, target)
        manifest.append({
            "original_path": redact(path.relative_to(work).as_posix(), password),
            "artifact_path": target.relative_to(output).as_posix(),
            "bytes": size, "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        })
        total += size
    return manifest


def analyze(sample, profile, output, password="", wordlist=None, key_file=None, gpg_attempts=1):
    if profile not in PROFILES:
        raise ValueError("Unknown fixed profile")
    if sample.is_symlink() or not sample.is_file() or not 0 < sample.stat().st_size <= MAX_SAMPLE:
        raise ValueError("Sample must be a regular, nonempty file no larger than 25 MiB")
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="analysis-") as temporary:
        work = Path(temporary).resolve()
        target = work / ("sample" + sample.suffix.lower())
        shutil.copyfile(sample, target)
        original_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        original_bytes = target.stat().st_size
        bundle = None
        if profile in ("stego", "elf") and detect_kind(target) == "zip-container":
            target, bundle = unwrap_single_file(target, work, password)
        kind = detect_kind(target)
        results = []
        generated = []
        gpg_result = None

        def run(*args, timeout=120, capture_to=None):
            item = execute(list(args), work, password, timeout, capture_to=capture_to)
            results.append(item)
            return item

        run("file", str(target))
        if profile != "gpg":
            # A GPG carrier may include an unprotected private key; never copy
            # its strings/hex contents into a general triage artifact.
            for tool in ("strings", "binwalk"):
                run(tool, str(target))
            if kind in ("png", "bmp", "jpeg", "audio", "zip-container"):
                run("exiftool", str(target))
            else:
                results.append({"tool": "exiftool", "status": "skipped",
                                "reason": "No supported metadata container identified."})
            run("xxd", "-l", "4096", str(target))
        if profile == "stego":
            if kind == "png":
                run("pngcheck", str(target))
            if kind in ("png", "bmp"):
                run("zsteg", str(target))
            if kind in ("bmp", "jpeg", "audio"):
                run("steghide", "info", str(target), "-p", password)
                payload = work / "steghide-payload.bin"
                # One empty-passphrase attempt is useful for passwordless CTFs;
                # this is not a password search.
                result = run("steghide", "extract", "-sf", str(target), "-xf", str(payload), "-p", password)
                if result["status"] == "ok":
                    generated.append(payload)
        elif profile == "java":
            if kind != "zip-container" or target.suffix not in (".jar", ".apk"):
                raise ValueError("Java profile requires a JAR/APK ZIP container")
            destination = work / "decompiled"
            run("jadx", "--threads-count", "2", "-d", str(destination), str(target), timeout=180)
            generated.extend(sorted(destination.rglob("*.java"))[:MAX_EXPORT_FILES])
        elif profile == "elf":
            if kind != "elf":
                raise ValueError("ELF profile requires an ELF header")
            run("readelf", "-h", "-S", "-s", str(target))
            run("objdump", "-d", str(target))
        elif profile == "zip":
            if kind != "zip-container":
                raise ValueError("ZIP profile requires a ZIP container")
            run("unzip", "-l", str(target))
            if wordlist:
                if wordlist.is_symlink() or not wordlist.is_file() or wordlist.stat().st_size > 1024 * 1024:
                    raise ValueError("Dictionary must be a regular file no larger than 1 MiB")
                shutil.copyfile(wordlist, work / "words.txt")
                run("fcrackzip", "-u", "-D", "-p", "words.txt", str(target))
            payload = work / "zip-contents.bin"
            result = run("unzip", "-P", password, "-p", str(target), capture_to=payload)
            if result["status"] == "ok":
                generated.append(payload)
            if not password and not wordlist:
                results.append({"tool": "zip-recovery", "status": "skipped",
                                "reason": "Only an empty passphrase was tried; no dictionary search requested."})
        elif profile == "carve":
            destination = work / "carved"
            run("foremost", "-i", str(target), "-o", str(destination))
            generated.extend(sorted(destination.rglob("*"))[:MAX_EXPORT_FILES * 2])
        elif profile == "gpg":
            from scripts.gpg_profile import analyze_gpg
            gpg_result, decrypted = analyze_gpg(
                target, work, execute, password, wordlist, key_file, gpg_attempts,
            )
            generated.extend(decrypted)
            results.append({
                "tool": "gpg", "status": ("ok" if gpg_result["status"] == "verified"
                                        else "tool_error" if gpg_result["status"] == "import_failed"
                                        else "incomplete"),
                "outcome": gpg_result["status"],
            })
        exports = export_files(work, generated, output, password)
        errors = sum(item["status"] in ("tool_error", "timeout", "unavailable") for item in results)
        summary = {
            "profile": profile, "detected_kind": kind,
            "sample_sha256": original_hash, "sample_bytes": original_bytes,
            "analyzed_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "analyzed_bytes": target.stat().st_size, "bundle": bundle,
            "status": ("completed_with_tool_errors" if errors
                       else "completed_with_unresolved_gpg" if gpg_result and gpg_result["status"] != "verified"
                       else "completed"),
            "tool_errors": errors, "tools": results, "recovered": exports,
            "gpg": gpg_result,
            "bounds": {"preview_bytes_per_tool": MAX_PREVIEW, "export_bytes": MAX_EXPORT,
                       "export_files": MAX_EXPORT_FILES},
        }
    (output / "analysis.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def demo_sample(profile, directory):
    # This source is part of the trusted repository; no submitted code is compiled.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.validate_tools import make_bmp, make_png

    directory.mkdir()
    dictionary = None
    password = ""

    def build(*args):
        result = execute(list(args), directory, fixture=True)
        if result["status"] != "ok":
            raise RuntimeError("Trusted demo generation failed: " + result["output"])

    if profile in ("triage", "stego-png"):
        sample = directory / "demo.png"
        sample.write_bytes(make_png())
    elif profile in ("stego", "stego-empty", "stego-bundle"):
        (directory / "cover.bmp").write_bytes(make_bmp())
        (directory / "secret.txt").write_text("CTF{analysis_workflow_stego}\n")
        sample = directory / "demo.bmp"
        password = FIXTURE_PASSWORD if profile in ("stego", "stego-bundle") else ""
        build("steghide", "embed", "-cf", "cover.bmp", "-ef", "secret.txt",
              "-sf", "demo.bmp", "-p", password, "-f", "-q")
        if profile == "stego-bundle":
            sample = directory / "bundle.zip"
            with zipfile.ZipFile(sample, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.write(directory / "demo.bmp", arcname="nested/fixture.bmp")
    elif profile == "java":
        (directory / "Demo.java").write_text(
            'public final class Demo { public static String marker() { return "CTF{analysis_workflow_java}"; } }\n')
        build("javac", "--release", "8", "Demo.java")
        build("jar", "--create", "--file", "demo.jar", "Demo.class")
        sample = directory / "demo.jar"
    elif profile == "elf":
        (directory / "demo.c").write_text(
            "int fixture_check(unsigned x) { return (x ^ 53u) == 87u; }\n"
            "int main(void) { return fixture_check(0); }\n")
        build("gcc", "-O0", "-g", "-o", "demo.elf", "demo.c")
        sample = directory / "demo.elf"
    elif profile in ("zip", "zip-empty"):
        (directory / "secret.txt").write_text("CTF{analysis_workflow_zip}\n")
        if profile == "zip":
            build("zip", "-q", "-P", FIXTURE_PASSWORD, "demo.zip", "secret.txt")
            dictionary = directory / "words.txt"
            dictionary.write_text(f"wrong\n{FIXTURE_PASSWORD}\nincorrect\n")
            password = FIXTURE_PASSWORD
        else:
            build("zip", "-q", "demo.zip", "secret.txt")
        sample = directory / "demo.zip"
    elif profile == "carve":
        sample = directory / "demo.bin"
        sample.write_bytes(b"\0" * 512 + make_png() + b"\0" * 512)
    elif profile in ("gpg", "gpg-known", "gpg-wrong", "gpg-tampered", "gpg-carrier"):
        from scripts.gpg_profile import make_demo
        return make_demo(profile, directory, execute, make_png, FIXTURE_PASSWORD)
    else:
        raise ValueError("Unknown demo profile")
    return sample, password, dictionary


def check_demo(label, summary, output):
    expected = {
        "triage": "CTF{metadata_verified}", "stego-png": "CTF{png_lsb_verified}",
        "elf": "fixture_check", "zip": "PASSWORD FOUND",
    }
    text = json.dumps(summary)
    if summary["tool_errors"]:
        raise AssertionError(f"{label}: unexpected tool error")
    if label in expected and expected[label] not in text:
        raise AssertionError(f"{label}: expected marker was not recovered")
    recovered = [output / item["artifact_path"] for item in summary["recovered"]]
    if label in ("stego", "stego-empty", "stego-bundle") and not any(p.read_bytes() == b"CTF{analysis_workflow_stego}\n" for p in recovered):
        raise AssertionError("steghide workflow did not recover exact payload")
    if label == "java" and not any(b"CTF{analysis_workflow_java}" in p.read_bytes() for p in recovered):
        raise AssertionError("Java workflow did not recover its marker")
    if label in ("zip", "zip-empty") and not any(p.read_bytes() == b"CTF{analysis_workflow_zip}\n" for p in recovered):
        raise AssertionError("ZIP workflow did not recover exact payload")
    if label == "carve":
        from scripts.validate_tools import make_png
        if not any(p.read_bytes() == make_png() for p in recovered):
            raise AssertionError("Carving workflow did not recover the exact PNG")
    if label.startswith("gpg"):
        crypto = summary["gpg"]
        if label in ("gpg-wrong", "gpg-tampered"):
            if crypto["status"] == "verified" or recovered:
                raise AssertionError("GPG negative control exported unverified plaintext")
            if label == "gpg-wrong" and crypto["attempts"] != 2:
                raise AssertionError("GPG attempt cap was not enforced")
        elif (crypto["status"] != "verified" or not crypto["integrity_verified"]
              or not any(p.read_bytes() == b"CTF{gpg_workflow_verified}\n" for p in recovered)):
            raise AssertionError("GPG fixture did not produce integrity-verified plaintext")


def isolation_evidence():
    mounts = {}
    for line in Path("/proc/mounts").read_text().splitlines():
        fields = line.split()
        mounts[fields[1]] = fields[3].split(",")
    status = Path("/proc/self/status").read_text()
    evidence = {
        "uid": os.geteuid(),
        "no_new_privileges": bool(re.search(r"^NoNewPrivs:\s+1$", status, re.MULTILINE)),
        "effective_capabilities_zero": bool(re.search(r"^CapEff:\s+0+$", status, re.MULTILINE)),
        "network_interfaces": sorted(p.name for p in Path("/sys/class/net").iterdir()),
        "root_read_only": "ro" in mounts.get("/", []),
        "input_read_only": "ro" in mounts.get("/input", []),
        "temporary_files_noexec": "noexec" in mounts.get("/tmp", []),
    }
    if (evidence["uid"] == 0 or not evidence["no_new_privileges"] or not evidence["effective_capabilities_zero"]
            or evidence["network_interfaces"] != ["lo"]
            or not all(evidence[k] for k in ("root_read_only", "input_read_only", "temporary_files_noexec"))):
        raise RuntimeError("Required container isolation is not active")
    return evidence


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=Path("/input"))
    parser.add_argument("--output", type=Path, default=Path("/output"))
    args = parser.parse_args()
    request = json.loads((args.input / "request.json").read_text())
    args.output.mkdir(exist_ok=True)
    (args.output / "runtime.json").write_text(json.dumps(isolation_evidence(), indent=2) + "\n")
    reports = []
    if request.get("source") == "demo":
        profiles = [*PROFILES, "stego-png", "stego-empty", "zip-empty", "stego-bundle",
                    "gpg-known", "gpg-wrong", "gpg-tampered", "gpg-carrier"] if request["profile"] == "demo-suite" else [request["profile"]]
        with tempfile.TemporaryDirectory(prefix="trusted-demo-") as temporary:
            for profile in profiles:
                sample, password, dictionary = demo_sample(profile, Path(temporary) / profile)
                profile_name = ("stego" if profile in ("stego-png", "stego-empty", "stego-bundle")
                                else "zip" if profile == "zip-empty"
                                else "gpg" if profile.startswith("gpg") else profile)
                destination = args.output / profile
                limit = 2 if profile == "gpg-wrong" else 5 if profile in ("gpg", "gpg-carrier") else 1
                report = analyze(sample, profile_name, destination, password, dictionary, gpg_attempts=limit)
                check_demo(profile, report, destination)
                reports.append({"profile": profile, "status": report["status"],
                                "tool_errors": report["tool_errors"], "fixture_verified": True})
    elif request.get("source") == "inbox":
        name = request["sample"]
        if not re.fullmatch(r"sample\.[a-z0-9]{1,12}", name):
            raise ValueError("Invalid staged sample name")
        sample = args.input / name
        if hashlib.sha256(sample.read_bytes()).hexdigest() != request["sha256"]:
            raise ValueError("Staged sample hash mismatch")
        dictionary = args.input / "words.txt" if request.get("wordlist") == "words.txt" else None
        key_file = args.input / "keyfile.asc" if request.get("key_file") == "keyfile.asc" else None
        if key_file and hashlib.sha256(key_file.read_bytes()).hexdigest() != request["key_sha256"]:
            raise ValueError("Staged key hash mismatch")
        report = analyze(sample, request["profile"], args.output / "sample",
                         os.environ.get("CTF_SAMPLE_PASSPHRASE", ""), dictionary,
                         key_file, request.get("gpg_attempts", 1))
        reports.append({"profile": request["profile"], "status": report["status"],
                        "tool_errors": report["tool_errors"], "fixture_verified": False})
    else:
        raise ValueError("Invalid source")
    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source": request["source"], "reports": reports,
        "commit": os.environ.get("ANALYSIS_COMMIT"),
        "run_id": os.environ.get("ANALYSIS_RUN_ID"),
        "input": {k: request[k] for k in ("inbox_name", "sha256", "bytes") if k in request},
        "note": "Tool errors are reported explicitly; workflow completion is not proof of a solved challenge.",
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    lines = ["# Authorized challenge file analysis", "",
             "Static analysis only; submitted programs are never executed.", "",
             "| Profile | Status | Tool errors | Fixture verified |", "| --- | --- | --- | --- |"]
    lines += [f"| {r['profile']} | {r['status']} | {r['tool_errors']} | {r['fixture_verified']} |" for r in reports]
    lines += ["", "Download the artifact for tool output and recovered-file manifests.",
              "Tool errors, unsupported formats, and skipped password recovery do not establish success."]
    (args.output / "summary.md").write_text("\n".join(lines) + "\n")
    print("Analysis reports written. Raw sample contents are not printed to the job log.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Don't interpolate parser/sample text into the Actions log or summary.
        destination = Path("/output")
        if destination.is_dir():
            (destination / "error.json").write_text(json.dumps({
                "status": "failed", "exception": type(exc).__name__,
                "message": redact(str(exc), os.environ.get("CTF_SAMPLE_PASSPHRASE", "")),
            }, indent=2) + "\n")
            (destination / "summary.md").write_text(
                "# Challenge analysis stopped\n\n"
                "Analysis did not complete. Download the artifact and read error.json.\n")
        print("Analysis stopped: " + type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)
