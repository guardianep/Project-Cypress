#!/usr/bin/env python3
"""Real, offline capability tests. Generate fixtures; never run challenge binaries."""
import ast
import hashlib
import io
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from runner import tools  # noqa: E402

OUTPUT = ROOT / "tool-validation"
REQUIRED = [
    "file", "strings", "exiftool", "binwalk", "steghide", "zsteg",
    "foremost", "pngcheck", "xxd", "fcrackzip", "unzip", "jadx",
    "objdump", "readelf",
]
PASSWORD = "fixture-pass-527"  # Public synthetic fixture, not a credential.
STEGO_PAYLOAD = b"CTF{steghide_roundtrip_verified}\n"
LSB_PAYLOAD = b"CTF{png_lsb_verified}"
ZIP_PAYLOAD = b"CTF{zip_roundtrip_verified}\n"
JAVA_INPUT = "cloud7"


def png_chunk(kind, data):
    return (struct.pack(">I", len(data)) + kind + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))


def make_png():
    """True-colour PNG with a metadata marker and known red-channel LSB payload."""
    width = height = 128
    pixels = bytearray(random.Random(527).randbytes(width * height * 3))
    bits = [int(bit) for byte in LSB_PAYLOAD + b"\0" for bit in f"{byte:08b}"]
    for index in range(width * height):
        pixels[index * 3] = (pixels[index * 3] & 0xFE) | (bits[index] if index < len(bits) else 0)
    rows = b"".join(b"\0" + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))
    return (b"\x89PNG\r\n\x1a\n"
            + png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + png_chunk(b"tEXt", b"Comment\0CTF{metadata_verified}")
            + png_chunk(b"IDAT", zlib.compress(rows))
            + png_chunk(b"IEND", b""))


def make_bmp():
    width = height = 256
    pixels = random.Random(735).randbytes(width * height * 3)
    return (b"BM" + struct.pack("<IHHI", 54 + len(pixels), 0, 0, 54)
            + struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0,
                          len(pixels), 2835, 2835, 0, 0) + pixels)


class Capabilities(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ctf-tool-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.outputs = []
        self.fixture_hashes = []
        # Only the data directory changes; tool subprocesses are real, not mocked.
        directory = patch.object(tools, "CHALLENGES_DIR", self.root)
        directory.start()
        self.addCleanup(directory.stop)
        (self.root / "message.txt").write_bytes(b"CTF{strings_verified}\n")
        (self.root / "secret.txt").write_bytes(STEGO_PAYLOAD)
        (self.root / "image.png").write_bytes(make_png())
        (self.root / "cover.bmp").write_bytes(make_bmp())

    def tearDown(self):
        for path in sorted(self.root.rglob("*")):
            if path.is_file():
                self.fixture_hashes.append({
                    "path": path.relative_to(self.root).as_posix(),
                    "bytes": path.stat().st_size,
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                })

    def command(self, *args, timeout=90):
        completed = subprocess.run(
            list(args), cwd=self.root, capture_output=True, stdin=subprocess.DEVNULL,
            timeout=timeout, text=True, errors="replace",
        )
        self.outputs.append({
            "command": list(args), "exit": completed.returncode,
            "output": (completed.stdout + completed.stderr)[:12000],
        })
        self.assertEqual(completed.returncode, 0, self.outputs[-1])
        return completed.stdout

    def observe(self, label, output):
        self.outputs.append({"wrapper": label, "output": output})
        return output

    def tool(self, command, name):
        return self.observe(f"run_tool({command}, {name})", tools.run_tool(command, name))

    def assert_success(self, output):
        for error in ("failed (exit ", "not installed", "timed out after", "could not start"):
            self.assertNotIn(error, output, output)

    def embed(self, name, password):
        self.command(
            "steghide", "embed", "-cf", "cover.bmp", "-ef", "secret.txt",
            "-sf", name, "-p", password, "-f", "-q",
        )

    def encrypted_zip(self):
        (self.root / "zip-secret.txt").write_bytes(ZIP_PAYLOAD)
        self.command("zip", "-q", "-j", "-P", PASSWORD, "encrypted.zip", "zip-secret.txt")

    def build_elf(self):
        (self.root / "fixture.c").write_text(
            "int fixture_check(unsigned x) { return (x ^ 0x35u) == 0x57u; }\n"
            "int main(void) { return fixture_check(0) ? 0 : 1; }\n",
            encoding="utf-8",
        )
        self.command("gcc", "-O0", "-g", "-fno-inline", "-o", "fixture.elf", "fixture.c")
        # The resulting program is inspected, never executed.

    def test_file_identifies_png(self):
        output = self.tool("file", "image.png")
        self.assert_success(output)
        self.assertIn("PNG image data", output)
        self.assertIn("128 x 128", output)

    def test_strings_recovers_text(self):
        output = self.tool("strings", "message.txt")
        self.assert_success(output)
        self.assertIn("CTF{strings_verified}", output)

    def test_exiftool_recovers_metadata(self):
        output = self.tool("exiftool", "image.png")
        self.assert_success(output)
        self.assertIn("CTF{metadata_verified}", output)

    def test_binwalk_finds_appended_zip(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as handle:
            handle.writestr("embedded.txt", "CTF{appended_archive_verified}")
        (self.root / "appended.bin").write_bytes(make_png() + archive.getvalue())
        output = self.tool("binwalk", "appended.bin")
        self.assert_success(output)
        self.assertIn("PNG image", output)
        self.assertRegex(output.lower(), r"zip archive")

    def test_steghide_info_is_noninteractive(self):
        self.embed("open-stego.bmp", "")
        output = self.tool("steghide", "open-stego.bmp")
        self.assert_success(output)
        self.assertIn("secret.txt", output)

    def test_steghide_extracts_exact_payload(self):
        self.embed("protected.bmp", PASSWORD)
        output = self.observe("extract_steghide", tools.extract_steghide("protected.bmp", PASSWORD))
        self.assert_success(output)
        self.assertEqual((self.root / "protected_extracted.bin").read_bytes(), STEGO_PAYLOAD)
        self.assertIn("CTF{steghide_roundtrip_verified}", tools.read_file("protected_extracted.bin"))

    def test_steghide_rejects_wrong_password(self):
        self.embed("wrong-key.bmp", PASSWORD)
        output = self.observe("extract_steghide(wrong password)", tools.extract_steghide("wrong-key.bmp", "wrong"))
        self.assertIn("failed (exit ", output)
        self.assertFalse((self.root / "wrong-key_extracted.bin").exists())

    def test_zsteg_recovers_lsb_payload(self):
        output = self.tool("zsteg", "image.png")
        self.assert_success(output)
        self.assertIn(LSB_PAYLOAD.decode(), output)

    def test_foremost_carves_exact_png(self):
        original = make_png()
        (self.root / "disk-fixture.bin").write_bytes(b"\0" * 512 + original + b"\0" * 512)
        output = self.tool("foremost", "disk-fixture.bin")
        self.assert_success(output)
        recovered = list((self.root / "disk-fixture_carved").rglob("*.png"))
        self.assertTrue(recovered, output)
        self.assertTrue(any(path.read_bytes() == original for path in recovered))

    def test_pngcheck_accepts_valid_png(self):
        output = self.tool("pngcheck", "image.png")
        self.assert_success(output)
        self.assertIn("OK", output)

    def test_pngcheck_rejects_truncated_png(self):
        (self.root / "truncated.png").write_bytes(make_png()[:40])
        output = self.tool("pngcheck", "truncated.png")
        self.assertIn("failed (exit ", output)

    def test_xxd_recovers_expected_bytes(self):
        output = self.tool("xxd", "message.txt")
        self.assert_success(output)
        self.assertIn("4354 467b", output)
        hex_columns = [line.split(":", 1)[1].strip().split("  ", 1)[0]
                       for line in output.splitlines()]
        self.assertEqual(bytes.fromhex(" ".join(hex_columns)), (self.root / "message.txt").read_bytes())

    def test_fcrackzip_finds_fixture_password(self):
        self.encrypted_zip()
        (self.root / "tiny-wordlist.txt").write_text(f"wrong\n{PASSWORD}\nincorrect\n")
        output = self.observe("crack_zip(tiny fixture wordlist)", tools.crack_zip("encrypted.zip", "tiny-wordlist.txt"))
        self.assert_success(output)
        self.assertIn(PASSWORD, output)

    def test_unzip_reads_exact_payload(self):
        self.encrypted_zip()
        output = self.observe("extract_zip", tools.extract_zip("encrypted.zip", PASSWORD))
        self.assert_success(output)
        self.assertEqual(output.encode(), ZIP_PAYLOAD)

    def test_unzip_rejects_wrong_password(self):
        self.encrypted_zip()
        output = self.observe("extract_zip(wrong password)", tools.extract_zip("encrypted.zip", "wrong"))
        self.assertIn("failed (exit ", output)
        self.assertNotIn(ZIP_PAYLOAD.decode().strip(), output)

    def test_jadx_recovers_checker_logic(self):
        source = self.root / "java" / "fixture" / "Check.java"
        source.parent.mkdir(parents=True)
        encoded = ", ".join(str(ord(c) ^ 53) for c in JAVA_INPUT)
        source.write_text(
            "package fixture;\n"
            "public final class Check {\n"
            " public static boolean accepts(String input) {\n"
            "  if (input.length() != 6) return false;\n"
            f"  int[] encoded = {{{encoded}}};\n"
            "  for (int i = 0; i < encoded.length; i++) {\n"
            "   if ((input.charAt(i) ^ 53) != encoded[i]) return false;\n"
            "  }\n"
            "  return true;\n"
            " }\n"
            "}\n", encoding="utf-8",
        )
        self.command("javac", "--release", "8", "-d", "classes", str(source))
        self.command("jar", "--create", "--file", "checker.jar", "-C", "classes", ".")
        # Remove original source/classes to ensure assertions use the decompiled JAR.
        shutil.rmtree(source.parents[1])
        shutil.rmtree(self.root / "classes")
        output = self.observe("decompile_java", tools.decompile_java("checker.jar"))
        self.assert_success(output)
        recovered = list((self.root / "checker_src").rglob("Check.java"))
        self.assertEqual(len(recovered), 1, output)
        text = self.observe("recovered Java source", recovered[0].read_text())
        self.assertIn("accepts(", text)
        self.assertIn("charAt(", text)
        key_match = re.search(r"\^\s*(0[xX][0-9a-fA-F]+|\d+|'(?:\\.|[^'\\])')", text)
        self.assertIsNotNone(key_match, text)
        literal = key_match.group(1)
        key = ord(ast.literal_eval(literal)) if literal.startswith("'") else int(literal, 0)
        self.assertEqual(key, 53)
        array = re.search(r"\{(\s*\d+(?:\s*,\s*\d+){5}\s*)\}", text)
        self.assertIsNotNone(array, text)
        reconstructed = "".join(chr(int(n.strip()) ^ key) for n in array.group(1).split(","))
        self.assertEqual(reconstructed, JAVA_INPUT)
        self.observe("input reconstructed from decompiled checker", reconstructed)

    def test_objdump_disassembles_elf(self):
        self.build_elf()
        output = self.tool("objdump", "fixture.elf")
        self.assert_success(output)
        self.assertIn("<fixture_check>", output)
        self.assertIn("Disassembly of section", output)

    def test_readelf_recovers_elf_symbols(self):
        self.build_elf()
        output = self.tool("readelf", "fixture.elf")
        self.assert_success(output)
        self.assertIn("ELF64", output)
        self.assertIn("fixture_check", output)

    def test_file_helpers_read_and_identify_candidate_flag(self):
        listing = self.observe("list_files", tools.list_files())
        self.assertIn("message.txt", listing)
        text = self.observe("read_file", tools.read_file("message.txt"))
        self.assertEqual(tools.find_flags(text), ["CTF{strings_verified}"])


class EvidenceResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records = []

    def startTest(self, test):
        self.started = time.monotonic()
        super().startTest(test)

    def record(self, test, status, error=None):
        self.records.append({
            "test": test._testMethodName, "status": status,
            "seconds": round(time.monotonic() - self.started, 3),
            "observations": getattr(test, "outputs", []),
            "fixture_hashes": getattr(test, "fixture_hashes", []),
            **({"error": error} if error else {}),
        })

    def addSuccess(self, test):
        self.record(test, "pass")
        super().addSuccess(test)

    def addFailure(self, test, err):
        self.record(test, "fail", self._exc_info_to_string(err, test))
        super().addFailure(test, err)

    def addError(self, test, err):
        self.record(test, "error", self._exc_info_to_string(err, test))
        super().addError(test, err)


def main():
    OUTPUT.mkdir(exist_ok=True)
    inventory = {}
    for name in REQUIRED + ["gcc", "javac", "jar", "zip"]:
        resolved = shutil.which(name)
        inventory[name] = {
            "path": resolved,
            "sha256": hashlib.sha256(Path(resolved).read_bytes()).hexdigest() if resolved else None,
        }
    (OUTPUT / "inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Capabilities)
    result = unittest.TextTestRunner(verbosity=2, resultclass=EvidenceResult).run(suite)
    summary = {
        "scope": "Generated fixtures only. No unknown code executed. No live network targets.",
        "backend": "native-linux" if not tools.IS_WINDOWS else "windows-wsl",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "commit": os.environ.get("GITHUB_SHA"),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "required_external_tools": len(REQUIRED),
        "tests_run": result.testsRun,
        "passing": sum(item["status"] == "pass" for item in result.records),
        "failures": len(result.failures), "errors": len(result.errors),
        "successful": result.wasSuccessful(),
        "tests": result.records,
    }
    (OUTPUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    lines = [
        "# CTF tool capability self-test",
        "",
        f"Result: {summary['passing']}/{summary['tests_run']} fixture tests passed.",
        f"Backend: {summary['backend']}. External tools covered: {len(REQUIRED)}.",
        "",
        "This proves fixture-level tool integration, not autonomous challenge solving, "
        "arbitrary-format support, Windows WSL readiness, or memory safety of unknown inputs.",
        "",
        "| Test | Result |",
        "| --- | --- |",
        *[f"| `{item['test']}` | {item['status']} |" for item in result.records],
        "",
        "Read summary.json for commands, output excerpts, failures, and fixture hashes.",
    ]
    (OUTPUT / "summary.md").write_text("\n".join(lines) + "\n")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
