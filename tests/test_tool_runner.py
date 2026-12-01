"""Contract tests, not evidence that external binaries work."""
import subprocess
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from runner import tools


class RunnerContracts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.directory = patch.object(tools, "CHALLENGES_DIR", self.root)
        self.directory.start()
        self.addCleanup(self.directory.stop)
        (self.root / "note.txt").write_text("CTF{fixture_only}", encoding="utf-8")

    def test_text_and_flags(self):
        self.assertEqual(tools.list_files(), "note.txt")
        self.assertEqual(tools.read_file("note.txt"), "CTF{fixture_only}")
        self.assertEqual(tools.find_flags(tools.read_file("note.txt")), ["CTF{fixture_only}"])

    def test_binary_read(self):
        (self.root / "binary.bin").write_bytes(b"\xff\xfe\x00\x01")
        self.assertIn("ff fe 00 01", tools.read_file("binary.bin"))

    def test_bounded_read(self):
        (self.root / "large.txt").write_text("x" * (tools.MAX_OUTPUT + 100))
        self.assertEqual(len(tools.read_file("large.txt")), tools.MAX_OUTPUT)

    def test_parent_traversal_is_rejected(self):
        with self.assertRaises(ValueError):
            tools.read_file("../outside.txt")

    def test_absolute_escape_is_rejected(self):
        with self.assertRaises(ValueError):
            tools._safe_path(str(self.root.parent / "outside.txt"))

    def test_symlink_escape_is_rejected(self):
        with tempfile.TemporaryDirectory() as outside:
            (self.root / "escape").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                tools._safe_path("escape/secret.txt")

    def test_command_allowlist(self):
        self.assertIn("command not allowed", tools.run_tool("sh", "note.txt"))

    def test_native_linux_routing(self):
        with patch.object(tools, "IS_WINDOWS", False), patch.object(tools, "_run", return_value="ok") as run:
            tools.run_tool("strings", "note.txt")
            self.assertEqual(run.call_args.args[0], ["strings", str(self.root / "note.txt")])

    def test_windows_wsl_routing(self):
        with patch.object(tools, "IS_WINDOWS", True):
            self.assertEqual(tools._linux_args("file", "/mnt/d/a.bin"),
                             ["wsl", "-d", "kali-linux", "--", "file", "/mnt/d/a.bin"])
            self.assertEqual(tools._to_wsl_path(PureWindowsPath("D:/CTF files/test.bin")),
                             "/mnt/d/CTF files/test.bin")

    def test_steghide_has_noninteractive_subcommand(self):
        with patch.object(tools, "IS_WINDOWS", False), patch.object(tools, "_run", return_value="ok") as run:
            tools.run_tool("steghide", "note.txt")
            self.assertEqual(run.call_args.args[0], [
                "steghide", "info", str(self.root / "note.txt"), "-p", "",
            ])

    def test_steghide_does_not_overwrite(self):
        (self.root / "note_extracted.bin").write_bytes(b"original")
        self.assertIn("refusing to overwrite", tools.extract_steghide("note.txt", "test"))
        self.assertEqual((self.root / "note_extracted.bin").read_bytes(), b"original")

    def test_output_symlink_escape_is_rejected(self):
        with tempfile.TemporaryDirectory() as outside:
            (self.root / "note_src").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                tools.decompile_java("note.txt")

    def test_wordlist_escape_is_rejected(self):
        with self.assertRaises(ValueError):
            tools.crack_zip("note.txt", "../outside.txt")

    def test_custom_wordlist_uses_short_relative_path(self):
        (self.root / "words.txt").write_text("fixture\n")
        with patch.object(tools, "IS_WINDOWS", False), patch.object(tools, "_run", return_value="ok") as run:
            tools.crack_zip("note.txt", "words.txt")
            self.assertEqual(run.call_args.args[0][4], "words.txt")

    def test_long_wordlist_path_is_explicit(self):
        self.assertIn("path is too long", tools.crack_zip("note.txt", "a" * 45 + ".txt"))

    def test_nonzero_exit_is_explicit(self):
        result = subprocess.CompletedProcess([], 7, b"", b"fixture error")
        with patch.object(subprocess, "run", return_value=result):
            output = tools._run(["fixture"], "fixture")
        self.assertIn("failed (exit 7)", output)
        self.assertIn("fixture error", output)

    def test_timeout_is_explicit(self):
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("fixture", 2)):
            self.assertIn("timed out after 2s", tools._run(["fixture"], "fixture", timeout=2))

    def test_missing_binary_is_explicit(self):
        with patch.object(subprocess, "run", side_effect=FileNotFoundError):
            self.assertIn("not installed", tools._run(["fixture"], "fixture"))

    def test_no_shell_and_closed_stdin(self):
        result = subprocess.CompletedProcess([], 0, b"ok", b"")
        with patch.object(subprocess, "run", return_value=result) as run:
            self.assertEqual(tools._run(["fixture", ";echo BAD"], "fixture"), "ok")
        self.assertIs(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertNotIn("shell", run.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
