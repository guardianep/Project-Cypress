import json
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import analyze_challenge as analysis
from scripts.prepare_challenge_analysis import inbox_file, prepare


class InputContracts(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repo"
        self.inbox = self.repo / "challenges/inbox"
        self.inbox.mkdir(parents=True)
        (self.inbox / "checker.bin").write_bytes(b"\x7fELFfixture")
        self.stage = self.root / "stage"

    def test_stage_only_selected_file_and_hash(self):
        (self.inbox / "other.txt").write_text("do not copy")
        request = prepare(self.repo, self.stage, "inbox", "checker.bin", "elf", authorized=True)
        self.assertEqual(set(p.name for p in self.stage.iterdir()), {"sample.bin", "request.json"})
        self.assertEqual((self.stage / "sample.bin").read_bytes(), b"\x7fELFfixture")
        self.assertEqual(len(request["sha256"]), 64)

    def test_requires_authorization(self):
        with self.assertRaises(ValueError):
            prepare(self.repo, self.stage, "inbox", "checker.bin", "elf")

    def test_rejects_arbitrary_profile(self):
        with self.assertRaises(ValueError):
            prepare(self.repo, self.stage, "inbox", "checker.bin", "sh", authorized=True)

    def test_rejects_demo_suite_for_inbox(self):
        with self.assertRaises(ValueError):
            prepare(self.repo, self.stage, "inbox", "checker.bin", "demo-suite", authorized=True)

    def test_rejects_urls_and_shell_metacharacters(self):
        for name in ("https://example.test/a", "a;id", "$(id)", "a\nb", "-options"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inbox_file(self.inbox, name, 100)

    def test_rejects_traversal_hidden_and_absolute_paths(self):
        for name in ("../secret", "nested/../../secret", ".env", "a/.git/config", "/etc/passwd"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inbox_file(self.inbox, name, 100)

    def test_rejects_symlink_input(self):
        (self.root / "outside").write_text("private")
        (self.inbox / "link").symlink_to(self.root / "outside")
        with self.assertRaises(ValueError):
            inbox_file(self.inbox, "link", 100)

    def test_rejects_oversized_sample(self):
        with self.assertRaises(ValueError):
            inbox_file(self.inbox, "checker.bin", 1)

    def test_rejects_empty_sample(self):
        (self.inbox / "empty.bin").touch()
        with self.assertRaises(ValueError):
            inbox_file(self.inbox, "empty.bin", 100)

    def test_rejects_wordlist_for_other_profiles(self):
        with self.assertRaises(ValueError):
            prepare(self.repo, self.stage, "inbox", "checker.bin", "elf", "words.txt", True)

    def test_stages_short_dictionary_name(self):
        (self.inbox / "dictionary.txt").write_text("wrong\nfixture\n")
        prepare(self.repo, self.stage, "inbox", "checker.bin", "zip", "dictionary.txt", True)
        self.assertEqual((self.stage / "words.txt").read_text(), "wrong\nfixture\n")

    def test_demo_has_no_private_sample(self):
        request = prepare(self.repo, self.stage, "demo", "", "demo-suite")
        self.assertNotIn("sample", request)
        self.assertEqual(len(list(self.stage.iterdir())), 1)


class AnalysisContracts(unittest.TestCase):
    def test_unwrap_single_file_without_using_member_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with zipfile.ZipFile(root / "bundle.zip", "w") as archive:
                archive.writestr("nested/image.jpg", b"\xff\xd8\xfffixture")
            path, info = analysis.unwrap_single_file(root / "bundle.zip", root)
            self.assertEqual(path, root / "member.jpg")
            self.assertEqual(path.read_bytes(), b"\xff\xd8\xfffixture")
            self.assertEqual(info["member"], "nested/image.jpg")
            self.assertFalse((root / "nested").exists())

    def test_unwrap_rejects_multiple_members(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with zipfile.ZipFile(root / "bundle.zip", "w") as archive:
                archive.writestr("a.jpg", b"a")
                archive.writestr("b.jpg", b"b")
            with self.assertRaises(ValueError):
                analysis.unwrap_single_file(root / "bundle.zip", root)

    def test_unwrap_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with zipfile.ZipFile(root / "bundle.zip", "w") as archive:
                archive.writestr("../escape.jpg", b"fixture")
            with self.assertRaises(ValueError):
                analysis.unwrap_single_file(root / "bundle.zip", root)

    def test_unwrap_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with zipfile.ZipFile(root / "bundle.zip", "w") as archive:
                item = zipfile.ZipInfo("link.jpg")
                item.create_system = 3
                item.external_attr = 0o120777 << 16
                archive.writestr(item, "outside")
            with self.assertRaises(ValueError):
                analysis.unwrap_single_file(root / "bundle.zip", root)

    def test_unwrap_enforces_uncompressed_size(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with zipfile.ZipFile(root / "bundle.zip", "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("large.bin", b"a" * 100)
            with patch.object(analysis, "MAX_SAMPLE", 10), self.assertRaises(ValueError):
                analysis.unwrap_single_file(root / "bundle.zip", root)

    def test_executor_rejects_shell_and_unknown_programs(self):
        with tempfile.TemporaryDirectory() as temporary:
            for command in ("sh", "bash", "python3", "curl", "./sample.elf"):
                with self.subTest(command=command), self.assertRaises(ValueError):
                    analysis.execute([command], Path(temporary))

    def test_fixture_compilers_cannot_run_in_analysis_mode(self):
        with tempfile.TemporaryDirectory() as temporary, self.assertRaises(ValueError):
            analysis.execute(["gcc", "sample.c"], Path(temporary))

    def test_missing_tool_is_not_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(analysis.subprocess, "Popen", side_effect=FileNotFoundError("fixture")):
                result = analysis.execute(["file", "sample"], Path(temporary))
        self.assertEqual(result["status"], "unavailable")

    def test_redaction(self):
        self.assertEqual(analysis.redact("key=fixture", "fixture"), "key=[REDACTED]")
        self.assertEqual(analysis.redact("plain", ""), "plain")

    def test_export_rejects_symlink_and_uses_safe_names(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / "work"
            out = root / "out"
            work.mkdir()
            out.mkdir()
            (root / "private").write_text("do not export")
            (work / "escape").symlink_to(root / "private")
            (work / "valid.java").write_text("fixture")
            manifest = analysis.export_files(work, [work / "escape", work / "valid.java"], out, "")
            self.assertEqual(len(manifest), 1)
            self.assertEqual(manifest[0]["artifact_path"], "recovered/item-0001.bin")
            self.assertEqual((out / manifest[0]["artifact_path"]).read_text(), "fixture")

    def test_invalid_profile_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as temporary, self.assertRaises(ValueError):
            analysis.analyze(Path(temporary) / "sample", "bash", Path(temporary) / "out")

    def test_passwordless_stego_uses_one_empty_passphrase(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sample = root / "sample.bmp"
            sample.write_bytes(b"BMfixture")
            with patch.object(analysis, "execute", return_value={"status": "ok", "output": ""}) as run:
                analysis.analyze(sample, "stego", root / "out")
            extracts = [c.args[0] for c in run.call_args_list
                        if c.args[0][:2] == ["steghide", "extract"]]
            self.assertEqual(len(extracts), 1)
            self.assertEqual(extracts[0][-2:], ["-p", ""])

    def test_unencrypted_zip_does_not_require_secret(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sample = root / "sample.zip"
            sample.write_bytes(b"PKfixture")
            with patch.object(analysis, "execute", return_value={"status": "ok", "output": ""}) as run:
                analysis.analyze(sample, "zip", root / "out")
            extracts = [c.args[0] for c in run.call_args_list if c.args[0][:2] == ["unzip", "-P"]]
            self.assertEqual(len(extracts), 1)
            self.assertEqual(extracts[0][2], "")

    def test_profile_commands_are_argument_lists(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sample = root / "checker.elf"
            sample.write_bytes(b"\x7fELFfixture")
            with patch.object(analysis, "execute", return_value={"status": "ok", "output": ""}) as run:
                summary = analysis.analyze(sample, "elf", root / "out", "private-key")
            self.assertEqual(summary["status"], "completed")
            commands = [c.args[0] for c in run.call_args_list]
            self.assertTrue(all(isinstance(c, list) for c in commands))
            self.assertIn("objdump", [c[0] for c in commands])
            self.assertFalse(any("checker.elf" == c[0] for c in commands))
            self.assertNotIn("private-key", json.dumps(summary))

    @unittest.skipUnless(shutil.which("file"), "file utility needed for this execution contract")
    def test_real_executor_closes_stdin_and_returns_text(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "sample.txt").write_text("fixture\n")
            result = analysis.execute(["file", str(root / "sample.txt")], root)
            self.assertEqual(result["status"], "ok")
            self.assertIn("text", result["output"].lower())


if __name__ == "__main__":
    unittest.main()
