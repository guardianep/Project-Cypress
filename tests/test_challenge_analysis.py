import json
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import analyze_challenge as analysis
from scripts.prepare_challenge_analysis import inbox_file, prepare
from scripts import gpg_profile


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

    def test_gpg_limits_are_explicit_and_bounded(self):
        for invalid in ("0", "10001", "-1", "1.5", "true", "$(id)"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                prepare(self.repo, self.stage, "demo", "", "gpg", gpg_attempts=invalid)

    def test_gpg_key_is_staged_only_when_selected(self):
        (self.inbox / "ctf-key.asc").write_text("CTF fixture key only")
        request = prepare(self.repo, self.stage, "inbox", "checker.bin", "gpg",
                          authorized=True, key_file="ctf-key.asc", gpg_attempts="50")
        self.assertEqual(request["gpg_attempts"], 50)
        self.assertEqual((self.stage / "keyfile.asc").read_text(), "CTF fixture key only")
        self.assertEqual(len(request["key_sha256"]), 64)

    def test_key_rejected_for_non_gpg_profile(self):
        with self.assertRaises(ValueError):
            prepare(self.repo, self.stage, "demo", "", "elf", key_file="key.asc")

    def test_attempt_limit_rejected_for_non_gpg_profile(self):
        with self.assertRaises(ValueError):
            prepare(self.repo, self.stage, "demo", "", "stego", gpg_attempts=10)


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

    def test_gpg_does_not_export_strings_or_hex_of_private_material(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sample = root / "key-carrier.asc"
            sample.write_bytes(b"PGP fixture")
            unresolved = {"status": "needs_key", "integrity_verified": False}
            with patch.object(analysis, "execute", return_value={"status": "ok", "output": ""}) as run:
                with patch.object(gpg_profile, "analyze_gpg", return_value=(unresolved, [])):
                    result = analysis.analyze(sample, "gpg", root / "out")
            self.assertEqual([c.args[0][0] for c in run.call_args_list], ["file"])
            self.assertEqual(result["status"], "completed_with_unresolved_gpg")
            self.assertEqual(result["recovered"], [])


class GpgContracts(unittest.TestCase):
    def test_limit_one_never_opens_dictionary(self):
        self.assertEqual(list(gpg_profile.candidates("", Path("/nonexistent"), 1)),
                         [(b"", "empty")])

    def test_known_secret_is_not_dictionary_result(self):
        self.assertEqual(list(gpg_profile.candidates("known-fixture", None, 1)),
                         [(b"known-fixture", "provided-secret")])

    def test_dictionary_is_deduplicated_and_cap_includes_first_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            wordlist = Path(temporary) / "words.txt"
            wordlist.write_bytes(b"\nalpha\nalpha\nbeta\ngamma\n")
            self.assertEqual(list(gpg_profile.candidates("", wordlist, 3)),
                             [(b"", "empty"), (b"alpha", "dictionary"), (b"beta", "dictionary")])

    def test_candidate_limits_reject_unbounded_values(self):
        for limit in (0, 10001, "100", -1):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                list(gpg_profile.candidates("", None, limit))

    def test_multiline_secret_is_rejected(self):
        with self.assertRaises(ValueError):
            list(gpg_profile.candidates("a\nb", None, 1))

    def test_missing_dictionary_does_not_count_as_no_match(self):
        with self.assertRaises(ValueError):
            list(gpg_profile.candidates("", Path("/nonexistent"), 2))

    def test_verified_decryption_requires_integrity_and_exit_zero(self):
        output = "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n"
        self.assertTrue(gpg_profile.verified_status({"status": "ok", "exit": 0, "output": output}))
        self.assertFalse(gpg_profile.verified_status({"status": "ok", "exit": 2, "output": output}))
        self.assertFalse(gpg_profile.verified_status({"status": "ok", "exit": 0, "output": "[GNUPG:] DECRYPTION_OKAY\n"}))

    def test_bad_mdc_is_never_verified(self):
        self.assertFalse(gpg_profile.verified_status({
            "status": "ok", "exit": 0,
            "output": "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n[GNUPG:] BADMDC\n",
        }))

    def test_aead_status_can_establish_integrity(self):
        self.assertTrue(gpg_profile.verified_status({
            "status": "ok", "exit": 0,
            "output": "[GNUPG:] DECRYPTION_INFO 0 9 2\n[GNUPG:] DECRYPTION_OKAY\n",
        }))

    def test_discovery_reads_appended_zip_and_key_without_extracting_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            carrier = root / "carrier.jpg"
            with zipfile.ZipFile(carrier, "w") as archive:
                archive.writestr("nested/flag.txt.gpg", b"encrypted-fixture")
            data = carrier.read_bytes()
            key = gpg_profile.KEY_BEGIN + b"\nfixture\n" + gpg_profile.KEY_END + b"\n"
            carrier.write_bytes(b"\xff\xd8\xff" + key + data)
            found, message, sources = gpg_profile.discover_material(carrier)
            self.assertEqual(found, key)
            self.assertEqual(message, b"encrypted-fixture")
            self.assertEqual(len(sources), 2)
            self.assertFalse((root / "nested").exists())

    def test_discovery_rejects_archive_traversal_and_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, mode in (("../flag.gpg", 0), ("link.gpg", 0o120777)):
                sample = root / "bundle.zip"
                with zipfile.ZipFile(sample, "w") as archive:
                    item = zipfile.ZipInfo(name)
                    item.external_attr = mode << 16
                    archive.writestr(item, "fixture")
                with self.assertRaises(ValueError):
                    gpg_profile.discover_material(sample)

    def test_discovery_rejects_ambiguous_messages(self):
        with tempfile.TemporaryDirectory() as temporary:
            sample = Path(temporary) / "bundle.zip"
            with zipfile.ZipFile(sample, "w") as archive:
                archive.writestr("a.gpg", b"one")
                archive.writestr("b.gpg", b"two")
            with self.assertRaises(ValueError):
                gpg_profile.discover_material(sample)

    def test_missing_key_is_explicit_and_exports_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sample = root / "message.gpg"
            sample.write_bytes(b"ciphertext")
            with patch.object(analysis, "execute") as execute:
                result, exported = gpg_profile.analyze_gpg(sample, root, execute)
            self.assertEqual(result["status"], "needs_key")
            self.assertEqual(exported, [])
            execute.assert_not_called()

    def test_time_budget_stops_before_next_decryption(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(gpg_profile, "discover_material", return_value=(b"key", b"encrypted", [])):
                with patch.object(gpg_profile.time, "monotonic", side_effect=[0, 181, 182]):
                    with patch.object(analysis, "execute", return_value={"status": "ok", "exit": 0}) as run:
                        result, exported = gpg_profile.analyze_gpg(root / "sample", root, run)
            self.assertEqual(result["stop_reason"], "time_limit")
            self.assertEqual(result["attempts"], 0)
            self.assertEqual(exported, [])
            self.assertFalse(any("--decrypt" in c.args[0] for c in run.call_args_list))

    def test_success_needs_fresh_decryption_and_never_reports_supplied_secret(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            events = []

            def execute(args, cwd, **kwargs):
                if "--decrypt" in args:
                    events.append("decrypt")
                    Path(args[args.index("--output") + 1]).write_bytes(b"verified plaintext")
                    self.assertTrue(kwargs["separate_stderr"])
                    self.assertEqual(kwargs["stdin_bytes"], b"fixture-sensitive-pass\n")
                    return {"status": "ok", "exit": 0,
                            "output": "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n"}
                events.append("kill" if args[0] == "gpgconf" else "import")
                return {"status": "ok", "exit": 0}

            with patch.object(gpg_profile, "discover_material", return_value=(b"private-key-body", b"encrypted", [])):
                result, exported = gpg_profile.analyze_gpg(root / "sample", root, execute,
                                                          password="fixture-sensitive-pass")
            self.assertEqual(events, ["import", "decrypt", "kill", "decrypt", "kill"])
            self.assertTrue(result["fresh_session_verified"])
            self.assertEqual(len(exported), 1)
            self.assertNotIn("fixture-sensitive-pass", json.dumps(result))
            self.assertNotIn("private-key-body", json.dumps(result))

    def test_failed_fresh_verification_exports_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = 0

            def execute(args, cwd, **kwargs):
                nonlocal calls
                if "--decrypt" in args:
                    calls += 1
                    Path(args[args.index("--output") + 1]).write_bytes(b"unverified")
                    return {"status": "ok" if calls == 1 else "tool_error",
                            "exit": 0 if calls == 1 else 2,
                            "output": "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n"}
                return {"status": "ok", "exit": 0}

            with patch.object(gpg_profile, "discover_material", return_value=(b"key", b"encrypted", [])):
                result, exported = gpg_profile.analyze_gpg(root / "sample", root, execute)
            self.assertFalse(result["fresh_session_verified"])
            self.assertEqual(exported, [])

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
