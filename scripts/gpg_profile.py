"""Bounded, offline GPG recovery for supplied CTF files; never export private keys."""
import hashlib
import io
import re
import stat
import time
import zipfile
from pathlib import Path, PurePosixPath

MAX_INPUT = 25 * 1024 * 1024
MAX_KEY = 1024 * 1024
MAX_ATTEMPTS = 10000
SEARCH_SECONDS = 180
COMMON_WORDLIST = Path("/opt/dictionaries/common-10k.txt")
KEY_BEGIN = b"-----BEGIN PGP PRIVATE KEY BLOCK-----"
KEY_END = b"-----END PGP PRIVATE KEY BLOCK-----"
MESSAGE_BEGIN = b"-----BEGIN PGP MESSAGE-----"
MESSAGE_END = b"-----END PGP MESSAGE-----"


def armor_blocks(data, begin, end):
    position = 0
    blocks = []
    while True:
        start = data.find(begin, position)
        if start < 0:
            return blocks
        finish = data.find(end, start + len(begin))
        if finish < 0:
            raise ValueError("Truncated PGP armor")
        finish += len(end)
        blocks.append(data[start:finish] + b"\n")
        if len(blocks) > 4:
            raise ValueError("Too many PGP blocks")
        position = finish


def discover_material(sample, key_file=None):
    """Recognize direct ciphertext, two-file ZIPs, or a single nested carrier."""
    keys, messages, sources = {}, {}, []
    budget = 0

    def add(collection, data, source):
        digest = hashlib.sha256(data).hexdigest()
        collection[digest] = data
        sources.append({"source": source, "bytes": len(data), "sha256": digest})

    def visit(data, name, depth):
        nonlocal budget
        if len(data) > MAX_INPUT:
            raise ValueError("GPG carrier exceeds the input limit")
        for block in armor_blocks(data, KEY_BEGIN, KEY_END):
            if len(block) > MAX_KEY:
                raise ValueError("PGP private-key block exceeds 1 MiB")
            add(keys, block, name + ":private-key")
        message_blocks = armor_blocks(data, MESSAGE_BEGIN, MESSAGE_END)
        for block in message_blocks:
            add(messages, block, name + ":message")
        if not message_blocks and name.lower().endswith((".gpg", ".pgp")) and KEY_BEGIN not in data:
            add(messages, data, name)
        if not zipfile.is_zipfile(io.BytesIO(data)):
            return
        if depth >= 2:
            raise ValueError("GPG bundle nesting exceeds two archive levels")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > 32:
                raise ValueError("GPG bundle has too many entries")
            for item in infos:
                if item.is_dir():
                    continue
                path = PurePosixPath(item.filename)
                mode = stat.S_IFMT(item.external_attr >> 16)
                if (path.is_absolute() or ".." in path.parts or "\\" in item.filename
                        or mode not in (0, stat.S_IFREG)):
                    raise ValueError("Unsafe GPG bundle member")
                budget += item.file_size
                if not 0 < item.file_size <= MAX_INPUT or budget > MAX_INPUT:
                    raise ValueError("GPG decompression budget exceeded")
                if item.flag_bits & 1:
                    raise ValueError("Unwrap encrypted ZIPs with the ZIP profile first")
                with archive.open(item) as member:
                    recovered = member.read(MAX_INPUT + 1)
                if len(recovered) > MAX_INPUT:
                    raise ValueError("GPG decompression output exceeded its limit")
                visit(recovered, name + "::" + item.filename, depth + 1)

    visit(sample.read_bytes(), sample.name, 0)
    if key_file:
        if (key_file.is_symlink() or not key_file.is_file()
                or not 0 < key_file.stat().st_size <= MAX_KEY):
            raise ValueError("Separate GPG key must be a regular file no larger than 1 MiB")
        add(keys, key_file.read_bytes(), "separate-key")
    if len(keys) > 1 or len(messages) > 1:
        raise ValueError("Ambiguous GPG bundle; supply one key and one encrypted message")
    return next(iter(keys.values()), None), next(iter(messages.values()), None), sources


def verified_status(result):
    """Require a real success exit plus authenticated decryption, not text alone."""
    if result.get("status") != "ok" or result.get("exit") != 0:
        return False
    output = result.get("output", "")
    tokens = set(re.findall(r"^\[GNUPG:\] ([A-Z_]+)", output, re.MULTILINE))
    if "DECRYPTION_OKAY" not in tokens or tokens & {"BADMDC", "DECRYPTION_FAILED"}:
        return False
    info = re.search(r"^\[GNUPG:\] DECRYPTION_INFO (\d+) (\d+) (\d+)$", output, re.MULTILINE)
    aead = bool(info and int(info.group(3)) != 0)
    return "GOODMDC" in tokens or aead


def candidates(password, wordlist, limit):
    if not isinstance(limit, int) or not 1 <= limit <= MAX_ATTEMPTS:
        raise ValueError("GPG attempt limit must be between 1 and 10000")
    provided = password.encode("utf-8")
    if len(provided) > 1024 or b"\n" in provided or b"\r" in provided or b"\0" in provided:
        raise ValueError("GPG passphrase must be one line of at most 1024 bytes")
    yield provided, "provided-secret" if provided else "empty"
    if limit == 1:
        return
    dictionary = wordlist or COMMON_WORDLIST
    if (dictionary.is_symlink() or not dictionary.is_file()
            or not 0 < dictionary.stat().st_size <= MAX_KEY):
        raise ValueError("GPG dictionary must be a regular file no larger than 1 MiB")
    seen = {provided}
    count = 1
    with dictionary.open("rb") as handle:
        for raw in handle:
            value = raw.rstrip(b"\r\n")
            if not value or value in seen or len(value) > 1024 or b"\0" in value or b"\r" in value:
                continue
            seen.add(value)
            yield value, "dictionary"
            count += 1
            if count >= limit:
                return


def analyze_gpg(sample, work, execute, password="", wordlist=None, key_file=None, attempts=1):
    # Validate limits even if discovery fails; malformed dispatch values never
    # silently disable the cap.
    if not isinstance(attempts, int) or not 1 <= attempts <= MAX_ATTEMPTS:
        raise ValueError("Invalid GPG attempt cap")
    key, encrypted, sources = discover_material(sample, key_file)
    report = {
        "status": "not_recovered", "attempt_limit": attempts, "attempts": 0,
        "search_seconds_limit": SEARCH_SECONDS, "integrity_verified": False,
        "fresh_session_verified": False, "material": sources,
        "dictionary": ("custom" if wordlist else "pinned-common-10k") if attempts > 1 else None,
    }
    if not key or not encrypted:
        report["status"] = "needs_key" if not key else "needs_ciphertext"
        return report, []
    home = work / "gpg-home"
    home.mkdir(mode=0o700)
    (home / "gpg-agent.conf").write_text("default-cache-ttl 0\nmax-cache-ttl 0\n")
    private = work / "gpg-key.asc"
    private.write_bytes(key)
    message = work / "message.gpg"
    message.write_bytes(encrypted)
    plain = work / "gpg-plaintext.bin"
    fresh = work / "gpg-verified.bin"
    base = ["gpg", "--no-options", "--homedir", str(home), "--batch", "--no-tty",
            "--disable-dirmngr", "--no-auto-key-retrieve", "--no-auto-key-import"]

    def kill_agent():
        execute(["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"], work, timeout=5)

    def decrypt(phrase, destination, timeout):
        if destination.exists():
            destination.unlink()
        return execute(
            [*base, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
             "--yes", "--status-fd", "1", "--output", str(destination),
             "--decrypt", str(message)], work, timeout=timeout, stdin_bytes=phrase + b"\n",
            separate_stderr=True,
        )

    try:
        imported = execute([*base, "--import", str(private)], work, timeout=15)
        if imported.get("status") != "ok":
            report["status"] = "import_failed"
            return report, []
        started = time.monotonic()
        deadline = started + SEARCH_SECONDS
        for phrase, source in candidates(password, wordlist, attempts):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                report["stop_reason"] = "time_limit"
                break
            report["attempts"] += 1
            result = decrypt(phrase, plain, min(15, remaining))
            if verified_status(result) and plain.is_file():
                # Don't attribute a cached successful key to the wrong password.
                kill_agent()
                check = decrypt(phrase, fresh, min(15, max(0.1, deadline - time.monotonic())))
                if (verified_status(check) and fresh.is_file()
                        and hashlib.sha256(plain.read_bytes()).digest()
                        == hashlib.sha256(fresh.read_bytes()).digest()):
                    report.update({
                        "status": "verified", "stop_reason": "verified_decryption",
                        "integrity_verified": True, "fresh_session_verified": True,
                        "passphrase_source": source,
                        "plaintext_bytes": fresh.stat().st_size,
                        "plaintext_sha256": hashlib.sha256(fresh.read_bytes()).hexdigest(),
                    })
                    if source == "dictionary":
                        # This is the requested CTF recovery result in a private
                        # artifact, never the value of a repository secret.
                        try:
                            report["recovered_passphrase"] = phrase.decode("utf-8")
                        except UnicodeDecodeError:
                            report["recovered_passphrase_hex"] = phrase.hex()
                    report["search_seconds"] = round(time.monotonic() - started, 3)
                    return report, [fresh]
        else:
            report["stop_reason"] = "attempt_limit" if report["attempts"] >= attempts else "dictionary_exhausted"
        report["search_seconds"] = round(time.monotonic() - started, 3)
        return report, []
    finally:
        kill_agent()


def make_demo(profile, directory, execute, make_png, password):
    home = directory / "fixture-keyring"
    home.mkdir(mode=0o700)
    base = ["gpg", "--no-options", "--homedir", str(home), "--batch", "--no-tty",
            "--disable-dirmngr", "--pinentry-mode", "loopback"]

    def run(*args, passphrase=None):
        result = execute([*base, *args], directory, timeout=45,
                         stdin_bytes=(passphrase + "\n").encode() if passphrase is not None else None)
        if result["status"] != "ok":
            raise RuntimeError("Trusted GPG fixture generation failed")

    try:
        run("--passphrase-fd", "0", "--quick-generate-key",
            "CTF workflow fixture <fixture@example.invalid>", "rsa1024", "encr", "0",
            passphrase=password)
        run("--passphrase-fd", "0", "--s2k-count", "65536", "--armor", "--output",
            str(directory / "key.asc"), "--export-secret-keys", passphrase=password)
        (directory / "plain.txt").write_bytes(b"CTF{gpg_workflow_verified}\n")
        run("--trust-model", "always", "--recipient", "fixture@example.invalid",
            "--output", str(directory / "message.gpg"), "--encrypt", str(directory / "plain.txt"))
    finally:
        execute(["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"], directory, timeout=5)
    if profile == "gpg-tampered":
        encrypted = bytearray((directory / "message.gpg").read_bytes())
        encrypted[-1] ^= 1
        (directory / "message.gpg").write_bytes(encrypted)
    sample = directory / "gpg-bundle.zip"
    if profile == "gpg-carrier":
        appended = io.BytesIO()
        with zipfile.ZipFile(appended, "w") as archive:
            archive.write(directory / "message.gpg", arcname="flag.txt.gpg")
        carrier = make_png() + (directory / "key.asc").read_bytes() + appended.getvalue()
        with zipfile.ZipFile(sample, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("carrier.png", carrier)
    else:
        with zipfile.ZipFile(sample, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.write(directory / "key.asc", arcname="key.asc")
            archive.write(directory / "message.gpg", arcname="flag.txt.gpg")
    dictionary = None
    provided = password if profile in ("gpg-known", "gpg-tampered") else ""
    if profile in ("gpg", "gpg-wrong", "gpg-carrier"):
        dictionary = directory / "fixture-words.txt"
        dictionary.write_text("wrong\n" + password + "\nnever\n")
    return sample, provided, dictionary
