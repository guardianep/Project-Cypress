"""Pure-Python helper tools for the agent. No external programs and no network.

read_range, grep_files, file_hashes, checksec, notes, decode, hash_identify, rsa_solve.
File access stays inside challenges/ (tools._safe_path).
"""
import base64
import binascii
import gzip
import hashlib
import math
import re
import urllib.parse
import zlib
import codecs
import struct

from tools import CHALLENGES_DIR, FLAG_PATTERN, _safe_path

MAX_DUMP = 4096
MAX_SCAN_FILE = 20_000_000


# ------------------------------------------------------------------ reading
def read_range(name, offset=0, length=512, mode="hex"):
    """Read part of a file: a hex+ASCII dump (default) or decoded text. Up to 4096 bytes per call."""
    path = _safe_path(name)
    if not path.is_file():
        return f"not a file: {name}"
    size = path.stat().st_size
    offset = max(int(offset or 0), 0)
    length = min(max(int(length or 512), 1), MAX_DUMP)
    with path.open("rb") as handle:
        handle.seek(offset)
        data = handle.read(length)
    head = f"{name}: bytes {offset}-{offset + len(data)} of {size}"
    if mode == "text":
        body = data.decode("utf-8", errors="replace")
    else:
        rows = []
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(47)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            rows.append(f"{offset + i:08x}  {hexpart}  {ascii_part}")
        body = "\n".join(rows)
    left = size - offset - len(data)
    more = f"\n...[{left} more bytes; call again with offset={offset + len(data)}]" if left > 0 else ""
    return head + "\n" + body + more


def grep_files(pattern, path="", fixed=False, ignore_case=True):
    """Search file contents (text or binary) under challenges/ or one sub-folder. Shows byte offsets."""
    if not pattern or len(pattern) > 200:
        return "pattern must be 1 to 200 characters"
    try:
        rx = re.compile(re.escape(pattern) if fixed else pattern, re.I if ignore_case else 0)
    except re.error as exc:
        return f"bad regular expression: {exc}"
    root = _safe_path(path or ".")
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    hits, scanned = [], 0
    for p in files:
        if scanned >= 400 or len(hits) >= 60:
            break
        try:
            if p.stat().st_size > MAX_SCAN_FILE:
                continue
            text = p.read_bytes().decode("latin-1")
        except OSError:
            continue
        scanned += 1
        rel = p.relative_to(CHALLENGES_DIR).as_posix()
        for m in rx.finditer(text):
            ctx = text[max(0, m.start() - 30):m.end() + 40]
            ctx = "".join(c if 32 <= ord(c) < 127 else "." for c in ctx)
            hits.append(f"{rel} @ {m.start()} (0x{m.start():x}): {ctx}")
            if len(hits) >= 60:
                break
    tail = f"\n(stopped at 60 matches)" if len(hits) >= 60 else ""
    return (f"{len(hits)} match(es) in {scanned} file(s) scanned\n" + "\n".join(hits) + tail) if hits \
        else f"no matches in {scanned} file(s) scanned"


def file_hashes(name):
    """Size, md5/sha1/sha256, Shannon entropy and a printable-bytes ratio: high entropy suggests packed or encrypted data."""
    path = _safe_path(name)
    if not path.is_file():
        return f"not a file: {name}"
    data = path.read_bytes()[:MAX_SCAN_FILE]
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data) or 1
    entropy = -sum((c / n) * math.log2(c / n) for c in counts if c)
    printable = sum(counts[b] for b in range(32, 127)) + counts[9] + counts[10] + counts[13]
    note = ("very high (compressed, encrypted or packed)" if entropy > 7.5 else
            "high" if entropy > 6.5 else "normal" if entropy > 3 else "low (text or repetitive data)")
    return "\n".join([
        f"{name}: {path.stat().st_size} bytes",
        f"md5:    {hashlib.md5(data).hexdigest()}",
        f"sha1:   {hashlib.sha1(data).hexdigest()}",
        f"sha256: {hashlib.sha256(data).hexdigest()}",
        f"entropy: {entropy:.3f} bits/byte, {note}",
        f"printable: {printable / n:.0%}",
        f"first 16 bytes: {data[:16].hex(' ')}",
    ])


# ------------------------------------------------------------------ notes
NOTES = []


def reset_notes():
    NOTES.clear()


def notes(action="read", text=""):
    """A scratchpad that survives output trimming: add facts as you learn them, read them back later."""
    if action == "add":
        if not (text or "").strip():
            return "nothing to add"
        NOTES.append(text.strip()[:500])
        return f"noted ({len(NOTES)} total)"
    if action == "clear":
        NOTES.clear()
        return "notes cleared"
    return "\n".join(f"{i}. {t}" for i, t in enumerate(NOTES, 1)) or "(no notes yet)"


# ------------------------------------------------------------------ checksec
def checksec(name):
    """Exploit-mitigation and basic header facts for an ELF or a Windows PE file (read directly, nothing is run)."""
    path = _safe_path(name)
    if not path.is_file():
        return f"not a file: {name}"
    data = path.read_bytes()[:MAX_SCAN_FILE]
    if data[:4] == b"\x7fELF":
        return _checksec_elf(name, data)
    if data[:2] == b"MZ":
        return _checksec_pe(name, data)
    return f"{name} is neither ELF nor PE"


def _checksec_elf(name, d):
    bits = 64 if d[4] == 2 else 32
    end = "<" if d[5] == 1 else ">"
    if bits == 64:
        e_type, e_machine = struct.unpack_from(end + "HH", d, 16)
        e_phoff, = struct.unpack_from(end + "Q", d, 32)
        e_phentsize, e_phnum = struct.unpack_from(end + "HH", d, 54)
    else:
        e_type, e_machine = struct.unpack_from(end + "HH", d, 16)
        e_phoff, = struct.unpack_from(end + "I", d, 28)
        e_phentsize, e_phnum = struct.unpack_from(end + "HH", d, 42)
    nx, relro, bind_now, dynamic = "no GNU_STACK header (assume stack is executable)", "none", False, None
    for i in range(min(e_phnum, 64)):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(d):
            break
        p_type, = struct.unpack_from(end + "I", d, off)
        if bits == 64:
            p_flags, = struct.unpack_from(end + "I", d, off + 4)
            p_offset, p_filesz = struct.unpack_from(end + "QQ", d, off + 8)[0], struct.unpack_from(end + "Q", d, off + 32)[0]
        else:
            p_offset, = struct.unpack_from(end + "I", d, off + 4)
            p_filesz, = struct.unpack_from(end + "I", d, off + 16)
            p_flags, = struct.unpack_from(end + "I", d, off + 24)
        if p_type == 0x6474e551:
            nx = "NX disabled (stack is executable)" if p_flags & 1 else "NX enabled"
        elif p_type == 0x6474e552:
            relro = "partial"
        elif p_type == 2:
            dynamic = (p_offset, p_filesz)
    if dynamic:
        entry = 16 if bits == 64 else 8
        fmt = end + ("qQ" if bits == 64 else "iI")
        for off in range(dynamic[0], min(dynamic[0] + dynamic[1], len(d) - entry), entry):
            tag, val = struct.unpack_from(fmt, d, off)
            if tag == 0:
                break
            if tag == 24 or (tag == 30 and val & 8) or (tag == 0x6ffffffb and val & 1):
                bind_now = True
    if relro == "partial" and bind_now:
        relro = "full"
    canary = b"__stack_chk_fail" in d or b"__stack_chk_guard" in d
    fortify = bool(re.search(rb"__\w+_chk\b", d))
    arch = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V"}.get(e_machine, f"machine {e_machine}")
    pie = e_type == 3
    return "\n".join([
        f"{name}: ELF {bits}-bit {'little' if end == '<' else 'big'}-endian, {arch}",
        f"PIE:     {'yes (position independent; addresses are randomised)' if pie else 'no (fixed addresses)'}",
        f"NX:      {nx}",
        f"RELRO:   {relro}",
        f"Canary:  {'found (__stack_chk_fail referenced)' if canary else 'not found'}",
        f"FORTIFY: {'found (*_chk functions)' if fortify else 'not found'}",
    ])


def _checksec_pe(name, d):
    if len(d) < 0x40:
        return f"{name}: truncated PE"
    pe = struct.unpack_from("<I", d, 0x3c)[0]
    if d[pe:pe + 4] != b"PE\0\0":
        return f"{name}: MZ header but no PE signature"
    machine, nsec = struct.unpack_from("<HH", d, pe + 4)
    opt = pe + 24
    magic, = struct.unpack_from("<H", d, opt)
    dll_chars, = struct.unpack_from("<H", d, opt + 70)
    image_base = struct.unpack_from("<Q" if magic == 0x20b else "<I", d, opt + (24 if magic == 0x20b else 28))[0]
    arch = {0x14c: "x86 (32-bit)", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "AArch64"}.get(machine, hex(machine))
    return "\n".join([
        f"{name}: PE {'PE32+' if magic == 0x20b else 'PE32'}, {arch}, {nsec} sections, image base 0x{image_base:x}",
        f"ASLR (DYNAMIC_BASE): {'yes' if dll_chars & 0x40 else 'no (fixed addresses)'}",
        f"DEP (NX_COMPAT):     {'yes' if dll_chars & 0x100 else 'no'}",
        f"Control Flow Guard:  {'yes' if dll_chars & 0x4000 else 'no'}",
        f"High-entropy ASLR:   {'yes' if dll_chars & 0x20 else 'no'}",
        f"SafeSEH-exempt (NO_SEH): {'yes' if dll_chars & 0x400 else 'no'}",
    ])


# ------------------------------------------------------------------ decode
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
MORSE = {".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H", "..": "I",
         ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
         "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
         "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6",
         "--...": "7", "---..": "8", "----.": "9"}


def _clean(s):
    return re.sub(r"\s+", "", s)


def _b64(s):
    t = _clean(s)
    if not re.fullmatch(r"[A-Za-z0-9+/_\-]+={0,2}", t) or len(t) < 4:
        raise ValueError
    t = t.replace("-", "+").replace("_", "/")
    return base64.b64decode(t + "=" * (-len(t) % 4))


def _b32(s):
    t = _clean(s).upper()
    if not re.fullmatch(r"[A-Z2-7]+=*", t) or len(t) < 8:
        raise ValueError
    return base64.b32decode(t + "=" * (-len(t) % 8))


def _b58(s):
    t = _clean(s)
    if not t or any(c not in B58 for c in t):
        raise ValueError
    n = 0
    for c in t:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(t) - len(t.lstrip("1"))) + raw


def _hex(s):
    t = re.sub(r"0x|\\x|[\s:,]", "", s)
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", t):
        raise ValueError
    return bytes.fromhex(t)


def _url(s):
    if "%" not in s:
        raise ValueError
    return urllib.parse.unquote_to_bytes(s)


def _binary(s):
    t = _clean(s)
    if not re.fullmatch(r"[01]+", t) or len(t) % 8:
        raise ValueError
    return bytes(int(t[i:i + 8], 2) for i in range(0, len(t), 8))


def _decimal(s):
    parts = re.split(r"[\s,;]+", s.strip())
    if not parts or not all(p.isdigit() and int(p) < 256 for p in parts):
        raise ValueError
    return bytes(int(p) for p in parts)


def _rot13(s):
    return codecs.decode(s, "rot13").encode("utf-8")


def _atbash(s):
    return "".join(chr(ord("a") + 25 - (ord(c) - ord("a"))) if "a" <= c <= "z" else
                   chr(ord("A") + 25 - (ord(c) - ord("A"))) if "A" <= c <= "Z" else c for c in s).encode()


def _morse(s):
    words = [w for w in re.split(r"\s{2,}|/", s.strip()) if w.strip()]
    out = []
    for w in words:
        letters = [MORSE[x] for x in w.split()]
        out.append("".join(letters))
    if not out:
        raise ValueError
    return " ".join(out).encode()


def _zlib(s_bytes):
    return zlib.decompress(s_bytes)


def _gzip(s_bytes):
    return gzip.decompress(s_bytes)


TEXT_DECODERS = {"base64": _b64, "base32": _b32, "base58": _b58, "hex": _hex, "url": _url, "binary": _binary,
                 "decimal": _decimal, "rot13": _rot13, "atbash": _atbash, "morse": _morse}
BYTE_DECODERS = {"zlib": _zlib, "gzip": _gzip}


FLAG_PREFIX = re.compile(rb"(?:flag|ctf|picoctf|htb|thm|key|secret)\{", re.I)
COMMON_WORDS = ("the ", " and ", " is ", " you ", "password", "secret", " this ", " that ", " with ", " for ", "flag")


def _flaggy(b):
    """True if the bytes contain a well-known flag prefix like flag{ or picoCTF{."""
    return bool(FLAG_PREFIX.search(b))


def _wordy(b):
    low = b.decode("latin-1").lower()
    return sum(1 for w in COMMON_WORDS if w in low) >= 1 and _printable(b, 0.95)


def _english_score(b):
    """0..1: how much this looks like readable English or a flag."""
    if not b:
        return 0.0
    text = b.decode("latin-1")
    printable = sum(1 for c in text if 32 <= ord(c) < 127 or c in "\r\n\t") / len(text)
    letters = sum(1 for c in text.lower() if c in "etaoin shrdlu")
    score = printable * 0.6 + min(letters / len(text), 0.5) * 0.8
    if _flaggy(b):
        score += 0.5
    elif FLAG_PATTERN.search(text):
        score += 0.1
    return min(score, 1.0)


def _show(b, limit=300):
    text = b.decode("utf-8", errors="replace")
    if _english_score(b) < 0.5:
        return f"binary, {len(b)} bytes: {b[:48].hex(' ')}" + (" ..." if len(b) > 48 else "")
    return text if len(text) <= limit else text[:limit] + f"... [{len(text)} chars]"


def _printable(b, minimum=0.85):
    return bool(b) and sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13)) / len(b) >= minimum


def _auto(text):
    """Breadth-first search over layered encodings (base64 of hex of rot13 ...), up to 4 layers."""
    start = text.encode("utf-8", errors="replace")
    frontier, seen, found = [([], start)], {start}, []
    for _ in range(4):
        nxt = []
        for chain, data in frontier:
            as_text = data.decode("latin-1")
            attempts = [(n, lambda f=f: f(as_text)) for n, f in TEXT_DECODERS.items()]
            attempts += [(n, lambda f=f: f(data)) for n, f in BYTE_DECODERS.items()]
            for name, run in attempts:
                try:
                    out = run()
                except Exception:
                    continue
                if not out or out in seen or name == "rot13" and chain and chain[-1] == "rot13":
                    continue
                if name in ("rot13", "atbash") and not (
                        (_flaggy(out) and not _flaggy(data)) or (_wordy(out) and not _wordy(data))):
                    continue  # a letter substitution only counts if it produced a flag prefix or real words
                seen.add(out)
                entry = (chain + [name], out)
                found.append(entry)
                if _printable(out) or name in BYTE_DECODERS:
                    nxt.append(entry)
        frontier = nxt
    found.sort(key=lambda e: (-_flaggy(e[1]), -_english_score(e[1]), len(e[0])))
    return found


def _score_rank(candidates, top=5):
    candidates.sort(key=lambda c: -c[0])
    return candidates[:top]


def decode(text, method="auto", key=None):
    """Decode or decrypt common encodings. method: auto, base64, base32, base58, hex, url, binary, decimal,
    rot13, rot_n (all shifts), atbash, morse, zlib, gzip, reverse, xor_single (all 256 keys), xor_key (needs key)."""
    method = (method or "auto").lower()
    if len(text or "") > 100_000:
        return "input too long (100000 characters at most)"
    if method == "auto":
        found = _auto(text)
        if not found:
            caesar = _rot_all(text)
            return "no layered encoding recognised. Best Caesar/ROT shifts:\n" + caesar
        lines = [f"{' -> '.join(chain)}: {_show(out)}" for chain, out in found[:10]]
        return "\n".join(lines)
    if method == "rot_n":
        return _rot_all(text)
    if method == "reverse":
        return text[::-1]
    if method in ("xor_single", "xor_key"):
        try:
            data = _hex(text)
        except ValueError:
            data = text.encode("latin-1", errors="replace")
        if method == "xor_single":
            ranked = _score_rank([(_english_score(bytes(b ^ k for b in data)), k, bytes(b ^ k for b in data))
                                  for k in range(256)])
            return "\n".join(f"key 0x{k:02x} ({k}): score {s:.2f}: {_show(out, 120)}" for s, k, out in ranked)
        if not key:
            return "xor_key needs key (hex digits or plain text)"
        try:
            kb = _hex(key)
        except ValueError:
            kb = key.encode("utf-8")
        out = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(data))
        return _show(out, 2000)
    if method in TEXT_DECODERS:
        try:
            return _show(TEXT_DECODERS[method](text), 2000)
        except Exception:
            return f"not valid {method}"
    if method in BYTE_DECODERS:
        try:
            raw = _hex(text) if re.fullmatch(r"[\s0-9a-fA-F]+", text or "") else _b64(text)
            return _show(BYTE_DECODERS[method](raw), 2000)
        except Exception:
            return f"not valid {method} data (give it as hex or base64)"
    return "unknown method. Use: auto, base64, base32, base58, hex, url, binary, decimal, rot13, rot_n, atbash, morse, zlib, gzip, reverse, xor_single, xor_key"


def _rot_all(text):
    results = []
    for shift in range(1, 26):
        out = "".join(chr((ord(c) - 97 + shift) % 26 + 97) if "a" <= c <= "z" else
                      chr((ord(c) - 65 + shift) % 26 + 65) if "A" <= c <= "Z" else c for c in text)
        results.append((_english_score(out.encode()), shift, out))
    return "\n".join(f"shift {s:>2}: score {sc:.2f}: {o[:120]}" for sc, s, o in _score_rank(results, 4))


# ------------------------------------------------------------------ hashes
HASH_RULES = [  # (regex, name, hashcat mode, john format)
    (r"[0-9a-f]{32}", "MD5 (or NTLM, MD4, LM: same length)", "0 (NTLM: 1000)", "raw-md5 (NTLM: nt)"),
    (r"[0-9a-f]{40}", "SHA-1", "100", "raw-sha1"),
    (r"[0-9a-f]{56}", "SHA-224", "1300", "raw-sha224"),
    (r"[0-9a-f]{64}", "SHA-256 (or SHA3-256, Keccak-256)", "1400", "raw-sha256"),
    (r"[0-9a-f]{96}", "SHA-384", "10800", "raw-sha384"),
    (r"[0-9a-f]{128}", "SHA-512 (or Whirlpool)", "1700", "raw-sha512"),
    (r"[0-9a-f]{16}", "MySQL323 / half MD5", "200", "mysql"),
    (r"[0-9a-f]{8}", "CRC32 / Adler32", "-", "-"),
    (r"\*[0-9A-F]{40}", "MySQL 4.1+ (SHA-1 of SHA-1)", "300", "mysql-sha1"),
    (r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}", "bcrypt", "3200", "bcrypt"),
    (r"\$1\$[./A-Za-z0-9]{0,8}\$[./A-Za-z0-9]{22}", "md5crypt", "500", "md5crypt"),
    (r"\$5\$(rounds=\d+\$)?[./A-Za-z0-9]{0,16}\$[./A-Za-z0-9]{43}", "sha256crypt", "7400", "sha256crypt"),
    (r"\$6\$(rounds=\d+\$)?[./A-Za-z0-9]{0,16}\$[./A-Za-z0-9]{86}", "sha512crypt", "1800", "sha512crypt"),
    (r"\$argon2(id|i|d)\$.+", "Argon2", "-", "argon2"),
    (r"\$pbkdf2-sha256\$.+", "PBKDF2-SHA256", "10900", "pbkdf2-hmac-sha256"),
    (r"\$P\$[./A-Za-z0-9]{31}", "phpass (WordPress, phpBB3)", "400", "phpass"),
    (r"[A-Za-z0-9+/]{27}=", "base64 SHA-1 (LDAP {SHA})", "101", "-"),
    (r"[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*", "JWT (header.payload.signature)", "16500", "HMAC-SHA256"),
]


def hash_identify(value):
    """Guess the hash type from its shape and give the hashcat mode and john format."""
    v = (value or "").strip()
    if not v:
        return "empty input"
    hits = [(n, hc, j) for rx, n, hc, j in HASH_RULES if re.fullmatch(rx, v, re.I if rx.startswith("[0-9a-f]") else 0)]
    if not hits:
        return f"no known hash format matches ({len(v)} characters)"
    return "\n".join(f"{n}: hashcat mode {hc}, john format {j}" for n, hc, j in hits)


# ------------------------------------------------------------------ RSA
def _int(v):
    if v is None or v == "":
        return None
    s = str(v).strip().lower().replace("_", "")
    return int(s, 16) if s.startswith("0x") else int(s)


def _iroot(k, x):
    if x < 2:
        return x
    lo, hi = 0, 1 << ((x.bit_length() // k) + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _fermat(n, tries=1_000_000):
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(tries):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def _wiener(n, e):
    def convergents(num, den):
        a, b = num, den
        h0, h1, k0, k1 = 0, 1, 1, 0
        while b:
            q = a // b
            a, b = b, a - q * b
            h0, h1 = h1, q * h1 + h0
            k0, k1 = k1, q * k1 + k0
            yield h1, k1
    for k, d in convergents(e, n):
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0:
            r = math.isqrt(disc)
            if r * r == disc and (s + r) % 2 == 0:
                return (s - r) // 2, (s + r) // 2
    return None


def _small_factor(n, limit=1_000_000):
    if n % 2 == 0:
        return 2, n // 2
    f = 3
    while f <= limit:
        if n % f == 0:
            return f, n // f
        f += 2
    return None


def _to_text(m):
    raw = m.to_bytes(max(1, (m.bit_length() + 7) // 8), "big")
    return raw.decode("utf-8", errors="replace") if _printable(raw, 0.8) else f"hex {raw.hex()}"


def rsa_solve(n, e=65537, c=None, p=None, q=None, extra_n=None):
    """Offline RSA attacks: known p and q, tiny e (integer root), small factors, Fermat (close primes),
    Wiener (small d), and common factors with other moduli. Numbers can be decimal or 0x hex."""
    try:
        n, e, c, p, q = _int(n), _int(e), _int(c), _int(p), _int(q)
        others = [_int(x) for x in (extra_n or [])]
    except ValueError:
        return "n, e, c, p, q must be integers (decimal or 0x hex)"
    if not n or n < 3:
        return "n is required"
    log = []

    def finish(p_, q_, how):
        phi = (p_ - 1) * (q_ - 1)
        try:
            d = pow(e, -1, phi)
        except ValueError:
            return f"{how}: factored n = {p_} * {q_}, but e is not invertible mod phi(n)"
        out = [f"{how}: n = {p_} * {q_}", f"d = {d}"]
        if c is not None:
            out.append("plaintext: " + _to_text(pow(c, d, n)))
        return "\n".join(out)

    if p and q:
        if p * q != n:
            return "p * q does not equal n"
        return finish(p, q, "given p and q")
    if c is not None and e <= 17:
        for k in range(0, 2000):
            r = _iroot(e, c + k * n)
            if r ** e == c + k * n:
                return f"small e ({e}): the message is the {e}-th root of c" + (f" + {k}*n" if k else "") + \
                       "\nplaintext: " + _to_text(r)
        log.append("small-e root: no")
    sf = _small_factor(n)
    if sf:
        return finish(*sf, "small factor")
    log.append("small factors: none below 1,000,000")
    for other in others:
        if other and other != n:
            g = math.gcd(n, other)
            if 1 < g < n:
                return finish(g, n // g, "common factor with another modulus")
    if others:
        log.append("common factor with the other moduli: no")
    f = _fermat(n)
    if f:
        return finish(*f, "Fermat (p and q are close)")
    log.append("Fermat: no (primes not close)")
    w = _wiener(n, e)
    if w:
        return finish(*w, "Wiener (small private exponent)")
    log.append("Wiener: no")
    return "no offline attack worked. Tried: " + "; ".join(log) + \
           "\nNext: look at how n, e and c were made (shared primes across keys, e = 3 with padding, multiple ciphertexts)."
