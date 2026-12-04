"""Fixed technique library for the authorized CTF lifecycle runner.

Every technique here is reviewed code that operates on copies of collected
challenge files. Nothing in this library targets networks, executes
challenge-provided code, or moves beyond the files the operator collected
from the single authorized scope. There is intentionally no autonomous
planning, pivoting, credential guessing against services, or post-exploitation.
"""
import base64
import binascii
import hashlib
import json
import re
import struct
from pathlib import Path

FLAG_RE = re.compile(rb'[A-Za-z0-9_]{1,12}\{[ -~]{4,120}\}')
MAGICS = [
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"PK\x03\x04", "zip"),
    (b"%PDF", "pdf"),
    (b"\x1f\x8b", "gzip"),
    (b"\x7fELF", "elf"),
]


def magic_name(data: bytes) -> str:
    for magic, name in MAGICS:
        if data.startswith(magic):
            return name
    return "unknown"


def file_info(path: Path) -> dict:
    data = path.read_bytes()
    return {
        "file": path.name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "magic": magic_name(data),
        "extension": path.suffix.lstrip(".") or "none",
    }


# ---------- detectors: return (applies, reason) ----------

def _flag_strings(data: bytes):
    return [m.decode() for m in FLAG_RE.findall(data)]


def detect_strings_flag(info, data):
    hits = _flag_strings(data)
    if hits:
        return True, f"{len(hits)} flag-shaped string(s) in raw bytes"
    return False, ""


def detect_wrong_extension(info, data):
    if info["magic"] != "unknown":
        return False, ""
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    if printable / max(len(data), 1) > 0.9 and info["extension"] not in ("txt", "md", "json", "csv", "py", "js", "html"):
        return True, f"file is plain text but has .{info['extension']} extension"
    return False, ""


def detect_appended_data(info, data):
    if info["magic"] == "png":
        i = data.rfind(b"IEND")
        if i > 0 and len(data) - (i + 8) > 0:
            return True, f"{len(data) - i - 8} bytes appended after PNG IEND"
    if info["magic"] == "jpeg":
        i = data.rfind(b"\xff\xd9")
        if i > 0 and len(data) - (i + 2) > 0:
            return True, f"{len(data) - i - 2} bytes appended after JPEG EOI"
    return False, ""


def detect_metadata_fields(info, data):
    if b"<x:xmpmeta" in data or b"rdf:Description" in data:
        return True, "XMP metadata block present"
    if info["magic"] == "jpeg" and b"Exif" in data[:64]:
        return True, "EXIF block present"
    return False, ""


def detect_xor_header(info, data):
    if info["magic"] != "unknown" or len(data) < 8:
        return False, ""
    for magic, name in MAGICS:
        for key in range(1, 256):
            if all((data[i] ^ key) == magic[i] for i in range(min(3, len(magic)))):
                return True, f"first bytes match {name} under XOR key {key}"
    return False, ""


def detect_encoding_layers(info, data):
    if info["magic"] != "unknown":
        return False, ""
    text = data.decode("latin-1")
    if re.search(r"Layer \d+", text, re.I):
        return True, "labeled encoding layers (Layer N) present"
    if re.search(r"^[A-Za-z0-9+/]{16,}={0,2}$", text.strip(), re.M):
        return True, "base64-shaped payload present"
    if re.search(r"^(?:[01]{8} ){2,}[01]{8}$", text.strip(), re.M):
        return True, "space-separated binary groups present"
    if re.search(r"^(?:[0-9a-f]{2} ){4,}[0-9a-f]{2}$", text.strip(), re.M):
        return True, "space-separated hex byte groups present"
    return False, ""


def detect_pixel_threshold(info, data):
    if info["magic"] not in ("png", "jpeg"):
        return False, ""
    try:
        from PIL import Image  # noqa: F401
        return True, "raster image: pixel thresholding may reveal hidden content"
    except ImportError:
        return False, ""


DETECTORS = {
    "strings-flag": detect_strings_flag,
    "wrong-extension": detect_wrong_extension,
    "appended-data": detect_appended_data,
    "metadata-fields": detect_metadata_fields,
    "xor-header": detect_xor_header,
    "encoding-layers": detect_encoding_layers,
    "pixel-threshold": detect_pixel_threshold,
}


# ---------- appliers: operate on a copy, return dict ----------

def _write(out_dir: Path, name: str, content: bytes):
    target = out_dir / name
    target.write_bytes(content)
    return str(target.relative_to(out_dir.parent.parent))


def apply_strings_flag(path: Path, out_dir: Path):
    data = path.read_bytes()
    hits = _flag_strings(data)
    notes = []
    for i, hit in enumerate(hits):
        _write(out_dir, f"flag-{i}.txt", hit.encode() + b"\n")
    return {"candidates": hits, "notes": notes or [f"{len(hits)} candidate(s) extracted"]}


def apply_wrong_extension(path: Path, out_dir: Path):
    data = path.read_bytes()
    text = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in data)
    _write(out_dir, "readable.txt", text.encode())
    hits = _flag_strings(data)
    return {"candidates": hits, "notes": ["full contents dumped to readable.txt"]}


def apply_appended_data(path: Path, out_dir: Path):
    data = path.read_bytes()
    if data.startswith(b"\x89PNG"):
        i = data.rfind(b"IEND") + 8
    else:
        i = data.rfind(b"\xff\xd9") + 2
    tail = data[i:]
    _write(out_dir, "appended.bin", tail)
    hits = _flag_strings(tail)
    b64 = re.search(rb"[A-Za-z0-9+/]{12,}={0,2}", tail)
    if b64 and not hits:
        try:
            decoded = base64.b64decode(b64.group() + b"===")
            _write(out_dir, "appended-decoded.bin", decoded)
            hits = _flag_strings(decoded) or hits
        except Exception:
            pass
    return {"candidates": hits, "notes": [f"carved {len(tail)} trailing bytes"]}


def apply_metadata_fields(path: Path, out_dir: Path):
    data = path.read_bytes()
    found = {}
    for m in re.finditer(rb"<(\w+:[\w.]+)>([^<]{0,300})</\1>", data):
        found[m.group(1).decode()] = m.group(2).decode("utf-8", "replace")
    for m in re.finditer(rb'(\w+:\w+)="([^"]{0,300})"', data):
        found.setdefault(m.group(1).decode(), m.group(2).decode("utf-8", "replace"))
    _write(out_dir, "metadata.json", json.dumps(found, indent=2).encode())
    hits = [v for v in found.values() if FLAG_RE.match(v.encode())]
    return {"candidates": hits, "notes": [f"{len(found)} metadata field(s) extracted to metadata.json"]}


def apply_xor_header(path: Path, out_dir: Path):
    data = path.read_bytes()
    for magic, name in MAGICS:
        for key in range(1, 256):
            if all((data[i] ^ key) == magic[i] for i in range(min(3, len(magic)))):
                decoded = bytes(b ^ key for b in data)
                out = _write(out_dir, f"xor-key{key}-{name}.bin", decoded)
                return {"candidates": _flag_strings(decoded),
                        "notes": [f"decoded with XOR key {key} into {name} file: {out}"]}
    return {"candidates": [], "notes": ["no single-byte XOR key produced a known header"]}


def apply_encoding_layers(path: Path, out_dir: Path):
    text = path.read_text("latin-1")
    notes, parts = [], []
    if re.search(r"Layer \d+", text, re.I):
        for m in re.finditer(r"Layer \d+:\s*\r?\n([\s\S]*?)(?=\r?\n\r?\nLayer|\Z)", text):
            parts.append(m.group(1).strip())
        notes.append(f"split {len(parts)} labeled layers")
    else:
        parts.append(text.strip())
    decoded = []
    for i, part in enumerate(parts):
        layer = part
        for decoder, label in (
            (lambda s: base64.b64decode(s + "=" * (-len(s) % 4)), "base64"),
            (lambda s: "".join(chr(int(b, 2)) for b in s.split()), "binary"),
            (lambda s: binascii.unhexlify(s.replace(" ", "")), "hex"),
        ):
            try:
                out = decoder(layer)
                if out and all(b < 128 for b in out):
                    layer, _ = out.decode(), notes.append(f"layer {i+1}: decoded {label}")
                    break
            except Exception:
                continue
        decoded.append(layer)
    _write(out_dir, "layers-decoded.txt", ("\n\n".join(decoded)).encode())
    hits = _flag_strings(("\n".join(decoded)).encode())
    return {"candidates": hits, "notes": notes or ["no labeled layers decoded; raw text saved"]}


def apply_pixel_threshold(path: Path, out_dir: Path):
    from PIL import Image
    im = Image.open(path).convert("RGB")
    w, h = im.size
    px, out = im.load(), Image.new("1", (w, h))
    o = out.load()
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            o[x, y] = 255 if (r >= 250 and g >= 250 and b >= 250) else 0
    out.save(out_dir / "threshold-250.png")
    return {"candidates": [], "notes": ["thresholded bitmap saved to threshold-250.png; inspect visually"]}


APPLIERS = {
    "strings-flag": apply_strings_flag,
    "wrong-extension": apply_wrong_extension,
    "appended-data": apply_appended_data,
    "metadata-fields": apply_metadata_fields,
    "xor-header": apply_xor_header,
    "encoding-layers": apply_encoding_layers,
    "pixel-threshold": apply_pixel_threshold,
}
