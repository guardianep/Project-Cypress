"""Make a test PNG with a flag hidden in the red channel LSBs. Stdlib only."""
import random
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).parent.parent / "challenges" / "ctf_lsb_test.png"
FLAG = b"flag{lsb_hidden_9}\x00"
W, H = 64, 64


def chunk(tag, data):
    body = tag + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def main():
    random.seed(7)
    bits = [(byte >> i) & 1 for byte in FLAG for i in range(7, -1, -1)]
    idx = 0
    rows = []
    for _ in range(H):
        row = bytearray([0])  # filter type: none
        for _ in range(W):
            r, g, b = random.randrange(256), random.randrange(256), random.randrange(256)
            if idx < len(bits):
                r = (r & 0xFE) | bits[idx]
                idx += 1
            row += bytes([r, g, b])
        rows.append(bytes(row))
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
        + chunk(b"IEND", b"")
    )
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_bytes(png)
    print("wrote", OUT, len(png), "bytes")


if __name__ == "__main__":
    main()
