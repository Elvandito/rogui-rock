"""Stream-convert <partition>.new.dat.br + <partition>.transfer.list inside
input/ROGUI4.0_ROCKPORT_Android14.zip directly into extracted/images/<partition>.img
without intermediate .new.dat files on disk.
"""

from __future__ import annotations

import struct
import sys
import zipfile
from pathlib import Path

import brotli

ROOT = Path(__file__).resolve().parents[2]
ZIP_PATH = ROOT / "input" / "ROGUI4.0_ROCKPORT_Android14.zip"
IMAGES_DIR = ROOT / "extracted" / "images"
BLOCK_SIZE = 4096


def parse_ranges(range_str: str) -> list[tuple[int, int]]:
    parts = [int(x) for x in range_str.split(",")]
    count = parts[0]
    nums = parts[1:]
    assert len(nums) == count, f"Range count mismatch: {count} vs {len(nums)}"
    return [(nums[i], nums[i + 1]) for i in range(0, len(nums), 2)]


def detect_fs(img_path: Path) -> str:
    with img_path.open("rb") as f:
        buf = f.read(4096)
    ext4_magic = struct.unpack_from("<H", buf, 0x438)[0]
    erofs_magic = struct.unpack_from("<I", buf, 0x400)[0]
    if ext4_magic == 0xEF53:
        return "ext4"
    if erofs_magic == 0xE0F5E1E2:
        return "erofs"
    return f"unknown(ext4=0x{ext4_magic:04x},erofs=0x{erofs_magic:08x})"


def convert_partition(part: str) -> Path:
    IMAGES_DIR.mkdir(parents=True, exist_ok=True)
    out_img = IMAGES_DIR / f"{part}.img"

    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        tl_lines = zf.read(f"{part}.transfer.list").decode("utf-8").splitlines()
        version = int(tl_lines[0])
        total_blocks = int(tl_lines[1])
        assert version >= 3, f"Unsupported transfer.list version: {version}"

        new_ranges: list[tuple[int, int]] = []
        for line in tl_lines[4:]:
            if not line:
                continue
            tokens = line.split(" ")
            cmd = tokens[0]
            if cmd == "new":
                new_ranges.extend(parse_ranges(tokens[1]))

        dec = brotli.Decompressor()
        buf = bytearray()

        with zf.open(f"{part}.new.dat.br", "r") as br_stream, out_img.open("wb") as out_f:
            if total_blocks > 0:
                out_f.seek(total_blocks * BLOCK_SIZE - 1)
                out_f.write(b"\x00")

            def read_exact(n: int) -> bytes:
                nonlocal buf
                while len(buf) < n:
                    compressed = br_stream.read(1024 * 1024)
                    if not compressed:
                        break
                    buf.extend(dec.process(compressed))
                if len(buf) < n:
                    raise EOFError(f"Expected {n} bytes from brotli stream, got {len(buf)}")
                chunk = bytes(buf[:n])
                del buf[:n]
                return chunk

            for begin, end in new_ranges:
                byte_len = (end - begin) * BLOCK_SIZE
                out_f.seek(begin * BLOCK_SIZE)
                remaining = byte_len
                while remaining > 0:
                    step = min(remaining, 4 * 1024 * 1024)
                    out_f.write(read_exact(step))
                    remaining -= step

    fs_type = detect_fs(out_img)
    print(f"{part}.img: {out_img.stat().st_size} bytes, filesystem={fs_type}")
    return out_img


def main() -> None:
    parts = sys.argv[1:] or ["vendor"]
    for p in parts:
        convert_partition(p)


if __name__ == "__main__":
    main()
