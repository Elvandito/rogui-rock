"""Pure-Python unpacker for Android boot.img v4 and vendor_boot.img v4:
- Decompresses gzipped kernel and extracts Linux version banner & IKCONFIG (if present)
- Decompresses LZ4-legacy (0x184C2102) or gzip ramdisks (including vendor_boot v4 ramdisk table)
- Parses newc CPIO (070701/070702) archives, recording exact POSIX modes/symlinks and extracting
  files into extracted/boot/ramdisk and extracted/boot/vendor_ramdisk.
"""

from __future__ import annotations

import gzip
import json
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IMAGES_DIR = ROOT / "extracted" / "images"
BOOT_OUT = ROOT / "extracted" / "boot"
REPORTS_DIR = ROOT / "reports"

LZ4_LEGACY_MAGIC = 0x184C2102


def lz4_decompress_block(src: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(src)
    while pos < n:
        token = src[pos]
        pos += 1
        lit_len = token >> 4
        if lit_len == 15:
            while pos < n:
                b = src[pos]
                pos += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[pos : pos + lit_len])
        pos += lit_len
        if pos >= n:
            break
        offset = src[pos] | (src[pos + 1] << 8)
        pos += 2
        if offset == 0:
            raise ValueError("Invalid LZ4 offset 0")
        match_len = (token & 0x0F) + 4
        if match_len == 19:
            while pos < n:
                b = src[pos]
                pos += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - offset
        if offset >= match_len:
            out.extend(out[start : start + match_len])
        else:
            for i in range(match_len):
                out.append(out[start + i])
    return bytes(out)


def decompress_ramdisk_stream(data: bytes) -> bytes:
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    out = bytearray()
    pos = 0
    n = len(data)
    while pos + 4 <= n:
        magic = struct.unpack_from("<I", data, pos)[0]
        if magic == LZ4_LEGACY_MAGIC:
            pos += 4
            while pos + 4 <= n:
                blk_size = struct.unpack_from("<I", data, pos)[0]
                if blk_size == LZ4_LEGACY_MAGIC:
                    break
                if blk_size == 0 or pos + 4 + blk_size > n:
                    pos = n
                    break
                pos += 4
                out.extend(lz4_decompress_block(data[pos : pos + blk_size]))
                pos += blk_size
        elif data[pos : pos + 2] == b"\x1f\x8b":
            out.extend(gzip.decompress(data[pos:]))
            break
        elif data[pos : pos + 6] in (b"070701", b"070702"):
            out.extend(data[pos:])
            break
        else:
            break
    return bytes(out)


def parse_cpio(cpio_bytes: bytes, extract_dir: Path) -> list[dict]:
    extract_dir.mkdir(parents=True, exist_ok=True)
    entries: list[dict] = []
    pos = 0
    n = len(cpio_bytes)
    while pos + 110 <= n:
        while pos < n and cpio_bytes[pos] == 0:
            pos += 1
        if pos + 110 > n:
            break
        magic = cpio_bytes[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            break
        hdr = cpio_bytes[pos : pos + 110].decode("ascii")
        ino = int(hdr[6:14], 16)
        mode = int(hdr[14:22], 16)
        uid = int(hdr[22:30], 16)
        gid = int(hdr[30:38], 16)
        nlink = int(hdr[38:46], 16)
        filesize = int(hdr[54:62], 16)
        namesize = int(hdr[94:102], 16)
        pos += 110
        name = cpio_bytes[pos : pos + namesize].rstrip(b"\x00").decode("utf-8", "replace")
        pos = (pos + namesize + 3) & ~3
        file_data = cpio_bytes[pos : pos + filesize]
        pos = (pos + filesize + 3) & ~3
        if name == "TRAILER!!!":
            continue

        ftype = mode & 0o170000
        is_dir = ftype == 0o040000
        is_reg = ftype == 0o100000
        is_lnk = ftype == 0o120000
        link_target = file_data.decode("utf-8", "replace") if is_lnk else None

        rel_clean = name.lstrip("./")
        if rel_clean:
            safe_dest = (extract_dir / rel_clean).resolve()
            if str(safe_dest).startswith(str(extract_dir.resolve())):
                if is_dir:
                    safe_dest.mkdir(parents=True, exist_ok=True)
                elif is_reg:
                    safe_dest.parent.mkdir(parents=True, exist_ok=True)
                    safe_dest.write_bytes(file_data)

        entries.append(
            {
                "name": name,
                "ino": ino,
                "mode": f"0o{mode:06o}",
                "uid": uid,
                "gid": gid,
                "nlink": nlink,
                "size": filesize,
                "type": "dir" if is_dir else ("symlink" if is_lnk else ("file" if is_reg else "special")),
                "link_target": link_target,
            }
        )
    return entries


def align(val: int, page: int) -> int:
    return ((val + page - 1) // page) * page


def unpack_boot_img() -> dict:
    raw = (IMAGES_DIR / "boot.img").read_bytes()
    page = 4096
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<4I", raw, 8)
    k_off = page
    r_off = k_off + align(kernel_size, page)
    kernel_comp = raw[k_off : k_off + kernel_size]
    ramdisk_comp = raw[r_off : r_off + ramdisk_size]

    kernel_raw = gzip.decompress(kernel_comp) if kernel_comp[:2] == b"\x1f\x8b" else kernel_comp
    (BOOT_OUT / "kernel").parent.mkdir(parents=True, exist_ok=True)
    (BOOT_OUT / "kernel").write_bytes(kernel_raw)

    m = re.search(rb"Linux version [^\x00\n]+", kernel_raw)
    banner = m.group(0).decode("utf-8", "replace") if m else "UNKNOWN"

    ikconfig_present = False
    ik_idx = kernel_raw.find(b"IKCFG_ST")
    if ik_idx != -1:
        ik_end = kernel_raw.find(b"IKCFG_ED", ik_idx)
        if ik_end != -1:
            gz_cfg = kernel_raw[ik_idx + 8 : ik_end]
            try:
                cfg_text = gzip.decompress(gz_cfg).decode("utf-8", "replace")
                (BOOT_OUT / "kernel.config").write_text(cfg_text, encoding="utf-8")
                ikconfig_present = True
            except Exception:
                pass

    cpio_raw = decompress_ramdisk_stream(ramdisk_comp)
    entries = parse_cpio(cpio_raw, BOOT_OUT / "ramdisk")
    return {
        "kernel_compressed_bytes": kernel_size,
        "kernel_uncompressed_bytes": len(kernel_raw),
        "linux_banner": banner,
        "ikconfig_extracted": ikconfig_present,
        "ramdisk_compressed_bytes": ramdisk_size,
        "ramdisk_cpio_bytes": len(cpio_raw),
        "ramdisk_entry_count": len(entries),
        "ramdisk_entries": entries,
    }


def unpack_vendor_boot_img() -> dict:
    raw = (IMAGES_DIR / "vendor_boot.img").read_bytes()
    header_version, page, _ka, _ra, vram_size = struct.unpack_from("<5I", raw, 8)
    header_size, dtb_size = struct.unpack_from("<2I", raw, 2096)
    table_size, table_num, table_entry_size, bootconfig_size = (0, 0, 0, 0)
    if header_version >= 4:
        table_size, table_num, table_entry_size, bootconfig_size = struct.unpack_from("<4I", raw, 2108)

    vram_off = align(header_size, page)
    dtb_off = vram_off + align(vram_size, page)
    table_off = dtb_off + align(dtb_size, page)
    bcfg_off = table_off + align(table_size, page)

    (BOOT_OUT / "dtb.img").write_bytes(raw[dtb_off : dtb_off + dtb_size])
    bootconfig = (
        raw[bcfg_off : bcfg_off + bootconfig_size].decode("utf-8", "replace") if bootconfig_size else ""
    )

    fragments = []
    all_entries: list[dict] = []
    if table_num > 0:
        for i in range(table_num):
            e_off = table_off + i * table_entry_size
            r_size, r_offset, r_type, r_name_b = struct.unpack_from("<3I32s", raw, e_off)
            r_name = r_name_b.split(b"\x00", 1)[0].decode("utf-8", "replace") or f"frag_{i}"
            chunk = raw[vram_off + r_offset : vram_off + r_offset + r_size]
            cpio_raw = decompress_ramdisk_stream(chunk)
            ents = parse_cpio(cpio_raw, BOOT_OUT / "vendor_ramdisk")
            fragments.append(
                {
                    "index": i,
                    "name": r_name,
                    "type": r_type,
                    "compressed_bytes": r_size,
                    "cpio_bytes": len(cpio_raw),
                    "entry_count": len(ents),
                }
            )
            all_entries.extend(ents)
    else:
        cpio_raw = decompress_ramdisk_stream(raw[vram_off : vram_off + vram_size])
        all_entries = parse_cpio(cpio_raw, BOOT_OUT / "vendor_ramdisk")

    return {
        "dtb_bytes": dtb_size,
        "bootconfig": bootconfig,
        "vendor_ramdisk_table": fragments,
        "vendor_ramdisk_total_entries": len(all_entries),
        "vendor_ramdisk_entries": all_entries,
    }


def main() -> None:
    BOOT_OUT.mkdir(parents=True, exist_ok=True)
    res = {
        "boot": unpack_boot_img(),
        "vendor_boot": unpack_vendor_boot_img(),
    }
    out_json = REPORTS_DIR / "boot-unpack-manifest.json"
    out_json.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print("Linux banner:", res["boot"]["linux_banner"])
    print("IKCONFIG extracted:", res["boot"]["ikconfig_extracted"])
    print("boot ramdisk entries:", res["boot"]["ramdisk_entry_count"])
    print("vendor_boot fragments:", res["vendor_boot"]["vendor_ramdisk_table"])
    print("vendor_boot bootconfig:", repr(res["vendor_boot"]["bootconfig"]))


if __name__ == "__main__":
    main()
