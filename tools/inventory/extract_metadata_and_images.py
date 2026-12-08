"""Phase 0 safe extraction of metadata, transfer lists, and raw boot/vbmeta images
into extracted/images/ without modifying input/ROGUI4.0_ROCKPORT_Android14.zip.
"""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ZIP_PATH = ROOT / "input" / "ROGUI4.0_ROCKPORT_Android14.zip"
OUT_DIR = ROOT / "extracted" / "images"
REPORTS_DIR = ROOT / "reports"

EXTRACT_PREFIXES = ("META-INF/",)
EXTRACT_EXACT = {
    "dynamic_partitions_op_list",
    "boot.img",
    "vendor_boot.img",
    "vbmeta.img",
    "vbmeta_system.img",
    "vbmeta_vendor.img",
    "system.transfer.list",
    "system_ext.transfer.list",
    "product.transfer.list",
    "vendor.transfer.list",
}


def parse_boot_v4(data: bytes) -> dict:
    # AOSP boot_img_hdr_v4 (first 1584 bytes)
    magic = data[:8].decode("ascii", errors="replace")
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<4I", data, 8)
    header_version = struct.unpack_from("<I", data, 40)[0]
    cmdline = data[44 : 44 + 1536].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    sig_size = struct.unpack_from("<I", data, 1580)[0]
    os_ver_raw = os_version >> 11
    a = (os_ver_raw >> 14) & 0x7F
    b = (os_ver_raw >> 7) & 0x7F
    c = os_ver_raw & 0x7F
    patch_raw = os_version & 0x7FF
    year = 2000 + (patch_raw >> 4)
    month = patch_raw & 0xF
    return {
        "magic": magic,
        "header_version": header_version,
        "header_size": header_size,
        "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size,
        "signature_size": sig_size,
        "os_version": f"{a}.{b}.{c}",
        "os_patch_level": f"{year:04d}-{month:02d}",
        "cmdline": cmdline,
    }


def parse_vendor_boot_v4(data: bytes) -> dict:
    magic = data[:8].decode("ascii", errors="replace")
    header_version, page_size, kernel_addr, ramdisk_addr, vendor_ramdisk_size = struct.unpack_from("<5I", data, 8)
    cmdline = data[28 : 28 + 2048].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    tags_addr, name_bytes = struct.unpack_from("<I16s", data, 2076)
    board_name = name_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    header_size, dtb_size = struct.unpack_from("<2I", data, 2096)
    return {
        "magic": magic,
        "header_version": header_version,
        "header_size": header_size,
        "page_size": page_size,
        "kernel_addr": hex(kernel_addr),
        "ramdisk_addr": hex(ramdisk_addr),
        "vendor_ramdisk_size": vendor_ramdisk_size,
        "dtb_size": dtb_size,
        "board_name": board_name,
        "cmdline": cmdline,
    }


def parse_vbmeta_header(data: bytes) -> dict:
    magic = data[:4].decode("ascii", errors="replace")
    major, minor = struct.unpack_from(">2I", data, 4)
    alg_type = struct.unpack_from(">I", data, 28)[0]
    flags = struct.unpack_from(">I", data, 120)[0]
    release_str = data[128 : 128 + 48].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return {
        "magic": magic,
        "libavb_version": f"{major}.{minor}",
        "algorithm_type": alg_type,
        "flags": flags,
        "flags_hex": hex(flags),
        "release_string": release_str,
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ZIP_PATH, "r") as zf:
        for zi in zf.infolist():
            if zi.is_dir():
                continue
            if zi.filename in EXTRACT_EXACT or zi.filename.startswith(EXTRACT_PREFIXES):
                dest = OUT_DIR / zi.filename
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(zi, "r") as src, dest.open("wb") as dst:
                    dst.write(src.read())

    summary = {
        "boot.img": parse_boot_v4((OUT_DIR / "boot.img").read_bytes()[:4096]),
        "vendor_boot.img": parse_vendor_boot_v4((OUT_DIR / "vendor_boot.img").read_bytes()[:4096]),
        "vbmeta.img": parse_vbmeta_header((OUT_DIR / "vbmeta.img").read_bytes()[:512]),
        "vbmeta_system.img": parse_vbmeta_header((OUT_DIR / "vbmeta_system.img").read_bytes()[:512]),
        "vbmeta_vendor.img": parse_vbmeta_header((OUT_DIR / "vbmeta_vendor.img").read_bytes()[:512]),
    }
    (REPORTS_DIR / "phase0-image-headers.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
