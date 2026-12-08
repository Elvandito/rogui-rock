"""Phase 0 intake script: hashes original inputs, verifies ZIP CRC integrity,
detects archive/image formats, and emits reports/input-sha256.txt and
reports/input-inventory.json without modifying any original input files.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import struct
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INPUT_DIR = ROOT / "input"
REPORTS_DIR = ROOT / "reports"

CHUNK_SIZE = 8 * 1024 * 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    return h.hexdigest()


def detect_entry_format(name: str, header: bytes) -> dict:
    info: dict[str, object] = {"format": "unknown"}
    if name.endswith("/"):
        info["format"] = "directory"
    elif name.endswith(".new.dat.br"):
        info["format"] = "brotli_sparse_data"
    elif name.endswith(".transfer.list"):
        info["format"] = "android_ota_transfer_list"
    elif name.endswith(".patch.dat"):
        info["format"] = "android_ota_patch_data"
    elif name.endswith(".img"):
        if header.startswith(b"ANDROID!"):
            header_version = struct.unpack_from("<I", header, 40)[0] if len(header) >= 44 else None
            info["format"] = "android_boot_image"
            info["magic"] = "ANDROID!"
            info["header_version"] = header_version
        elif header.startswith(b"VNDRBOOT"):
            header_version = struct.unpack_from("<I", header, 8)[0] if len(header) >= 12 else None
            info["format"] = "android_vendor_boot_image"
            info["magic"] = "VNDRBOOT"
            info["header_version"] = header_version
        elif header.startswith(b"AVB0"):
            alg_type = struct.unpack_from(">I", header, 28)[0] if len(header) >= 32 else None
            info["format"] = "avb_vbmeta_image"
            info["magic"] = "AVB0"
            info["algorithm_type"] = alg_type
        elif header[:4] == b"\x3a\xff\x26\xed":
            info["format"] = "android_sparse_image"
    elif name == "META-INF/com/google/android/update-binary":
        if header.startswith(b"\x7fELF"):
            info["format"] = "elf_binary"
        elif header.startswith(b"#!"):
            info["format"] = "shell_script"
    elif name.endswith((".MF", ".SF", ".RSA", "metadata", "updater-script", "dynamic_partitions_op_list", "otacert")):
        info["format"] = "ota_metadata_or_signature"
    return info


def inspect_zip(path: Path) -> dict:
    with zipfile.ZipFile(path, "r") as zf:
        bad_entry = zf.testzip()
        entries = []
        for zi in zf.infolist():
            header = b""
            if not zi.is_dir():
                with zf.open(zi, "r") as ef:
                    header = ef.read(64)
            fmt = detect_entry_format(zi.filename, header)
            entries.append(
                {
                    "filename": zi.filename,
                    "file_size": zi.file_size,
                    "compress_size": zi.compress_size,
                    "compress_type": zi.compress_type,
                    "crc32": f"{zi.CRC:08x}",
                    **fmt,
                }
            )

        text_blobs = {}
        for meta_name in (
            "META-INF/com/android/metadata",
            "dynamic_partitions_op_list",
            "META-INF/com/google/android/updater-script",
        ):
            if meta_name in zf.namelist():
                text_blobs[meta_name] = zf.read(meta_name).decode("utf-8", errors="replace")

    return {
        "crc_check_passed": bad_entry is None,
        "first_bad_entry": bad_entry,
        "entry_count": len(entries),
        "entries": entries,
        "metadata_texts": text_blobs,
    }


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    targets = sorted(
        [p for p in INPUT_DIR.iterdir() if p.is_file() and p.name != "README.md"]
        + ([ROOT / "PLAN.md"] if (ROOT / "PLAN.md").is_file() else [])
    )

    sha_lines = []
    inventory_items = []

    for p in targets:
        digest = sha256_file(p)
        rel = p.relative_to(ROOT).as_posix()
        sha_lines.append(f"{digest}  {rel}")
        item: dict[str, object] = {
            "path": rel,
            "size_bytes": p.stat().st_size,
            "sha256": digest,
            "read_only": not p.stat().st_mode & 0o200,
        }
        if p.suffix.lower() == ".zip":
            item["format"] = "zip_archive"
            item["zip_details"] = inspect_zip(p)
        elif p.suffix.lower() == ".md":
            item["format"] = "markdown_document"
        else:
            item["format"] = "unknown"
        inventory_items.append(item)

    (REPORTS_DIR / "input-sha256.txt").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    payload = {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "workspace_root": str(ROOT),
        "inputs": inventory_items,
    }
    (REPORTS_DIR / "input-inventory.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8"
    )
    print(f"Wrote {REPORTS_DIR / 'input-sha256.txt'}")
    print(f"Wrote {REPORTS_DIR / 'input-inventory.json'}")


if __name__ == "__main__":
    main()
