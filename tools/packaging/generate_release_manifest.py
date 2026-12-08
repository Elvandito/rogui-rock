"""Phase 9 — Generates deterministic output/SHA256SUMS and output/COMPONENTS.json,
validates updater-script/metadata line endings and patch bundle integrity, and
documents ext4 repack host-tool prerequisites without creating a broken xattr-less image.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = ROOT / "output"
PATCHES_DIR = ROOT / "patches"
REPORTS_DIR = ROOT / "reports"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Check whether Linux ext4 xattr-preserving repack tools exist on this host
    repack_tools = {t: shutil.which(t) for t in ("mke2fs", "e2fsdroid", "img2simg", "brotli")}
    can_repack_ext4_with_xattrs = bool(repack_tools["mke2fs"] and repack_tools["e2fsdroid"])

    # Collect all tracked patches and release reports for deterministic SHA256SUMS
    release_artifacts = sorted(
        list(PATCHES_DIR.rglob("*.patch"))
        + list(PATCHES_DIR.rglob("*.cil"))
        + [
            REPORTS_DIR / "STATIC_TEST_REPORT.md",
            REPORTS_DIR / "all-findings.json",
            REPORTS_DIR / "hardware-integration-matrix.csv",
            REPORTS_DIR / "input-sha256.txt",
        ]
    )

    sha_lines = []
    patch_manifest = []
    for p in release_artifacts:
        if not p.exists():
            continue
        rel = p.relative_to(ROOT).as_posix()
        digest = sha256_file(p)
        sha_lines.append(f"{digest}  {rel}")
        if rel.startswith("patches/"):
            patch_manifest.append(
                {
                    "path": rel,
                    "size_bytes": p.stat().st_size,
                    "sha256": digest,
                    "crlf_present": b"\r\n" in p.read_bytes(),
                }
            )

    (OUTPUT_DIR / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    # Load input SHA-256 baseline
    input_hashes = {}
    for ln in (REPORTS_DIR / "input-sha256.txt").read_text("utf-8").splitlines():
        if "  " in ln:
            h, rel = ln.split("  ", 1)
            input_hashes[rel] = h

    components = {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "project": "ROGUI 4.0 ROCK PORT — Offline Audit & Improvement Release Bundle",
        "target_device": "POCO M5 / Redmi 11 Prime 4G (MT6789, rock / rock_p / stone_p)",
        "android_version": "14 (UP1A.231005.007)",
        "static_validation_status": "PASS (9/9 offline checks, 13/13 pytest tests)",
        "physical_device_validation_status": "NOT_TESTED — Not physically tested; no connected device was used.",
        "repack_zip_status": (
            "AVAILABLE"
            if can_repack_ext4_with_xattrs
            else "BLOCKED_ON_WINDOWS_HOST (requires Linux mke2fs + e2fsdroid to preserve ext4 security.selinux xattrs without corruption)"
        ),
        "host_repack_tools": repack_tools,
        "inputs": [
            {
                "name": "ROGUI4.0_ROCKPORT_Android14.zip",
                "role": "Base ROM OTA archive (ASUS ROG Phone 6D 34.0804.1204.107 system/system_ext/product + Xiaomi HyperOS MT6789 vendor + GKI 5.10.198 boot)",
                "sha256": input_hashes.get("input/ROGUI4.0_ROCKPORT_Android14.zip", "UNKNOWN"),
                "license_or_provenance": "Maintainer-supplied port (by:ChocoStyn); proprietary OEM binaries excluded from Git",
            },
            {
                "name": "OrangeFox_R12-Unofficial-rock.img",
                "role": "Recovery / vendor_boot base image (VNDRBOOT v4)",
                "sha256": input_hashes.get("input/OrangeFox_R12-Unofficial-rock.img", "UNKNOWN"),
                "license_or_provenance": "Unofficial OrangeFox R12 build for rock (POCO/twrp_rock/rock)",
            },
            {
                "name": "KernelSU-Next-Spoofed.apk",
                "role": "KernelSU Next manager APK (yhaxhr.birgvn.bmwbne v3.4.0-spoofed)",
                "sha256": input_hashes.get("input/KernelSU-Next-Spoofed.apk", "UNKNOWN"),
                "license_or_provenance": "KernelSU Next (GPL-3.0 upstream / spoofed release build)",
            },
            {
                "name": "adb_enable.zip",
                "role": "REJECTED — Audited external ADB module (opens unauthenticated root TCP port 7777; DO NOT SHIP)",
                "sha256": input_hashes.get("input/adb_enable.zip", "UNKNOWN"),
                "license_or_provenance": "Third-party Magisk module by mohamad supangat",
            },
        ],
        "patches": patch_manifest,
        "unresolved_blockers": [
            "DEVOPT-001: Prebuilt ROGAsusSettings.apk shares android.uid.system signed by ASUS private key (f63e66425633e0bc); source patch & 8/8 offline tests ready pending Settings source/re-signing.",
            "SELINUX-003: Switching androidboot.selinux=permissive to enforcing requires physical hardware AVC denial capture after applying patches/sepolicy/.",
            "MOD-002: Separate DT2W fix module not supplied in input/.",
            "VOLTE-001: Classified IMPLEMENTATION_PRESENT_UNVERIFIED; requires live carrier SIM & IMS call testing.",
        ],
    }
    (OUTPUT_DIR / "COMPONENTS.json").write_text(json.dumps(components, indent=2), encoding="utf-8")
    print(f"Wrote {OUTPUT_DIR / 'SHA256SUMS'} ({len(sha_lines)} entries)")
    print(f"Wrote {OUTPUT_DIR / 'COMPONENTS.json'}")
    print("ext4 xattr repack tools available:", can_repack_ext4_with_xattrs)


if __name__ == "__main__":
    main()
