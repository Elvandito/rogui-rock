"""Phase 6 — Kernel, root (KernelSU Next), ADB fix module, OrangeFox recovery,
and module compatibility audit.
Produces:
- updated reports/input-sha256.txt
- reports/root-module-audit.csv
- reports/phase6-summary.json
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import struct
import sys
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "audit"))
from audit_phase2_boot_init import parse_avb_footer_and_vbmeta  # noqa: E402
from audit_phase3_security import parse_axml_manifest  # noqa: E402

INPUT_DIR = ROOT / "input"
EXTRACTED_DIR = ROOT / "extracted"
BOOT_DIR = EXTRACTED_DIR / "boot"
IMAGES_DIR = EXTRACTED_DIR / "images"
REPORTS_DIR = ROOT / "reports"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def inspect_adb_enable_zip(path: Path) -> dict:
    with zipfile.ZipFile(path, "r") as zf:
        bad = zf.testzip()
        files = {}
        for zi in zf.infolist():
            if zi.is_dir():
                continue
            raw = zf.read(zi.filename)
            files[zi.filename] = {
                "size": zi.file_size,
                "text": raw.decode("utf-8", errors="replace"),
            }
    return {"crc_ok": bad is None, "file_count": len(files), "files": files}


def inspect_ksu_apk(path: Path) -> dict:
    raw = path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        names = zf.namelist()
        manifest = parse_axml_manifest(zf.read("AndroidManifest.xml")) if "AndroidManifest.xml" in names else {}
        abis = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) >= 3})
        native_libs = sorted([n for n in names if n.startswith("lib/")])
        assets = sorted([n for n in names if n.startswith("assets/")])
        cert_info = []
        for n in names:
            if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")):
                certs = pkcs7.load_der_pkcs7_certificates(zf.read(n))
                for c in certs:
                    cert_info.append(
                        {
                            "block": n,
                            "sha256_16": hashlib.sha256(c.public_bytes(Encoding.DER)).hexdigest()[:16],
                            "subject": c.subject.rfc4514_string(),
                        }
                    )
    return {
        "size_bytes": len(raw),
        "package": manifest.get("package", ""),
        "versionName": manifest.get("versionName", ""),
        "versionCode": manifest.get("versionCode"),
        "minSdkVersion": manifest.get("minSdkVersion"),
        "targetSdkVersion": manifest.get("targetSdkVersion"),
        "sharedUserId": manifest.get("sharedUserId", ""),
        "abis": abis,
        "native_libs": native_libs,
        "assets_sample": assets[:25],
        "certs": cert_info,
        "uses_permissions": manifest.get("uses_permissions", []),
        "exported_unprotected_components": manifest.get("exported_unprotected_components", []),
    }


def inspect_orangefox_img(path: Path) -> dict:
    raw = path.read_bytes()
    magic = raw[:8].decode("ascii", errors="replace")
    ofox_sha = hashlib.sha256(raw).hexdigest()
    vboot_sha = sha256_file(IMAGES_DIR / "vendor_boot.img")
    info: dict[str, object] = {
        "size_bytes": len(raw),
        "sha256": ofox_sha,
        "identical_to_rom_vendor_boot": ofox_sha == vboot_sha,
        "magic": magic,
        "avb": parse_avb_footer_and_vbmeta(path),
    }
    if raw.startswith(b"VNDRBOOT"):
        ver, page, _ka, _ra, vram_sz = struct.unpack_from("<5I", raw, 8)
        cmd = raw[28 : 28 + 2048].split(b"\x00", 1)[0].decode("utf-8", "replace")
        hdr_sz, dtb_sz = struct.unpack_from("<2I", raw, 2096)
        info.update(
            {
                "header_version": ver,
                "page_size": page,
                "vendor_ramdisk_size": vram_sz,
                "dtb_size": dtb_sz,
                "cmdline": cmd,
            }
        )
    return info


def audit_kernel_config() -> dict:
    cfg_path = BOOT_DIR / "kernel.config"
    lines = cfg_path.read_text("utf-8", "replace").splitlines()
    kv: dict[str, str] = {}
    for ln in lines:
        if ln.startswith("CONFIG_") and "=" in ln:
            k, v = ln.split("=", 1)
            kv[k] = v

    keys_of_interest = [
        "CONFIG_ARM64",
        "CONFIG_LOCALVERSION",
        "CONFIG_MODULES",
        "CONFIG_MODVERSIONS",
        "CONFIG_MODULE_SIG",
        "CONFIG_MODULE_SIG_FORCE",
        "CONFIG_KPROBES",
        "CONFIG_OVERLAY_FS",
        "CONFIG_EROFS_FS",
        "CONFIG_F2FS_FS",
        "CONFIG_EXT4_FS",
        "CONFIG_ZRAM",
        "CONFIG_ZSMALLOC",
        "CONFIG_SECURITY_SELINUX",
        "CONFIG_SECURITY_SELINUX_DEVELOP",
        "CONFIG_SECURITY_SELINUX_BOOTPARAM",
        "CONFIG_BPF",
        "CONFIG_BPF_SYSCALL",
        "CONFIG_BPF_JIT",
        "CONFIG_CGROUP_BPF",
        "CONFIG_USB_CONFIGFS",
        "CONFIG_USB_CONFIGFS_F_FS",
        "CONFIG_USB_OTG",
        "CONFIG_KSU",
        "CONFIG_KSU_KPROBES_HOOK",
    ]
    selected = {k: kv.get(k, "NOT_SET") for k in keys_of_interest}

    # Inspect modules.load files in vendor_ramdisk and vendor/lib/modules
    mod_loads = {}
    for ml in sorted((BOOT_DIR / "vendor_ramdisk").rglob("modules.load*")):
        mod_loads["[vendor_ramdisk]/" + ml.relative_to(BOOT_DIR / "vendor_ramdisk").as_posix()] = len(
            ml.read_text("utf-8", "replace").splitlines()
        )
    v_init_gki = EXTRACTED_DIR / "vendor" / "etc" / "init" / "hw" / "init.mtkgki.rc"
    v_insmod_cfgs = sorted(
        [p.relative_to(EXTRACTED_DIR).as_posix() for p in (EXTRACTED_DIR / "vendor").rglob("*insmod*")]
    )

    return {
        "total_enabled_config_options": len(kv),
        "selected_options": selected,
        "modules_load_files": mod_loads,
        "vendor_insmod_files": v_insmod_cfgs,
        "init_mtkgki_rc_present": v_init_gki.exists(),
    }


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # Update reports/input-sha256.txt preserving existing hashes + adding 3 new inputs
    sha_path = REPORTS_DIR / "input-sha256.txt"
    existing_lines = [ln for ln in sha_path.read_text("utf-8").splitlines() if ln.strip()]
    existing_map = {}
    for ln in existing_lines:
        h, rel = ln.split("  ", 1)
        existing_map[rel] = h

    new_inputs = ["input/adb_enable.zip", "input/KernelSU-Next-Spoofed.apk", "input/OrangeFox_R12-Unofficial-rock.img"]
    new_hashes = {}
    for rel in new_inputs:
        p = ROOT / rel
        if p.exists():
            h = sha256_file(p)
            existing_map[rel] = h
            new_hashes[rel] = {"size_bytes": p.stat().st_size, "sha256": h}

    sha_path.write_text(
        "\n".join(f"{h}  {rel}" for rel, h in sorted(existing_map.items())) + "\n", encoding="utf-8"
    )

    adb_mod = inspect_adb_enable_zip(INPUT_DIR / "adb_enable.zip")
    ksu_apk = inspect_ksu_apk(INPUT_DIR / "KernelSU-Next-Spoofed.apk")
    ofox = inspect_orangefox_img(INPUT_DIR / "OrangeFox_R12-Unofficial-rock.img")
    kcfg = audit_kernel_config()
    ksu_cfg_hex = (BOOT_DIR / "ramdisk" / "ksu_config").read_bytes().hex()

    # Write reports/root-module-audit.csv
    rows = [
        {
            "component": "KernelSU LKM (boot.img ramdisk)",
            "source_path": "extracted/boot/ramdisk/{init,kernelsu.ko,ksu_config}",
            "version_or_id": "g1a879d6a866f (vermagic 5.10.252-dirty)",
            "install_mechanism": "boot.img ramdisk ksuinit loads kernelsu.ko then execs init.real",
            "property_or_service_changes": "Manages root/su SELinux domain; paired with /force_debuggable + /adb_debug.prop",
            "conflict_or_risk": "vermagic 5.10.252-dirty vs kernel 5.10.198-android12-9 (relies on GKI KMI modversions); boot.img ramdisk also sets ro.adb.secure=0",
            "uninstall_behavior": "Requires flashing stock/unpatched boot.img without ksuinit/kernelsu.ko",
            "static_status": "FAIL",
        },
        {
            "component": "KernelSU-Next-Spoofed.apk",
            "source_path": "input/KernelSU-Next-Spoofed.apk",
            "version_or_id": f"{ksu_apk['package']} v{ksu_apk['versionName']} (code {ksu_apk['versionCode']})",
            "install_mechanism": "User-installed manager APK (not preinstalled in system/product/vendor)",
            "property_or_service_changes": f"ABIs={';'.join(ksu_apk['abis'])}; targetSdk={ksu_apk['targetSdkVersion']}; certs={len(ksu_apk['certs'])}",
            "conflict_or_risk": "Spoofed package name/signature must match kernelsu.ko manager crown check; unverified offline without live ksud handshake",
            "uninstall_behavior": "Standard Android user app uninstall (does not remove kernelsu.ko from boot.img)",
            "static_status": "UNKNOWN",
        },
        {
            "component": "adb_enable.zip (ADB debugging fix module)",
            "source_path": "input/adb_enable.zip",
            "version_or_id": adb_mod["files"].get("module.prop", {}).get("text", "").replace("\n", " | "),
            "install_mechanism": "KernelSU/Magisk module ZIP",
            "property_or_service_changes": "; ".join(sorted(adb_mod["files"].keys())),
            "conflict_or_risk": "Inspect exact script/prop changes against boot.img adb_debug.prop and vendor persist.sys.usb.config=none",
            "uninstall_behavior": "Remove via KernelSU Next manager or delete /data/adb/modules/<id>",
            "static_status": "UNKNOWN",
        },
        {
            "component": "DT2W fix module",
            "source_path": "NOT_SUPPLIED_IN_INPUT",
            "version_or_id": "UNKNOWN (pending maintainer download)",
            "install_mechanism": "Expected KernelSU/Magisk userspace bridge to /dev/xiaomi-touch or vendor.xiaomi.hardware.touchfeature@1.0-service",
            "property_or_service_changes": "UNKNOWN",
            "conflict_or_risk": "Cannot audit triggers, wakelocks, or uninstall behavior until archive is supplied",
            "uninstall_behavior": "UNKNOWN",
            "static_status": "BLOCKED",
        },
        {
            "component": "OrangeFox_R12-Unofficial-rock.img",
            "source_path": "input/OrangeFox_R12-Unofficial-rock.img",
            "version_or_id": f"VNDRBOOT v{ofox.get('header_version')} (identical_to_rom_vendor_boot={ofox['identical_to_rom_vendor_boot']})",
            "install_mechanism": "Flashed to vendor_boot_a / vendor_boot_b",
            "property_or_service_changes": f"cmdline={ofox.get('cmdline', '')}",
            "conflict_or_risk": "Contains 193 5.10.101 first-stage .ko modules and androidboot.selinux=permissive",
            "uninstall_behavior": "Flash stock vendor_boot.img to restore stock recovery/ramdisk",
            "static_status": "PASS" if ofox["identical_to_rom_vendor_boot"] else "UNKNOWN",
        },
    ]

    with (REPORTS_DIR / "root-module-audit.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(
            cf,
            fieldnames=[
                "component",
                "source_path",
                "version_or_id",
                "install_mechanism",
                "property_or_service_changes",
                "conflict_or_risk",
                "uninstall_behavior",
                "static_status",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    summary = {
        "new_input_hashes": new_hashes,
        "adb_enable_zip": adb_mod,
        "kernelsu_next_apk": ksu_apk,
        "orangefox_img": ofox,
        "kernel_config": kcfg,
        "ksu_config_hex": ksu_cfg_hex,
    }
    (REPORTS_DIR / "phase6-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
