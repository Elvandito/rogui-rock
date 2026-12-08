"""Phase 4 — Hardware integration static audit across all board-check subsystems,
VoLTE/IMS stack, Audio/Dirac/MiSound effects, Camera/Flashlight, NFC SKU gating,
Wi-Fi/BT firmware, Charging/Thermal, SD/OTG, Fingerprint, and DT2W.
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "inventory"))
from ext4_reader import Ext4Reader  # noqa: E402

IMAGES_DIR = ROOT / "extracted" / "images"
EXTRACTED_DIR = ROOT / "extracted"
BOOT_DIR = EXTRACTED_DIR / "boot"
REPORTS_DIR = ROOT / "reports"


def collect_all_files() -> dict[str, dict]:
    files: dict[str, dict] = {}
    for part in ("system", "system_ext", "product", "vendor"):
        with Ext4Reader(IMAGES_DIR / f"{part}.img") as er:
            top = {n for n, _, _ in er.list_dir(er.read_inode(2))}
            sar = part == "system" and "system" in top and "init" in top
            for rp, meta, se, lnk in er.walk(""):
                rt = rp if (part == "system" and sar) else (f"/system{rp}" if part == "system" else f"/{part}{rp}")
                files[rt] = {
                    "partition": part,
                    "raw_path": rp,
                    "size": meta.size,
                    "is_reg": meta.is_reg,
                    "is_lnk": meta.is_lnk,
                    "link_target": lnk,
                    "selinux": se,
                }
    return files


def read_rom_file(rt_path: str, files: dict[str, dict]) -> bytes:
    rec = files[rt_path]
    with Ext4Reader(IMAGES_DIR / f"{rec['partition']}.img") as er:
        for rp, meta, _se, _lnk in er.walk(""):
            if rp == rec["raw_path"]:
                return er.read_data(meta)
    return b""


def main() -> None:
    files = collect_all_files()
    all_paths = sorted(files.keys())

    def match_paths(pattern: str) -> list[str]:
        rx = re.compile(pattern, re.I)
        return [p for p in all_paths if rx.search(p)]

    vintf = json.load((REPORTS_DIR / "vintf-audit.json").open("r", encoding="utf-8"))
    apks = json.load((REPORTS_DIR / "apk-manifest-inventory.json").open("r", encoding="utf-8"))

    # 1. Audio & Effects check (check if every library path in audio_effects*.xml exists!)
    audio_effect_xmls = match_paths(r"audio_effects.*\.xml$")
    missing_audio_effect_libs = []
    loaded_audio_effects = []
    for ax in audio_effect_xmls:
        local = EXTRACTED_DIR / files[ax]["partition"] / files[ax]["raw_path"].lstrip("/")
        if not local.exists():
            continue
        try:
            root = ET.fromstring(local.read_text("utf-8", "replace"))
        except ET.ParseError:
            continue
        base_dirs = ["/vendor/lib64/soundfx", "/vendor/lib/soundfx"] if ax.startswith("/vendor") else ["/system/lib64/soundfx", "/system/lib/soundfx"]
        for lib_el in root.findall(".//library"):
            lname = lib_el.attrib.get("name", "")
            lpath = lib_el.attrib.get("path", "")
            if not lpath:
                continue
            found_in = [f"{bd}/{lpath}" for bd in base_dirs if f"{bd}/{lpath}" in files]
            loaded_audio_effects.append({"xml": ax, "name": lname, "file": lpath, "found_paths": found_in})
            if not found_in:
                missing_audio_effect_libs.append({"xml": ax, "name": lname, "file": lpath, "searched": base_dirs})

    # 2. Camera & Flashlight
    camera_libs = match_paths(r"^/vendor/lib64/(hw/camera\.|libmtkcam_module|libcameracustom|libcam\.hal3a)")
    flashlight_kos = [
        p.relative_to(BOOT_DIR).as_posix() for p in BOOT_DIR.rglob("*flashlight*.ko")
    ] + match_paths(r"flashlight.*\.ko$")
    camera_apks = [a for a in apks if "camera" in (a["package"] + a["runtime_path"]).lower()]

    # 3. VoLTE / IMS / RIL audit
    ims_apks = [
        a
        for a in apks
        if any(k in (a["package"] + a["runtime_path"]).lower() for k in ("ims", "wfo", "volte", "telephony", "phone", "carrierconfig"))
    ]
    ril_bins_libs = match_paths(r"(mtkfusionrild|mtk-ril\.so|volte_|wfca|epdg_wod)")
    radio_hals = [
        h
        for doc in vintf["documents"]
        if doc.get("root_tag") == "manifest"
        for h in doc.get("hals", [])
        if any(k in h["name"].lower() for k in ("radio", "ims", "mtkradio", "videotelephony"))
    ]
    # Check what radio/mtkradioex versions ImsService.apk / MtkIms references if present!
    ims_apk_strings: dict[str, list[str]] = {}
    for ia in ims_apks:
        if any(k in ia["package"].lower() for k in ("ims", "wfo")):
            raw_apk = read_rom_file(ia["runtime_path"], files)
            hits = sorted(
                {
                    m.decode("utf-8", "replace")
                    for m in re.findall(rb"vendor\.mediatek\.hardware\.mtkradioex[@.][A-Za-z0-9_.$@]+|android\.hardware\.radio[@.][A-Za-z0-9_.$@]+", raw_apk)
                }
            )
            ims_apk_strings[ia["runtime_path"]] = hits[:40]

    # 4. NFC (check stone_p SKU files + firmware + NfcNci apk)
    nfc_files = match_paths(r"nfc")
    nfc_apks = [a for a in apks if "nfc" in (a["package"] + a["runtime_path"]).lower()]

    # 5. Wi-Fi / Hotspot / BT firmware & configs
    wifi_fw = match_paths(r"^/vendor/firmware/(WIFI|soc|wifi|conn|BT|WMT)")
    tether_overlays = [a for a in apks if any(k in a["runtime_path"].lower() for k in ("wifi", "tether", "networkstack", "connectivity"))]

    # 6. Charging / Power / Thermal
    thermal_files = match_paths(r"thermal|\.tp/")
    power_files = match_paths(r"(mtkpower|power_profile|micharge|fuelgauge|health@)")

    # 7. DT2W / Touch / Fingerprint
    touch_kos = [
        p.relative_to(BOOT_DIR).as_posix() for p in BOOT_DIR.rglob("*.ko") if any(k in p.name.lower() for k in ("touch", "fts", "focal", "nt36", "gt9", "goodix", "ilitek", "himax"))
    ] + match_paths(r"(touch|focal|nt36|goodix|fpc|gf_).*\.ko$")
    fp_files = match_paths(r"(fingerprint|goodix|fpc|biometrics)")
    # Check ASUS touch gesture sysfs/procfs paths in system binaries/libs!
    asus_gesture_refs = []
    for cand in match_paths(r"^/system/(bin/Asus|lib64/libasus|framework/oat/.*Asus)"):
        if files[cand]["size"] <= 4 * 1024 * 1024 and files[cand]["is_reg"]:
            b = read_rom_file(cand, files)
            for m in re.findall(rb"/(?:proc|sys|dev)/[A-Za-z0-9_./-]*(?:gesture|dclick|double_tap|touch|xiaomi-touch)[A-Za-z0-9_./-]*", b):
                asus_gesture_refs.append({"file": cand, "path": m.decode("utf-8", "replace")})

    kcfg = (BOOT_DIR / "kernel.config").read_text("utf-8", "replace") if (BOOT_DIR / "kernel.config").exists() else ""
    kcfg_interesting = [
        ln
        for ln in kcfg.splitlines()
        if any(k in ln for k in ("INPUT_TOUCHSCREEN", "USB_OTG", "TYPEC", "ZRAM", "F2FS", "EROFS", "SELINUX", "MODULES", "MODVERSIONS", "KPROBES", "BPF"))
        and not ln.startswith("#")
    ]

    out = {
        "audio_effect_xmls": audio_effect_xmls,
        "loaded_audio_effects_count": len(loaded_audio_effects),
        "missing_audio_effect_libs": missing_audio_effect_libs,
        "camera_libs_sample": camera_libs[:30],
        "flashlight_kos": flashlight_kos,
        "camera_apks": camera_apks,
        "ims_apks": ims_apks,
        "ims_apk_radio_interface_refs": ims_apk_strings,
        "radio_vintf_hals": radio_hals,
        "ril_bins_libs_sample": ril_bins_libs[:40],
        "nfc_apks": nfc_apks,
        "nfc_files_sample": nfc_files[:40],
        "wifi_bt_firmware": wifi_fw,
        "tether_wifi_overlays": tether_overlays,
        "thermal_files_sample": thermal_files[:35],
        "power_files_sample": power_files[:35],
        "touch_and_fp_kos": touch_kos,
        "fp_files_sample": fp_files[:35],
        "asus_gesture_node_refs": asus_gesture_refs[:30],
        "kernel_config_highlights": kcfg_interesting[:50],
    }
    (REPORTS_DIR / "phase4-summary.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("Phase 4 summary written:")
    print("  missing_audio_effect_libs:", json.dumps(missing_audio_effect_libs))
    print("  ims_apks:", [a["runtime_path"] + " (" + a["package"] + ")" for a in ims_apks])
    print("  ims_apk_radio_interface_refs:", json.dumps(ims_apk_strings, indent=2))
    print("  radio_vintf_hals:", json.dumps(radio_hals, indent=2))
    print("  touch_and_fp_kos:", touch_kos)
    print("  asus_gesture_node_refs:", asus_gesture_refs[:20])


if __name__ == "__main__":
    main()
