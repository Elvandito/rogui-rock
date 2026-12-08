"""Deterministically regenerates all ROM unified diffs directly from untouched
extracted/ files using difflib.unified_diff with LF line endings and verifies
every patch with `git apply --check`.
"""

from __future__ import annotations

import difflib
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXT = ROOT / "extracted"
PATCHES = ROOT / "patches"


def make_diff(rel_path: str, orig_lines: list[str], new_lines: list[str]) -> str:
    return "".join(
        difflib.unified_diff(
            orig_lines,
            new_lines,
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            lineterm="\n",
        )
    )


def read_lines(path: Path) -> list[str]:
    return [ln + "\n" for ln in path.read_text("utf-8").splitlines()]


def write_patch(rel_patch: str, content: str) -> None:
    p = PATCHES / rel_patch
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(content.replace("\r\n", "\n").encode("utf-8"))


def main() -> None:
    # 1. patches/sepolicy/vendor_file_contexts.patch
    se_dir = EXT / "vendor" / "etc" / "selinux"
    zf = zipfile.ZipFile(se_dir / "selinux.zip", "r")
    act_fc = [ln + "\n" for ln in (se_dir / "vendor_file_contexts").read_text("utf-8").splitlines()]
    orig_fc = [ln + "\n" for ln in zf.read("vendor_file_contexts").decode("utf-8").splitlines()]
    act_set = {ln.strip() for ln in act_fc if ln.strip() and not ln.strip().startswith("#")}

    # Determine missing types from poco_m5_restored_vendor_types.cil
    restored_types = set()
    for ln in (PATCHES / "sepolicy" / "poco_m5_restored_vendor_types.cil").read_text("utf-8").splitlines():
        if ln.startswith("(type "):
            restored_types.add(ln.split()[1].rstrip(")"))

    new_fc = []
    for ln in act_fc:
        if "/sys/class/leds/vibrator" in ln and "awinic_sysfs" in ln:
            new_fc.append("# Disabled ASUS ROG 6D Awinic override on POCO M5 MTK vibrator:\n")
            new_fc.append("# " + ln)
        else:
            new_fc.append(ln)
    appended = []
    for ln in orig_fc:
        s = ln.strip()
        if not s or s.startswith("#") or s in act_set:
            continue
        toks = s.split()
        if len(toks) >= 2 and ":object_r:" in toks[-1] and toks[-1].split(":")[2] in restored_types:
            appended.append(s + "\n")
    if appended:
        new_fc.append("\n")
        new_fc.append("# Restored POCO M5 Xiaomi/MT6789 vendor file contexts from selinux.zip\n")
        new_fc.extend(appended)
    write_patch("sepolicy/vendor_file_contexts.patch", make_diff("vendor/etc/selinux/vendor_file_contexts", act_fc, new_fc))

    # 2. patches/init/init.rock.nfc.rc.patch
    nfc_orig = read_lines(EXT / "vendor" / "etc" / "init" / "init.rock.nfc.rc")
    nfc_new = [
        ln.replace("mkdir /data/vendor 0777 nfc nfc", "mkdir /data/vendor 0771 root root")
        .replace("mkdir /data/vendor/nfc 0777 nfc nfc", "mkdir /data/vendor/nfc 0770 nfc nfc")
        .replace("mkdir /data/vendor/nfc/param 0777 nfc nfc", "mkdir /data/vendor/nfc/param 0770 nfc nfc")
        .replace("chmod 0777 /dev/nq-nci", "chmod 0660 /dev/nq-nci")
        for ln in nfc_orig
    ]
    write_patch("init/init.rock.nfc.rc.patch", make_diff("vendor/etc/init/init.rock.nfc.rc", nfc_orig, nfc_new))

    # 3. patches/init/init_mt6789_stop_respawn_loops.patch
    mt_orig = read_lines(EXT / "vendor" / "etc" / "init" / "hw" / "init.mt6789.rc")
    mt_new = []
    skip_block = False
    for ln in mt_orig:
        if ln.startswith("service loghidlsysservice /system/bin/loghidlsysservice"):
            skip_block = True
            mt_new.append("# Disabled duplicate stale loghidlsysservice (valid service is in /system_ext/etc/init/loghidlsysservice.rc)\n")
            continue
        if ln.startswith("service displayfeature /system/bin/displayfeature"):
            skip_block = True
            mt_new.append("# Disabled missing MIUI /system/bin/displayfeature respawn loop (vendor displayfeature-hal-1-0 remains active)\n")
            continue
        if skip_block:
            if ln.strip() == "" or ln.startswith("#L19A code for HQ-194194") or ln.startswith("service "):
                skip_block = False
                if ln.startswith("#L19A code for HQ-194194") or ln.startswith("service "):
                    mt_new.append(ln)
                elif ln.strip() == "":
                    mt_new.append(ln)
            continue
        if ln.strip() in (
            "on property:init.svc.surfaceflinger=stopped",
            "stop displayfeature",
            "on property:init.svc.surfaceflinger=running",
            "start displayfeature",
            "on property:init.svc.surfaceflinger=restarting",
        ):
            mt_new.append("# " + ln)
            continue
        mt_new.append(ln)

    conn_orig = read_lines(EXT / "vendor" / "etc" / "init" / "hw" / "init.connectivity.common.rc")
    conn_new = []
    in_lbs = False
    for ln in conn_orig:
        if ln.startswith("service lbs_dbg /system/bin/lbs_dbg"):
            in_lbs = True
            conn_new.append("# Disabled missing /system/bin/lbs_dbg (superseded by /system_ext/bin/lbs_dbg_ext)\n")
            conn_new.append("# " + ln)
            continue
        if in_lbs:
            if ln.startswith(" ") or ln.startswith("\t"):
                conn_new.append("# " + ln)
                continue
            in_lbs = False
        conn_new.append(ln)

    write_patch(
        "init/init_mt6789_stop_respawn_loops.patch",
        make_diff("vendor/etc/init/hw/init.mt6789.rc", mt_orig, mt_new)
        + make_diff("vendor/etc/init/hw/init.connectivity.common.rc", conn_orig, conn_new),
    )

    # 4. patches/vendor/vendor_sku_and_codename_fixes.patch (covers build_rock, build_rock_p, build_stone_p + odm counterparts)
    sku_diffs = []
    for rel, board in (
        ("vendor/build_rock.prop", "rock"),
        ("vendor/build_rock_p.prop", "rock"),
        ("vendor/build_stone_p.prop", "stone"),
        ("vendor/odm/etc/build_rock.prop", None),
        ("vendor/odm/etc/build_rock_p.prop", None),
        ("vendor/odm/etc/build_stone_p.prop", None),
    ):
        orig = read_lines(EXT / rel)
        is_odm = "/odm/" in rel
        p_scope = "odm" if is_odm else "vendor"
        new = []
        for ln in orig:
            if ln.startswith(f"ro.{p_scope}.build.fingerprint="):
                new.append(f"ro.{p_scope}.build.fingerprint=ASUS/WW_AI2203/ASUS_AI2203:14/UP1A.231005.007/31.04.51.63:user/release-keys\n")
            elif ln.startswith(f"ro.product.{p_scope}.brand="):
                new.append(f"ro.product.{p_scope}.brand=ASUS\n")
            elif ln.startswith(f"ro.product.{p_scope}.device="):
                new.append(f"ro.product.{p_scope}.device=ASUS_AI2203\n")
            elif ln.startswith(f"ro.product.{p_scope}.model="):
                new.append(f"ro.product.{p_scope}.model=ASUS_AI2203_D\n")
            elif ln.startswith(f"ro.product.{p_scope}.name="):
                new.append(f"ro.product.{p_scope}.name=WW_AI2203\n")
            elif ln.startswith(f"ro.product.{p_scope}.marketname="):
                new.append(f"ro.product.{p_scope}.marketname=Asus ROG Phone 6D\n")
            elif ln.startswith("ro.product.marketname="):
                new.append("ro.product.marketname=Asus ROG Phone 6D\n")
            elif ln.startswith("ro.build.display.id="):
                new.append("ro.build.display.id=ROCK-AI2203WW\n")
            elif ln.startswith(f"ro.{p_scope}.build.display.id="):
                new.append(f"ro.{p_scope}.build.display.id=UP1A.231005.007\n")
            elif board and ln.startswith("ro.product.board="):
                new.append(f"ro.product.board={board}\n")
            else:
                new.append(ln)
        sku_diffs.append(make_diff(rel, orig, new))
    write_patch("vendor/vendor_sku_and_codename_fixes.patch", "".join(sku_diffs))

    # 5. patches/overlays/product_camera_and_overlay_plan.patch
    prod_orig = read_lines(EXT / "product" / "etc" / "build.prop")
    prod_cam = [ln.replace("ro.com.google.lens.oem_camera_package=com.asus.camera", "ro.com.google.lens.oem_camera_package=com.transsion.camera") for ln in prod_orig]
    write_patch("overlays/product_camera_and_overlay_plan.patch", make_diff("product/etc/build.prop", prod_orig, prod_cam))

    # 6. patches/overlays/product_sf_tuning_cleanup.patch
    sf_drop = {
        "ro.surface_flinger.set_idle_timer_ms=1500",
        "ro.surface_flinger.set_touch_timer_ms=1500",
        "debug.sf.frame_rate_multiple_threshold=120",
        "ro.surface_flinger.enable_frame_rate_override=0",
    }
    prod_sf = [ln for ln in prod_orig if ln.strip() not in sf_drop]
    write_patch("overlays/product_sf_tuning_cleanup.patch", make_diff("product/etc/build.prop", prod_orig, prod_sf))

    # 7. patches/framework/system_fod_and_buildprop.patch
    fod_path = EXT / "system" / "system" / "etc" / "permissions" / "asus.hardware.fingerprint_on_display.xml"
    fod_orig_raw = fod_path.read_text("utf-8")
    fod_new_raw = fod_orig_raw.replace(
        '<feature name="asus.hardware.fingerprint_on_display" />',
        '<!-- Disabled on POCO M5 (rock): side-mounted capacitive sensor -->\n    <unavailable-feature name="asus.hardware.fingerprint_on_display" />',
    )
    tmp_a = ROOT / "extracted" / "_tmp_fod_a"
    tmp_b = ROOT / "extracted" / "_tmp_fod_b"
    tmp_a.write_bytes(fod_orig_raw.encode("utf-8"))
    tmp_b.write_bytes(fod_new_raw.encode("utf-8"))
    gd = subprocess.run(["git", "diff", "--no-index", str(tmp_a), str(tmp_b)], capture_output=True, text=True)
    tmp_a.unlink(missing_ok=True)
    tmp_b.unlink(missing_ok=True)
    fod_diff_lines = []
    for ln in gd.stdout.splitlines(keepends=True):
        if ln.startswith("diff --git ") or ln.startswith("index "):
            continue
        elif ln.startswith("--- "):
            fod_diff_lines.append("--- a/system/etc/permissions/asus.hardware.fingerprint_on_display.xml\n")
        elif ln.startswith("+++ "):
            fod_diff_lines.append("+++ b/system/etc/permissions/asus.hardware.fingerprint_on_display.xml\n")
        else:
            fod_diff_lines.append(ln)
    sys_orig = read_lines(EXT / "system" / "system" / "build.prop")
    sys_new = [("# " + ln if ln.startswith("[buildinfo.sh] ") else ln) for ln in sys_orig]
    write_patch(
        "framework/system_fod_and_buildprop.patch",
        "".join(fod_diff_lines) + make_diff("system/build.prop", sys_orig, sys_new),
    )

    # 8. patches/packages/updater-script-and-metadata.patch
    upd_orig = read_lines(EXT / "images" / "META-INF" / "com" / "google" / "android" / "updater-script")
    upd_new = [
        'getprop("ro.product.device") == "rock" || getprop("ro.build.product") == "rock" || getprop("ro.product.device") == "stone" || getprop("ro.build.product") == "stone" || abort("E3004: This package is for POCO M5 / Redmi 11 Prime 4G (rock/stone) only.");\n',
        "\n",
    ]
    err_code = 3010
    for ln in upd_orig:
        s = ln.strip()
        if s.startswith("package_extract_file(") and "/dev/block/by-name/" in s and "||" not in s:
            target = s.split("/dev/block/by-name/", 1)[1].split('"', 1)[0]
            upd_new.append(f'{s.rstrip(";")} || abort("E{err_code}: Failed to flash {target}.");\n')
            err_code += 1
        else:
            upd_new.append(ln)

    meta_orig = read_lines(EXT / "images" / "META-INF" / "com" / "android" / "metadata")
    meta_new = [
        "anti-rollback-level=0\n",
        "ota-required-cache=0\n",
        "ota-type=BLOCK\n",
        "package-type=full\n",
        "post-build=asus/WW_AI2203/ASUS_AI2203:14/UP1A.231005.007/34.0804.1204.107:user/release-keys\n",
        "post-build-incremental=34.0804.1204.107\n",
        "post-sdk-level=34\n",
        "post-security-patch-level=2025-01-01\n",
        "post-timestamp=1741075756\n",
        "pre-device=rock,stone\n",
    ]
    write_patch(
        "packages/updater-script-and-metadata.patch",
        make_diff("META-INF/com/google/android/updater-script", upd_orig, upd_new)
        + make_diff("META-INF/com/android/metadata", meta_orig, meta_new),
    )

    # Verify all 8 patches with git apply --check!
    checks = [
        ("patches/sepolicy/vendor_file_contexts.patch", EXT),
        ("patches/init/init.rock.nfc.rc.patch", EXT),
        ("patches/init/init_mt6789_stop_respawn_loops.patch", EXT),
        ("patches/vendor/vendor_sku_and_codename_fixes.patch", EXT),
        ("patches/overlays/product_camera_and_overlay_plan.patch", EXT),
        ("patches/overlays/product_sf_tuning_cleanup.patch", EXT),
        ("patches/framework/system_fod_and_buildprop.patch", EXT / "system"),
        ("patches/packages/updater-script-and-metadata.patch", EXT / "images"),
    ]
    all_ok = True
    for p, cwd in checks:
        r = subprocess.run(["git", "apply", "--check", str(ROOT / p)], cwd=str(cwd), capture_output=True, text=True)
        st = "PASS" if r.returncode == 0 else "FAIL"
        if r.returncode != 0:
            all_ok = False
        print(f"[{st}] {p} {r.stderr.strip()}")
    if not all_ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
