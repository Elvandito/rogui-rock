"""Phase 2 — Boot chain, init, and partition integrity audit.
Produces:
- reports/boot-image-audit.json
- reports/init-audit.csv
- reports/fstab-audit.csv
- reports/phase2-summary.json
"""

from __future__ import annotations

import csv
import json
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "inventory"))
from ext4_reader import Ext4Reader  # noqa: E402

IMAGES_DIR = ROOT / "extracted" / "images"
EXTRACTED_DIR = ROOT / "extracted"
BOOT_DIR = EXTRACTED_DIR / "boot"
REPORTS_DIR = ROOT / "reports"


def align(val: int, page: int) -> int:
    return ((val + page - 1) // page) * page


def parse_avb_footer_and_vbmeta(img_path: Path) -> dict:
    size = img_path.stat().st_size
    with img_path.open("rb") as f:
        head = f.read(256)
        if head[:4] == b"AVB0":
            return parse_vbmeta_bytes(img_path.read_bytes(), size)
        if size >= 64:
            f.seek(size - 64)
            footer = f.read(64)
            if footer[:4] == b"AVBf":
                ver_maj, ver_min, orig_img_size, vbmeta_offset, vbmeta_size = struct.unpack_from(">2I3Q", footer, 4)
                f.seek(vbmeta_offset)
                vb_bytes = f.read(vbmeta_size)
                vb_info = parse_vbmeta_bytes(vb_bytes, vbmeta_size)
                return {
                    "has_avb_footer": True,
                    "footer_version": f"{ver_maj}.{ver_min}",
                    "image_size": size,
                    "original_image_size": orig_img_size,
                    "vbmeta_offset": vbmeta_offset,
                    "vbmeta_size": vbmeta_size,
                    "vbmeta": vb_info,
                }
    return {"has_avb_footer": False, "image_size": size}


def parse_vbmeta_bytes(data: bytes, total_size: int) -> dict:
    if data[:4] != b"AVB0":
        return {"valid": False}
    maj, min_v = struct.unpack_from(">2I", data, 4)
    auth_size, aux_size = struct.unpack_from(">2Q", data, 12)
    alg_type = struct.unpack_from(">I", data, 28)[0]
    hash_off, hash_size, sig_off, sig_size, pubkey_off, pubkey_size, pubkey_meta_off, pubkey_meta_size, desc_off, desc_size = (
        struct.unpack_from(">10Q", data, 32)
    )
    rollback_idx = struct.unpack_from(">Q", data, 112)[0]
    flags = struct.unpack_from(">I", data, 120)[0]
    release_str = data[128:176].split(b"\x00", 1)[0].decode("utf-8", "replace")

    aux_base = 256 + auth_size
    desc_buf = data[aux_base + desc_off : aux_base + desc_off + desc_size]
    pos = 0
    descs = []
    while pos + 16 <= len(desc_buf):
        tag, nbytes = struct.unpack_from(">2Q", desc_buf, pos)
        body = desc_buf[pos + 16 : pos + 16 + nbytes]
        pos += 16 + nbytes
        if tag == 0:  # PROPERTY
            k_len, v_len = struct.unpack_from(">2Q", body, 0)
            k = body[16 : 16 + k_len].decode("utf-8", "replace")
            v = body[16 + k_len + 1 : 16 + k_len + 1 + v_len].decode("utf-8", "replace")
            descs.append({"type": "property", "key": k, "value": v})
        elif tag == 1:  # HASHTREE
            # AvbHashtreeDescriptor is 180 bytes fixed header before partition_name
            tree_ver, img_sz, tree_off, tree_sz, blk_sz, hash_blk_sz, fec_roots, fec_off, fec_sz = struct.unpack_from(
                ">I3Q3I2Q", body, 0
            )
            hash_alg = body[56:88].split(b"\x00", 1)[0].decode("utf-8", "replace")
            part_len, salt_len, root_len, ht_flags = struct.unpack_from(">4I", body, 88)
            # 88 + 16 = 104 + 60 reserved = 164
            part_name = body[164 : 164 + part_len].decode("utf-8", "replace")
            descs.append(
                {
                    "type": "hashtree",
                    "partition_name": part_name,
                    "image_size": img_sz,
                    "hash_algorithm": hash_alg,
                    "flags": ht_flags,
                }
            )
        elif tag == 2:  # HASH
            # AvbHashDescriptor is 116 bytes fixed header before partition_name
            img_sz = struct.unpack_from(">Q", body, 0)[0]
            hash_alg = body[8:40].split(b"\x00", 1)[0].decode("utf-8", "replace")
            part_len, salt_len, digest_len, h_flags = struct.unpack_from(">4I", body, 40)
            # 40 + 16 = 56 + 60 reserved = 116
            part_name = body[116 : 116 + part_len].decode("utf-8", "replace")
            descs.append(
                {
                    "type": "hash",
                    "partition_name": part_name,
                    "image_size": img_sz,
                    "hash_algorithm": hash_alg,
                    "flags": h_flags,
                }
            )
        elif tag == 3:  # KERNEL_CMDLINE
            c_flags, c_len = struct.unpack_from(">2I", body, 0)
            cmdline = body[8 : 8 + c_len].decode("utf-8", "replace")
            descs.append({"type": "kernel_cmdline", "flags": c_flags, "cmdline": cmdline})
        elif tag == 4:  # CHAIN_PARTITION
            # AvbChainPartitionDescriptor: 3*uint32 (12 bytes) + 64 bytes reserved = 76? Wait: 12 + 64 = 76!
            # Wait: let's inspect raw printable ASCII inside body if partition_name at 76 is empty
            rb_loc, part_len, key_len = struct.unpack_from(">3I", body, 0)
            # Order in AvbChainPartitionDescriptor is: rollback_index_location, partition_name_len, public_key_len, reserved[64]!
            part_name = body[76 : 76 + part_len].decode("utf-8", "replace")
            descs.append(
                {
                    "type": "chain_partition",
                    "partition_name": part_name,
                    "rollback_index_location": rb_loc,
                    "public_key_bytes": key_len,
                }
            )
        else:
            descs.append({"type": f"tag_{tag}", "bytes": nbytes})

    return {
        "valid": True,
        "total_bytes": total_size,
        "libavb_version": f"{maj}.{min_v}",
        "algorithm_type": alg_type,
        "pubkey_bytes": pubkey_size,
        "rollback_index": rollback_idx,
        "flags": flags,
        "flags_hex": hex(flags),
        "verification_disabled": bool(flags & 0x2),
        "hashtree_disabled": bool(flags & 0x1),
        "release_string": release_str,
        "descriptors": descs,
    }


def audit_boot_and_kernel() -> dict:
    boot_raw = (IMAGES_DIR / "boot.img").read_bytes()
    k_sz, r_sz, os_ver, hdr_sz = struct.unpack_from("<4I", boot_raw, 8)
    hdr_ver = struct.unpack_from("<I", boot_raw, 40)[0]
    b_cmd = boot_raw[44 : 44 + 1536].split(b"\x00", 1)[0].decode("utf-8", "replace")
    sig_sz = struct.unpack_from("<I", boot_raw, 1580)[0]
    os_raw = os_ver >> 11
    patch_raw = os_ver & 0x7FF
    boot_hdr = {
        "header_version": hdr_ver,
        "header_size": hdr_sz,
        "page_size": 4096,
        "kernel_size": k_sz,
        "ramdisk_size": r_sz,
        "boot_signature_size": sig_sz,
        "os_version": f"{(os_raw >> 14) & 0x7F}.{(os_raw >> 7) & 0x7F}.{os_raw & 0x7F}",
        "os_patch_level": f"{2000 + (patch_raw >> 4):04d}-{patch_raw & 0xF:02d}",
        "cmdline": b_cmd,
    }

    kernel_bin = (BOOT_DIR / "kernel").read_bytes()
    banners = [m.decode("utf-8", "replace") for m in re.findall(rb"Linux version \d+\.\d+[^\x00\n]+", kernel_bin)]
    ksu_strings = sorted(
        {
            m.decode("utf-8", "replace")
            for m in re.findall(rb"[A-Za-z0-9_./-]*ksu[A-Za-z0-9_./-]*|KernelSU[^\x00\n]{0,40}", kernel_bin)
            if len(m) >= 4
        }
    )[:60]

    # Fix vendor_boot v4 struct offset (dtb_addr is uint64_t at offset 2104!)
    vb_raw = (IMAGES_DIR / "vendor_boot.img").read_bytes()
    vb_ver, vb_page, k_addr, r_addr, vram_sz = struct.unpack_from("<5I", vb_raw, 8)
    vb_cmd = vb_raw[28 : 28 + 2048].split(b"\x00", 1)[0].decode("utf-8", "replace")
    tags_addr, board_b = struct.unpack_from("<I16s", vb_raw, 2076)
    vb_hdr_sz, dtb_sz, dtb_addr = struct.unpack_from("<IIQ", vb_raw, 2096)
    tbl_sz, tbl_num, tbl_ent_sz, bcfg_sz = struct.unpack_from("<4I", vb_raw, 2112)

    vram_off = align(vb_hdr_sz, vb_page)
    dtb_off = vram_off + align(vram_sz, vb_page)
    tbl_off = dtb_off + align(dtb_sz, vb_page)
    bcfg_off = tbl_off + align(tbl_sz, vb_page)
    bootconfig_text = vb_raw[bcfg_off : bcfg_off + bcfg_sz].decode("utf-8", "replace") if bcfg_sz else ""

    ramdisk_table = []
    for i in range(tbl_num):
        eo = tbl_off + i * tbl_ent_sz
        rs, ro, rt, rn_b = struct.unpack_from("<3I32s", vb_raw, eo)
        board_id = list(struct.unpack_from("<16I", vb_raw, eo + 44)) if tbl_ent_sz >= 108 else []
        ramdisk_table.append(
            {
                "index": i,
                "ramdisk_size": rs,
                "ramdisk_offset": ro,
                "ramdisk_type": rt,
                "ramdisk_name": rn_b.split(b"\x00", 1)[0].decode("utf-8", "replace"),
                "board_id_nonzero": [x for x in board_id if x != 0],
            }
        )

    # Check kernel modules (.ko) vermagic across vendor_ramdisk and vendor/vendor_dlkm
    ko_vermagics: dict[str, list[str]] = defaultdict(list)
    for ko in (BOOT_DIR / "vendor_ramdisk").rglob("*.ko"):
        kb = ko.read_bytes()
        for vm in re.findall(rb"vermagic=([^\x00]+)", kb):
            ko_vermagics[vm.decode("utf-8", "replace")].append(f"[vendor_ramdisk]/{ko.relative_to(BOOT_DIR / 'vendor_ramdisk').as_posix()}")

    with Ext4Reader(IMAGES_DIR / "vendor.img") as vr:
        for p, meta, _se, _lnk in vr.walk(""):
            if meta.is_reg and p.endswith(".ko"):
                kb = vr.read_data(meta)
                for vm in re.findall(rb"vermagic=([^\x00]+)", kb):
                    ko_vermagics[vm.decode("utf-8", "replace")].append(f"/vendor{p}")

    # Check first_stage_ramdisk AVB keys
    avb_key_dir = BOOT_DIR / "vendor_ramdisk" / "first_stage_ramdisk" / "avb"
    avb_keys_present = sorted([p.name for p in avb_key_dir.glob("*")]) if avb_key_dir.exists() else []

    avb_images = {
        name: parse_avb_footer_and_vbmeta(IMAGES_DIR / name)
        for name in (
            "boot.img",
            "vendor_boot.img",
            "vbmeta.img",
            "vbmeta_system.img",
            "vbmeta_vendor.img",
            "system.img",
            "system_ext.img",
            "product.img",
            "vendor.img",
        )
    }

    return {
        "boot_img": boot_hdr,
        "kernel_banners": banners,
        "kernel_ksu_indicators": ksu_strings,
        "vendor_boot_img": {
            "header_version": vb_ver,
            "header_size": vb_hdr_sz,
            "page_size": vb_page,
            "kernel_addr": hex(k_addr),
            "ramdisk_addr": hex(r_addr),
            "tags_addr": hex(tags_addr),
            "dtb_addr": hex(dtb_addr),
            "vendor_ramdisk_size": vram_sz,
            "dtb_size": dtb_sz,
            "board_name": board_b.split(b"\x00", 1)[0].decode("utf-8", "replace"),
            "cmdline": vb_cmd,
            "bootconfig_size": bcfg_sz,
            "bootconfig": bootconfig_text,
            "vendor_ramdisk_table": ramdisk_table,
            "first_stage_avb_keys": avb_keys_present,
        },
        "kernel_module_vermagics": {k: {"count": len(v), "sample_files": v[:5]} for k, v in ko_vermagics.items()},
        "avb": avb_images,
    }


def build_runtime_file_index() -> dict[str, dict]:
    idx: dict[str, dict] = {}
    for part in ("system", "system_ext", "product", "vendor"):
        with Ext4Reader(IMAGES_DIR / f"{part}.img") as er:
            top = {n for n, _, _ in er.list_dir(er.read_inode(2))}
            sar = part == "system" and "system" in top and "init" in top
            for rp, meta, se, lnk in er.walk(""):
                rt = rp if (part == "system" and sar) else (f"/system{rp}" if part == "system" else f"/{part}{rp}")
                idx[rt] = {
                    "mode": meta.mode,
                    "is_reg": meta.is_reg,
                    "is_lnk": meta.is_lnk,
                    "link_target": lnk,
                    "selinux": se,
                }
    return idx


def resolve_exec(path: str, idx: dict[str, dict]) -> tuple[str, int | None]:
    candidates = [path]
    if path.startswith("/system/system_ext/"):
        candidates.append(path.replace("/system/system_ext/", "/system_ext/", 1))
    elif path.startswith("/system_ext/"):
        candidates.append("/system" + path)
    if path.startswith("/system/product/"):
        candidates.append(path.replace("/system/product/", "/product/", 1))
    elif path.startswith("/product/"):
        candidates.append("/system" + path)
    if path.startswith("/system/vendor/"):
        candidates.append(path.replace("/system/vendor/", "/vendor/", 1))
    if path.startswith("/odm/"):
        candidates.append("/vendor" + path)
    if path.startswith("/bin/"):
        candidates.append("/system" + path)

    for c in candidates:
        if c in idx:
            entry = idx[c]
            return c, entry["mode"]
    if path.startswith("/apex/"):
        return "APEX_RUNTIME", None
    return "MISSING", None


def classify_rc_context(source: str) -> str:
    if "[vendor_ramdisk]" in source:
        return "recovery_or_vendor_ramdisk"
    if "[ramdisk]" in source:
        return "boot_ramdisk"
    base = source.rsplit("/", 1)[-1]
    if base.startswith("factory_init"):
        return "factory_mode"
    if base.startswith("meta_init"):
        return "meta_mode"
    return "normal_boot"


def audit_init_scripts(idx: dict[str, dict]) -> tuple[list[dict], dict]:
    rc_files: list[tuple[str, Path]] = []
    for part in ("system", "system_ext", "product", "vendor"):
        base = EXTRACTED_DIR / part
        top_sys = part == "system" and (base / "system").exists()
        for p in sorted(base.rglob("*.rc")):
            rel = "/" + p.relative_to(base).as_posix()
            rt = rel if top_sys else (f"/system{rel}" if part == "system" else f"/{part}{rel}")
            rc_files.append((rt, p))
    for ram in ("ramdisk", "vendor_ramdisk"):
        rbase = BOOT_DIR / ram
        if rbase.exists():
            for p in sorted(rbase.rglob("*.rc")):
                rc_files.append((f"[{ram}]/{p.relative_to(rbase).as_posix()}", p))

    rc_path_set = {src for src, _ in rc_files}
    findings_rows: list[dict] = []
    services_by_ctx: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    started_services: dict[str, list[str]] = defaultdict(list)

    for src, fpath in rc_files:
        ctx = classify_rc_context(src)
        lines = fpath.read_text("utf-8", "replace").splitlines()
        cur_svc: dict | None = None
        cur_trigger: str | None = None

        for lineno, raw in enumerate(lines, 1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if not raw[0].isspace():
                cur_svc = None
                cur_trigger = None
                if stripped.startswith("import "):
                    imp = stripped.split(None, 1)[1].strip()
                    if "${" in imp:
                        findings_rows.append(
                            {
                                "context": ctx,
                                "type": "import_dynamic",
                                "name_or_target": imp,
                                "source": src,
                                "line": lineno,
                                "status": "DYNAMIC_PROP",
                                "detail": "Runtime property-interpolated import",
                            }
                        )
                    else:
                        resolved, _ = resolve_exec(imp, idx)
                        exists = imp in rc_path_set or resolved != "MISSING"
                        findings_rows.append(
                            {
                                "context": ctx,
                                "type": "import",
                                "name_or_target": imp,
                                "source": src,
                                "line": lineno,
                                "status": "OK" if exists else "MISSING_IMPORT",
                                "detail": resolved if not exists else "present",
                            }
                        )
                elif stripped.startswith("service "):
                    toks = stripped.split()
                    if len(toks) >= 3:
                        cur_svc = {
                            "name": toks[1],
                            "exec_path": toks[2],
                            "source": src,
                            "line": lineno,
                            "context": ctx,
                            "override": False,
                            "disabled": False,
                            "oneshot": False,
                            "class": "default",
                        }
                        services_by_ctx[ctx][toks[1]].append(cur_svc)
                elif stripped.startswith("on "):
                    cur_trigger = stripped[3:].strip()
            else:
                toks = stripped.split()
                kw = toks[0]
                if cur_svc is not None:
                    if kw == "override":
                        cur_svc["override"] = True
                    elif kw == "disabled":
                        cur_svc["disabled"] = True
                    elif kw == "oneshot":
                        cur_svc["oneshot"] = True
                    elif kw == "class" and len(toks) >= 2:
                        cur_svc["class"] = " ".join(toks[1:])
                elif cur_trigger is not None:
                    if kw in ("start", "restart") and len(toks) >= 2:
                        started_services[toks[1]].append(f"{src}:{lineno}")
                    elif kw in ("exec", "exec_background", "exec_start"):
                        # Find first absolute path token
                        exec_bins = [t for t in toks[1:] if t.startswith("/")]
                        if exec_bins:
                            eb = exec_bins[0]
                            res, mode = resolve_exec(eb, idx)
                            status = "OK"
                            if res == "MISSING":
                                status = "MISSING_EXEC_BINARY"
                            elif mode is not None and (mode & 0o111) == 0:
                                status = "NON_EXECUTABLE_MODE"
                            if status != "OK":
                                findings_rows.append(
                                    {
                                        "context": ctx,
                                        "type": kw,
                                        "name_or_target": eb,
                                        "source": src,
                                        "line": lineno,
                                        "status": status,
                                        "detail": f"trigger='{cur_trigger}' mode={oct(mode) if mode else 'N/A'}",
                                    }
                                )

    restart_loop_risks = []
    normal_svcs = services_by_ctx["normal_boot"]
    for sname, defs in sorted(normal_svcs.items()):
        has_unmarked_dup = len(defs) > 1 and not any(d["override"] for d in defs[1:])
        for d in defs:
            res, mode = resolve_exec(d["exec_path"], idx)
            statuses = []
            if res == "MISSING":
                statuses.append("MISSING_BINARY")
                if not d["oneshot"] and (not d["disabled"] or sname in started_services):
                    statuses.append("RESTART_LOOP_RISK")
                    restart_loop_risks.append({**d, "explicit_starts": started_services.get(sname, [])})
            elif mode is not None and (mode & 0o111) == 0:
                statuses.append("NON_EXECUTABLE_MODE")
            if has_unmarked_dup:
                statuses.append("DUPLICATE_NO_OVERRIDE")
            elif len(defs) > 1 and d["override"]:
                statuses.append("OVERRIDES_BASE_SERVICE")
            findings_rows.append(
                {
                    "context": "normal_boot",
                    "type": "service",
                    "name_or_target": f"{sname} ({d['exec_path']})",
                    "source": d["source"],
                    "line": d["line"],
                    "status": "|".join(statuses) if statuses else "OK",
                    "detail": f"class={d['class']} disabled={d['disabled']} oneshot={d['oneshot']} override={d['override']} mode={oct(mode) if mode else res}",
                }
            )

    # Check start/restart calls to undefined normal_boot services
    undefined_starts = []
    for sname, callers in sorted(started_services.items()):
        normal_callers = [c for c in callers if classify_rc_context(c.split(":", 1)[0]) == "normal_boot"]
        if normal_callers and sname not in normal_svcs:
            undefined_starts.append({"service": sname, "callers": normal_callers})
            for c in normal_callers:
                c_src, c_ln = c.rsplit(":", 1)
                findings_rows.append(
                    {
                        "context": "normal_boot",
                        "type": "start_undefined",
                        "name_or_target": sname,
                        "source": c_src,
                        "line": int(c_ln),
                        "status": "UNDEFINED_SERVICE",
                        "detail": "start/restart targets service not defined in normal_boot rc files",
                    }
                )

    with (REPORTS_DIR / "init-audit.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(
            cf, fieldnames=["context", "type", "name_or_target", "source", "line", "status", "detail"]
        )
        writer.writeheader()
        writer.writerows(findings_rows)

    return findings_rows, {
        "rc_file_count": len(rc_files),
        "restart_loop_risks": restart_loop_risks,
        "undefined_service_starts": undefined_starts,
        "missing_imports": [r for r in findings_rows if r["status"] == "MISSING_IMPORT"],
        "duplicate_no_override": [r for r in findings_rows if "DUPLICATE_NO_OVERRIDE" in r["status"]],
        "overrides": [r for r in findings_rows if "OVERRIDES_BASE_SERVICE" in r["status"]],
    }


def audit_fstabs_and_packaging() -> tuple[list[dict], dict]:
    op_lines = (IMAGES_DIR / "dynamic_partitions_op_list").read_text("utf-8").splitlines()
    dyn_sizes: dict[str, int] = {}
    group_max = 0
    for ln in op_lines:
        toks = ln.strip().split()
        if not toks or toks[0].startswith("#"):
            continue
        if toks[0] == "add_group" and len(toks) >= 3:
            group_max = int(toks[2])
        elif toks[0] == "resize" and len(toks) >= 3:
            dyn_sizes[toks[1]] = int(toks[2])

    img_actual = {p: (IMAGES_DIR / f"{p}.img").stat().st_size for p in ("system", "system_ext", "product", "vendor")}

    fstab_sources = [
        ("[vendor_ramdisk]/first_stage_ramdisk/fstab.mt6789", BOOT_DIR / "vendor_ramdisk" / "first_stage_ramdisk" / "fstab.mt6789"),
        ("/vendor/etc/fstab.mt6789", EXTRACTED_DIR / "vendor" / "etc" / "fstab.mt6789"),
        ("/vendor/etc/fstab.emmc", EXTRACTED_DIR / "vendor" / "etc" / "fstab.emmc"),
        ("/vendor/etc/fstab.enableswap", EXTRACTED_DIR / "vendor" / "etc" / "fstab.enableswap"),
        ("/system/etc/fstab.postinstall", EXTRACTED_DIR / "system" / "system" / "etc" / "fstab.postinstall"),
    ]

    rows: list[dict] = []
    for label, fpath in fstab_sources:
        if not fpath.exists():
            continue
        for lineno, raw in enumerate(fpath.read_text("utf-8", "replace").splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            toks = s.split()
            if len(toks) < 5:
                continue
            src, mnt, fstype, mnt_flags, fs_flags = toks[0], toks[1], toks[2], toks[3], " ".join(toks[4:])
            is_logical = "logical" in fs_flags
            in_op_list = (src in dyn_sizes) if is_logical else "N/A"
            note = "OK"
            if is_logical and src not in dyn_sizes:
                note = "OPTIONAL_NOFAIL_NOT_IN_ZIP" if "nofail" in fs_flags else "MISSING_FROM_DYNAMIC_OP_LIST"
            if mnt == "/data":
                if "fileencryption=" in fs_flags:
                    note = "FBE_FORCED_ENCRYPTION"
                elif "fileencryptable=" in fs_flags:
                    note = "DFE_ENCRYPTABLE_NOT_FORCED"
            rows.append(
                {
                    "fstab_source": label,
                    "line": lineno,
                    "blk_device": src,
                    "mount_point": mnt,
                    "fs_type": fstype,
                    "mount_flags": mnt_flags,
                    "fs_mgr_flags": fs_flags,
                    "is_logical": is_logical,
                    "in_dynamic_op_list": in_op_list,
                    "audit_note": note,
                }
            )

    with (REPORTS_DIR / "fstab-audit.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(
            cf,
            fieldnames=[
                "fstab_source",
                "line",
                "blk_device",
                "mount_point",
                "fs_type",
                "mount_flags",
                "fs_mgr_flags",
                "is_logical",
                "in_dynamic_op_list",
                "audit_note",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    # Audit updater-script
    updater_text = (IMAGES_DIR / "META-INF" / "com" / "google" / "android" / "updater-script").read_text("utf-8")
    unchecked_extracts = []
    for lineno, ln in enumerate(updater_text.splitlines(), 1):
        if "package_extract_file(" in ln and "/dev/block/" in ln and "||" not in ln and "assert(" not in ln:
            unchecked_extracts.append({"line": lineno, "statement": ln.strip()})

    has_device_assert = "getprop(" in updater_text

    return rows, {
        "dynamic_group_max_bytes": group_max,
        "dynamic_resized_sum_bytes": sum(dyn_sizes.values()),
        "dynamic_op_list_sizes": dyn_sizes,
        "reconstructed_img_sizes": img_actual,
        "sizes_match_exactly": dyn_sizes == img_actual,
        "updater_has_device_assert": has_device_assert,
        "updater_unchecked_raw_writes": unchecked_extracts,
    }


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    boot_report = audit_boot_and_kernel()
    (REPORTS_DIR / "boot-image-audit.json").write_text(json.dumps(boot_report, indent=2), encoding="utf-8")

    idx = build_runtime_file_index()
    _init_rows, init_summary = audit_init_scripts(idx)
    _fstab_rows, fstab_summary = audit_fstabs_and_packaging()

    phase2_summary = {
        "kernel_banners": boot_report["kernel_banners"],
        "kernel_ksu_indicators": boot_report["kernel_ksu_indicators"],
        "vendor_boot_header": boot_report["vendor_boot_img"],
        "kernel_module_vermagics": boot_report["kernel_module_vermagics"],
        "init_summary": init_summary,
        "fstab_and_packaging_summary": fstab_summary,
    }
    (REPORTS_DIR / "phase2-summary.json").write_text(json.dumps(phase2_summary, indent=2), encoding="utf-8")
    print(json.dumps(phase2_summary, indent=2))


if __name__ == "__main__":
    main()
