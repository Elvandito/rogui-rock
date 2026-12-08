"""Phase 5 — Framework, UI, RRO overlay, bootanimation, APK, and Developer options
EnableVerboseVendorLoggingPreferenceController -> dumpstate HAL static audit.
Produces:
- reports/overlay-audit.csv
- reports/apk-audit.csv
- reports/phase5-summary.json
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import struct
import sys
import zipfile
from collections import defaultdict
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "inventory"))
sys.path.insert(0, str(ROOT / "tools" / "audit"))
from audit_phase3_security import decode_string_pool, parse_axml_manifest  # noqa: E402
from ext4_reader import Ext4Reader  # noqa: E402

IMAGES_DIR = ROOT / "extracted" / "images"
REPORTS_DIR = ROOT / "reports"


# ---------------- Pure-Python resources.arsc Resource Entry Extractor ---------------- #

RES_TABLE_TYPE = 0x0002
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_SPEC_TYPE = 0x0202
RES_TABLE_TYPE_TYPE = 0x0201


def parse_arsc_resource_names(data: bytes) -> list[str]:
    if len(data) < 12:
        return []
    ctype, hdr_sz, total_sz = struct.unpack_from("<HHI", data, 0)
    if ctype != RES_TABLE_TYPE:
        return []
    pos = hdr_sz
    n = min(len(data), total_sz)
    res_names: set[str] = set()

    while pos + 8 <= n:
        pt, phdr, psz = struct.unpack_from("<HHI", data, pos)
        if psz == 0:
            break
        if pt == RES_TABLE_PACKAGE_TYPE and pos + 288 <= n:
            pkg_chunk = data[pos : pos + psz]
            type_strings_off, _last_pub_type, key_strings_off, _last_pub_key = struct.unpack_from(
                "<IIII", pkg_chunk, 268
            )
            type_names: list[str] = []
            key_names: list[str] = []
            if 0 < type_strings_off < len(pkg_chunk):
                _, _, tsz = struct.unpack_from("<HHI", pkg_chunk, type_strings_off)
                type_names = decode_string_pool(pkg_chunk[type_strings_off : type_strings_off + tsz])
            if 0 < key_strings_off < len(pkg_chunk):
                _, _, ksz = struct.unpack_from("<HHI", pkg_chunk, key_strings_off)
                key_names = decode_string_pool(pkg_chunk[key_strings_off : key_strings_off + ksz])

            sub = phdr
            while sub + 8 <= len(pkg_chunk):
                st, shdr, ssz = struct.unpack_from("<HHI", pkg_chunk, sub)
                if ssz == 0:
                    break
                if st == RES_TABLE_TYPE_TYPE and sub + 20 <= len(pkg_chunk):
                    tid = pkg_chunk[sub + 8]
                    tflags = pkg_chunk[sub + 9]
                    entry_count, entries_start = struct.unpack_from("<II", pkg_chunk, sub + 12)
                    tname = type_names[tid - 1] if 1 <= tid <= len(type_names) else f"type{tid}"
                    is_sparse = bool(tflags & 0x01)
                    is_offset16 = bool(tflags & 0x02)
                    ebase = sub + shdr
                    if not is_sparse:
                        for idx in range(entry_count):
                            if is_offset16:
                                if ebase + idx * 2 + 2 > sub + ssz:
                                    break
                                eoff = struct.unpack_from("<H", pkg_chunk, ebase + idx * 2)[0]
                                if eoff == 0xFFFF:
                                    continue
                                eoff *= 4
                            else:
                                if ebase + idx * 4 + 4 > sub + ssz:
                                    break
                                eoff = struct.unpack_from("<I", pkg_chunk, ebase + idx * 4)[0]
                                if eoff == 0xFFFFFFFF:
                                    continue
                            epos = sub + entries_start + eoff
                            if epos + 8 <= sub + ssz:
                                _esz, eflags, key_idx = struct.unpack_from("<HHI", pkg_chunk, epos)
                                if 0 <= key_idx < len(key_names):
                                    res_names.add(f"{tname}/{key_names[key_idx]}")
                sub += ssz
        pos += psz
    return sorted(res_names)


# ---------------- Pure-Python DEX & VDEX Class/Method Inspector ---------------- #

def parse_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, pos


def extract_dex_slices(blob: bytes) -> list[bytes]:
    slices: list[bytes] = []
    for m in re.finditer(rb"dex\n0[0-9]{2}\x00", blob):
        start = m.start()
        if start + 112 <= len(blob):
            file_size = struct.unpack_from("<I", blob, start + 32)[0]
            endian = struct.unpack_from("<I", blob, start + 40)[0]
            if endian == 0x12345678 and 112 <= file_size <= len(blob) - start:
                slices.append(blob[start : start + file_size])
    return slices


def inspect_dex_for_class(dex: bytes, target_substr: str) -> list[dict]:
    str_size, str_off, type_size, type_off, proto_size, proto_off, field_size, field_off, meth_size, meth_off, cls_size, cls_off = (
        struct.unpack_from("<12I", dex, 56)
    )

    def get_str(idx: int) -> str:
        if not (0 <= idx < str_size):
            return ""
        data_off = struct.unpack_from("<I", dex, str_off + idx * 4)[0]
        _ulen, p = parse_uleb128(dex, data_off)
        end = dex.find(b"\x00", p)
        return dex[p:end].decode("utf-8", "replace")

    def get_type(tidx: int) -> str:
        if not (0 <= tidx < type_size):
            return ""
        sidx = struct.unpack_from("<I", dex, type_off + tidx * 4)[0]
        return get_str(sidx)

    def get_meth(midx: int) -> str:
        if not (0 <= midx < meth_size):
            return ""
        c_idx, p_idx, n_idx = struct.unpack_from("<HHI", dex, meth_off + midx * 8)
        ret_idx = struct.unpack_from("<I", dex, proto_off + p_idx * 12 + 4)[0]
        return f"{get_type(c_idx)}->{get_str(n_idx)}():{get_type(ret_idx)}"

    matches = []
    for i in range(cls_size):
        c_tidx, _acc, sup_tidx, _if_off, src_sidx, _ann_off, cdata_off, _stat_off = struct.unpack_from(
            "<8I", dex, cls_off + i * 32
        )
        cname = get_type(c_tidx)
        if target_substr not in cname:
            continue

        methods_found = []
        if cdata_off != 0:
            p = cdata_off
            sf_sz, p = parse_uleb128(dex, p)
            if_sz, p = parse_uleb128(dex, p)
            dm_sz, p = parse_uleb128(dex, p)
            vm_sz, p = parse_uleb128(dex, p)
            for _ in range(sf_sz + if_sz):
                _, p = parse_uleb128(dex, p)
                _, p = parse_uleb128(dex, p)
            for group_count in (dm_sz, vm_sz):
                m_idx = 0
                for _ in range(group_count):
                    diff, p = parse_uleb128(dex, p)
                    m_idx += diff
                    m_acc, p = parse_uleb128(dex, p)
                    code_off, p = parse_uleb128(dex, p)
                    m_sig = get_meth(m_idx)
                    called_methods = []
                    referenced_strings = []
                    if code_off != 0:
                        insns_size = struct.unpack_from("<I", dex, code_off + 12)[0]
                        insns = dex[code_off + 16 : code_off + 16 + insns_size * 2]
                        ip = 0
                        while ip + 2 <= len(insns):
                            word0 = struct.unpack_from("<H", insns, ip)[0]
                            op = word0 & 0xFF
                            # invoke-virtual..invoke-interface (0x6e..0x72) or invoke-*/range (0x74..0x78)
                            if op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78) and ip + 6 <= len(insns):
                                ref_midx = struct.unpack_from("<H", insns, ip + 2)[0]
                                called_methods.append(get_meth(ref_midx))
                                ip += 6
                            elif op == 0x1A and ip + 4 <= len(insns):  # const-string
                                ref_sidx = struct.unpack_from("<H", insns, ip + 2)[0]
                                referenced_strings.append(get_str(ref_sidx))
                                ip += 4
                            elif op == 0x1B and ip + 6 <= len(insns):  # const-string/jumbo
                                ref_sidx = struct.unpack_from("<I", insns, ip + 2)[0]
                                referenced_strings.append(get_str(ref_sidx))
                                ip += 6
                            else:
                                ip += 2
                    methods_found.append(
                        {
                            "method": m_sig,
                            "access_flags": hex(m_acc),
                            "calls": called_methods,
                            "strings": referenced_strings,
                        }
                    )

        matches.append(
            {
                "class": cname,
                "superclass": get_type(sup_tidx),
                "source_file": get_str(src_sidx) if src_sidx != 0xFFFFFFFF else "",
                "methods": methods_found,
            }
        )
    return matches


def extract_elf_needed_and_strings(elf_bytes: bytes) -> dict:
    needed = [m.decode("utf-8", "replace") for m in re.findall(rb"[A-Za-z0-9_.-]+\.so(?:\.[0-9]+)?", elf_bytes)]
    interesting = [
        m.decode("utf-8", "replace")
        for m in re.findall(rb"[A-Za-z0-9_./:-]*(?:dumpstate|verbose|logging|miui|persist\.|ro\.)[A-Za-z0-9_./:-]*", elf_bytes, re.I)
        if len(m) >= 6
    ]
    return {"so_refs": sorted(set(needed)), "strings": sorted(set(interesting))[:60]}


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    overlay_rows: list[dict] = []
    apk_rows: list[dict] = []
    overlay_by_pkg: dict[str, list[dict]] = defaultdict(list)
    overlay_resources_by_path: dict[str, list[str]] = {}
    bootanims: list[dict] = []
    settings_locations: list[str] = []
    dumpstate_controller_analysis: list[dict] = []
    xiaomi_dumpstate_hal_elf: dict = {}

    for part in ("system", "system_ext", "product", "vendor"):
        with Ext4Reader(IMAGES_DIR / f"{part}.img") as er:
            top = {n for n, _, _ in er.list_dir(er.read_inode(2))}
            sar = part == "system" and "system" in top and "init" in top
            for rp, meta, se, _lnk in er.walk(""):
                if not meta.is_reg:
                    continue
                rt = rp if (part == "system" and sar) else (f"/system{rp}" if part == "system" else f"/{part}{rp}")

                # Check bootanimation.zip
                if rp.endswith("bootanimation.zip"):
                    bbytes = er.read_data(meta)
                    with zipfile.ZipFile(io.BytesIO(bbytes), "r") as bzf:
                        desc = bzf.read("desc.txt").decode("utf-8", "replace") if "desc.txt" in bzf.namelist() else ""
                        compressed_entries = [zi.filename for zi in bzf.infolist() if not zi.is_dir() and zi.compress_type != 0]
                        bootanims.append(
                            {
                                "path": rt,
                                "size_bytes": meta.size,
                                "entry_count": len(bzf.infolist()),
                                "desc_txt": desc,
                                "non_stored_compressed_entries_count": len(compressed_entries),
                                "non_stored_sample": compressed_entries[:10],
                            }
                        )

                # Check Xiaomi dumpstate HAL binary
                if rp == "/bin/hw/android.hardware.dumpstate@1.1-service.xiaomi":
                    xiaomi_dumpstate_hal_elf = extract_elf_needed_and_strings(er.read_data(meta))

                # Check Settings DEX / VDEX for EnableVerboseVendorLoggingPreferenceController
                if ("Settings" in rp and "Overlay" not in rp and "Provider" not in rp) and rp.endswith((".apk", ".vdex")):
                    settings_locations.append(rt)
                    blob = er.read_data(meta)
                    if rp.endswith(".apk"):
                        with zipfile.ZipFile(io.BytesIO(blob), "r") as szf:
                            for dn in szf.namelist():
                                if dn.endswith(".dex"):
                                    for cls_hit in inspect_dex_for_class(szf.read(dn), "VerboseVendorLogging"):
                                        dumpstate_controller_analysis.append({"container": f"{rt}!{dn}", **cls_hit})
                    else:
                        for idx_d, dslice in enumerate(extract_dex_slices(blob)):
                            for cls_hit in inspect_dex_for_class(dslice, "VerboseVendorLogging"):
                                dumpstate_controller_analysis.append({"container": f"{rt}#dex{idx_d}", **cls_hit})

                # Audit APKs and Overlays
                if rp.endswith(".apk"):
                    apk_bytes = er.read_data(meta)
                    try:
                        with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as azf:
                            names = azf.namelist()
                            m = parse_axml_manifest(azf.read("AndroidManifest.xml")) if "AndroidManifest.xml" in names else {}
                            arsc_res = parse_arsc_resource_names(azf.read("resources.arsc")) if "resources.arsc" in names else []
                            abis = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) >= 3})
                            has_dex = any(n.endswith(".dex") for n in names)
                            cert_fp = ""
                            cert_subj = ""
                            for n in names:
                                if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")):
                                    certs = pkcs7.load_der_pkcs7_certificates(azf.read(n))
                                    if certs:
                                        cert_fp = hashlib.sha256(certs[0].public_bytes(Encoding.DER)).hexdigest()[:16]
                                        cert_subj = certs[0].subject.rfc4514_string()
                                        break
                    except Exception as e:
                        m = {"package": f"ERROR:{e}"}
                        arsc_res = []
                        abis = []
                        has_dex = False
                        cert_fp = ""
                        cert_subj = ""

                    pkg = str(m.get("package", ""))
                    otarget = str(m.get("overlay_target", ""))
                    oprio = m.get("overlay_priority")
                    is_ovl = bool(otarget) or "/overlay/" in rt

                    apk_rows.append(
                        {
                            "partition": part,
                            "runtime_path": rt,
                            "package": pkg,
                            "versionName": m.get("versionName", ""),
                            "minSdk": m.get("minSdkVersion"),
                            "targetSdk": m.get("targetSdkVersion"),
                            "sharedUserId": m.get("sharedUserId", ""),
                            "is_priv_app": "/priv-app/" in rt,
                            "is_overlay": is_ovl,
                            "has_embedded_dex": has_dex,
                            "abis": ";".join(abis),
                            "cert_sha256_16": cert_fp,
                            "cert_subject": cert_subj,
                            "uses_perm_count": len(m.get("uses_permissions", [])),
                            "exported_unprotected_count": len(m.get("exported_unprotected_components", [])),
                            "size_bytes": meta.size,
                        }
                    )

                    if is_ovl:
                        overlay_resources_by_path[rt] = arsc_res
                        orec = {
                            "partition": part,
                            "runtime_path": rt,
                            "package": pkg,
                            "targetPackage": otarget,
                            "priority": oprio,
                            "cert_sha256_16": cert_fp,
                            "resource_count": len(arsc_res),
                            "sample_resources": ";".join(arsc_res[:12]),
                        }
                        overlay_rows.append(orec)
                        overlay_by_pkg[pkg].append(orec)

    # Annotate duplicate overlay package collisions in overlay-audit.csv
    for r in overlay_rows:
        r["duplicate_package_count"] = len(overlay_by_pkg[r["package"]])

    with (REPORTS_DIR / "overlay-audit.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(
            cf,
            fieldnames=[
                "partition",
                "runtime_path",
                "package",
                "targetPackage",
                "priority",
                "duplicate_package_count",
                "cert_sha256_16",
                "resource_count",
                "sample_resources",
            ],
        )
        writer.writeheader()
        writer.writerows(overlay_rows)

    with (REPORTS_DIR / "apk-audit.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(
            cf,
            fieldnames=[
                "partition",
                "runtime_path",
                "package",
                "versionName",
                "minSdk",
                "targetSdk",
                "sharedUserId",
                "is_priv_app",
                "is_overlay",
                "has_embedded_dex",
                "abis",
                "cert_sha256_16",
                "cert_subject",
                "uses_perm_count",
                "exported_unprotected_count",
                "size_bytes",
            ],
        )
        writer.writeheader()
        writer.writerows(apk_rows)

    colliding_overlays = {}
    for pkg, items in sorted(overlay_by_pkg.items()):
        if len(items) > 1:
            colliding_overlays[pkg] = [
                {
                    **it,
                    "all_resources": overlay_resources_by_path.get(it["runtime_path"], []),
                }
                for it in items
            ]

    summary = {
        "settings_files_found": settings_locations,
        "dumpstate_controller_bytecode": dumpstate_controller_analysis,
        "xiaomi_dumpstate_hal_elf": xiaomi_dumpstate_hal_elf,
        "total_overlays": len(overlay_rows),
        "colliding_overlay_packages": colliding_overlays,
        "bootanimations": bootanims,
    }
    (REPORTS_DIR / "phase5-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("Settings files:", settings_locations)
    print("Dumpstate controller classes found:", len(dumpstate_controller_analysis))
    print("Colliding overlay packages:", list(colliding_overlays.keys()))
    print("Bootanimations:", json.dumps(bootanims, indent=2))


if __name__ == "__main__":
    main()
