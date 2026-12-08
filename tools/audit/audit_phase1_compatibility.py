"""Phase 1 — Port architecture and compatibility audit.
Inspects system.img, system_ext.img, product.img, vendor.img (via Ext4Reader)
and unpacked boot/vendor_boot ramdisks to produce:
- reports/property-audit.csv
- reports/vintf-audit.json
- reports/service-audit.csv
- reports/phase1-summary.json
and extracts text/config/XML/init/fstab/sepolicy files into extracted/<partition>/.
"""

from __future__ import annotations

import csv
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "inventory"))
from ext4_reader import Ext4Reader  # noqa: E402

IMAGES_DIR = ROOT / "extracted" / "images"
EXTRACTED_DIR = ROOT / "extracted"
REPORTS_DIR = ROOT / "reports"

PARTITIONS = ("system", "system_ext", "product", "vendor")
EXTRACT_EXTS = (".prop", ".rc", ".xml", ".conf", ".cfg", ".json", ".cil", ".txt", ".sh")
EXTRACT_NAMES = (
    "fstab",
    "file_contexts",
    "service_contexts",
    "property_contexts",
    "hwservice_contexts",
    "vndservice_contexts",
    "seapp_contexts",
    "sepolicy",
    "plat_sepolicy_vers.txt",
)


def should_extract_config(path: str, size: int) -> bool:
    if size > 16 * 1024 * 1024:
        return False
    base = path.rsplit("/", 1)[-1]
    if base.endswith(EXTRACT_EXTS):
        return True
    for token in EXTRACT_NAMES:
        if token in base:
            return True
    if "/vintf/" in path or "/init/" in path or "/permissions/" in path or "/selinux/" in path:
        return True
    return False


def parse_avb_descriptors(img_path: Path) -> dict:
    data = img_path.read_bytes()
    if data[:4] != b"AVB0":
        return {"valid": False}
    auth_size, aux_size = struct.unpack_from(">2Q", data, 12)
    alg_type = struct.unpack_from(">I", data, 28)[0]
    descriptors_size = struct.unpack_from(">Q", data, 48)[0]
    flags = struct.unpack_from(">I", data, 120)[0]
    release_str = data[128:176].split(b"\x00", 1)[0].decode("utf-8", "replace")

    aux_off = 256 + auth_size
    desc_buf = data[aux_off : aux_off + descriptors_size]
    pos = 0
    descs = []
    while pos + 16 <= len(desc_buf):
        tag, num_bytes_following = struct.unpack_from(">2Q", desc_buf, pos)
        body = desc_buf[pos + 16 : pos + 16 + num_bytes_following]
        pos += 16 + num_bytes_following
        d_info: dict[str, object] = {"tag": tag, "body_bytes": num_bytes_following}
        if tag == 0:  # AVB_DESCRIPTOR_TAG_PROPERTY
            k_len, v_len = struct.unpack_from(">2Q", body, 0)
            key = body[16 : 16 + k_len].decode("utf-8", "replace")
            val = body[16 + k_len + 1 : 16 + k_len + 1 + v_len].decode("utf-8", "replace")
            d_info.update({"type": "property", "key": key, "value": val})
        elif tag == 1:  # HASHTREE
            part_len = struct.unpack_from(">I", body, 28)[0]
            part_name = body[164 : 164 + part_len].decode("utf-8", "replace")
            d_info.update({"type": "hashtree", "partition_name": part_name})
        elif tag == 2:  # HASH
            image_size = struct.unpack_from(">Q", body, 0)[0]
            hash_alg = body[8:40].split(b"\x00", 1)[0].decode("utf-8", "replace")
            part_len = struct.unpack_from(">I", body, 40)[0]
            part_name = body[52 : 52 + part_len].decode("utf-8", "replace")
            d_info.update({"type": "hash", "partition_name": part_name, "image_size": image_size, "hash_alg": hash_alg})
        elif tag == 3:  # KERNEL_CMDLINE
            flags_cmd, cmd_len = struct.unpack_from(">2I", body, 0)
            cmdline = body[8 : 8 + cmd_len].decode("utf-8", "replace")
            d_info.update({"type": "kernel_cmdline", "flags": flags_cmd, "cmdline": cmdline})
        elif tag == 4:  # CHAIN_PARTITION
            rollback_slot, key_len, part_len = struct.unpack_from(">3I", body, 0)
            part_name = body[76 : 76 + part_len].decode("utf-8", "replace")
            d_info.update(
                {"type": "chain_partition", "partition_name": part_name, "rollback_index_location": rollback_slot}
            )
        descs.append(d_info)

    return {
        "valid": True,
        "algorithm_type": alg_type,
        "flags": flags,
        "flags_hex": hex(flags),
        "release_string": release_str,
        "descriptors": descs,
    }


def normalize_runtime_path(part: str, raw_path: str, system_is_sar: bool) -> str:
    if part == "system":
        if system_is_sar:
            return raw_path
        return f"/system{raw_path}"
    return f"/{part}{raw_path}"


def parse_props_text(text: str, source_label: str) -> list[dict]:
    rows = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("import "):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            rows.append(
                {
                    "key": k.strip(),
                    "value": v.strip(),
                    "source": source_label,
                    "line": lineno,
                }
            )
    return rows


def parse_rc_services(text: str, source_label: str) -> list[dict]:
    services = []
    cur: dict | None = None
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            if stripped.startswith("service "):
                tokens = stripped.split()
                if len(tokens) >= 3:
                    cur = {
                        "name": tokens[1],
                        "exec_path": tokens[2],
                        "args": " ".join(tokens[3:]),
                        "source": source_label,
                        "line": lineno,
                        "class": "",
                        "user": "",
                        "group": "",
                        "seclabel": "",
                        "disabled": False,
                        "oneshot": False,
                    }
                    services.append(cur)
                else:
                    cur = None
            else:
                cur = None
        elif cur is not None:
            tokens = stripped.split()
            kw = tokens[0]
            if kw == "class" and len(tokens) >= 2:
                cur["class"] = " ".join(tokens[1:])
            elif kw == "user" and len(tokens) >= 2:
                cur["user"] = tokens[1]
            elif kw == "group" and len(tokens) >= 2:
                cur["group"] = " ".join(tokens[1:])
            elif kw == "seclabel" and len(tokens) >= 2:
                cur["seclabel"] = tokens[1]
            elif kw == "disabled":
                cur["disabled"] = True
            elif kw == "oneshot":
                cur["oneshot"] = True
    return services


def parse_vintf_xml(xml_text: str, source_label: str) -> dict | None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return {"source": source_label, "parse_error": str(e)}
    tag = root.tag
    if tag not in ("manifest", "compatibility-matrix"):
        return None
    vtype = root.attrib.get("type", "")
    level = root.attrib.get("level", "") or root.attrib.get("target-level", "")
    hals = []
    for hal_el in root.findall("hal"):
        fmt = hal_el.attrib.get("format", "hidl")
        optional = hal_el.attrib.get("optional", "false")
        max_level = hal_el.attrib.get("max-level", "")
        name = (hal_el.findtext("name") or "").strip()
        transport_el = hal_el.find("transport")
        transport = (transport_el.text or "").strip() if transport_el is not None else ""
        versions = [(v.text or "").strip() for v in hal_el.findall("version")]
        fqnames = [(fq.text or "").strip() for fq in hal_el.findall("fqname")]
        interfaces = []
        for iface in hal_el.findall("interface"):
            iname = (iface.findtext("name") or "").strip()
            insts = [(ins.text or "").strip() for ins in iface.findall("instance")]
            interfaces.append({"name": iname, "instances": insts})
        hals.append(
            {
                "name": name,
                "format": fmt,
                "optional": optional,
                "max_level": max_level,
                "transport": transport,
                "versions": versions,
                "interfaces": interfaces,
                "fqnames": fqnames,
            }
        )
    sepolicy_ver = (root.findtext("sepolicy/version") or "").strip()
    kernel_reqs = [k.attrib.get("version", "") for k in root.findall("kernel")]
    vndk_vers = [(v.findtext("version") or "").strip() for v in root.findall("vendor-ndk")]
    return {
        "source": source_label,
        "root_tag": tag,
        "type": vtype,
        "level_or_target_level": level,
        "sepolicy_version": sepolicy_ver,
        "vndk_versions": vndk_vers,
        "kernel_versions": kernel_reqs,
        "hal_count": len(hals),
        "hals": hals,
    }


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    runtime_files: dict[str, dict] = {}
    all_props: list[dict] = []
    all_services: list[dict] = []
    vintf_docs: list[dict] = []
    apks: list[dict] = []
    xml_errors: list[dict] = []
    hardware_features: list[dict] = []
    fstabs: list[dict] = []
    part_stats: dict[str, dict] = {}

    for part in PARTITIONS:
        img_path = IMAGES_DIR / f"{part}.img"
        out_root = EXTRACTED_DIR / part
        out_root.mkdir(parents=True, exist_ok=True)
        with Ext4Reader(img_path) as reader:
            top_names = {n for n, _, _ in reader.list_dir(reader.read_inode(2))}
            system_is_sar = part == "system" and "system" in top_names and "init" in top_names
            count = 0
            extracted_count = 0
            for raw_path, meta, selinux, link_target in reader.walk(""):
                count += 1
                rt_path = normalize_runtime_path(part, raw_path, system_is_sar)
                rec = {
                    "partition": part,
                    "raw_path": raw_path,
                    "mode": f"0o{meta.mode:06o}",
                    "uid": meta.uid,
                    "gid": meta.gid,
                    "size": meta.size,
                    "selinux": selinux,
                    "is_dir": meta.is_dir,
                    "is_reg": meta.is_reg,
                    "is_lnk": meta.is_lnk,
                    "link_target": link_target,
                }
                runtime_files[rt_path] = rec

                if meta.is_reg and raw_path.endswith(".apk"):
                    apks.append({"partition": part, "runtime_path": rt_path, "size": meta.size, "selinux": selinux})

                if meta.is_reg and should_extract_config(raw_path, meta.size):
                    data = reader.read_data(meta)
                    dest = out_root / raw_path.lstrip("/")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
                    extracted_count += 1

                    text = data.decode("utf-8", errors="replace")
                    if raw_path.endswith(".prop"):
                        all_props.extend(parse_props_text(text, rt_path))
                    if raw_path.endswith(".rc"):
                        all_services.extend(parse_rc_services(text, rt_path))
                    if "/fstab" in raw_path:
                        fstabs.append({"source": rt_path, "content": text})
                    if raw_path.endswith(".xml"):
                        # Skip binary AXML inside overlay/res if any, check XML header/start
                        stripped = data.lstrip()
                        if stripped.startswith(b"<"):
                            try:
                                root_el = ET.fromstring(text)
                                if "/vintf/" in raw_path or "manifest" in raw_path or "compatibility_matrix" in raw_path:
                                    vdoc = parse_vintf_xml(text, rt_path)
                                    if vdoc:
                                        vintf_docs.append(vdoc)
                                if "/permissions/" in raw_path or "/sysconfig/" in raw_path:
                                    for feat in root_el.findall("feature"):
                                        fname = feat.attrib.get("name", "")
                                        if fname:
                                            hardware_features.append(
                                                {
                                                    "name": fname,
                                                    "version": feat.attrib.get("version", ""),
                                                    "source": rt_path,
                                                }
                                            )
                            except ET.ParseError as e:
                                xml_errors.append({"source": rt_path, "error": str(e)})

            part_stats[part] = {
                "volume_name": reader.volume_name,
                "last_mounted": reader.last_mounted,
                "system_as_root": system_is_sar,
                "total_entries": count,
                "extracted_config_files": extracted_count,
            }

    # Also inspect unpacked boot & vendor_boot ramdisks
    for ram_name in ("ramdisk", "vendor_ramdisk"):
        ram_dir = EXTRACTED_DIR / "boot" / ram_name
        if not ram_dir.exists():
            continue
        for p in sorted(ram_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = "/" + p.relative_to(ram_dir).as_posix()
            src_label = f"[{ram_name}]{rel}"
            if p.suffix == ".prop" or p.name.startswith("prop."):
                all_props.extend(parse_props_text(p.read_text("utf-8", "replace"), src_label))
            if p.suffix == ".rc":
                all_services.extend(parse_rc_services(p.read_text("utf-8", "replace"), src_label))
            if p.name.startswith("fstab."):
                fstabs.append({"source": src_label, "content": p.read_text("utf-8", "replace")})

    # Resolve symlink aliases for /system_ext, /product, /vendor, /odm when checking service paths
    def path_exists_in_rom(exec_path: str) -> tuple[bool, str]:
        if exec_path in runtime_files:
            return True, exec_path
        aliases = []
        if exec_path.startswith("/system/system_ext/"):
            aliases.append(exec_path.replace("/system/system_ext/", "/system_ext/", 1))
        elif exec_path.startswith("/system_ext/"):
            aliases.append("/system" + exec_path)
        if exec_path.startswith("/system/product/"):
            aliases.append(exec_path.replace("/system/product/", "/product/", 1))
        elif exec_path.startswith("/product/"):
            aliases.append("/system" + exec_path)
        if exec_path.startswith("/system/vendor/"):
            aliases.append(exec_path.replace("/system/vendor/", "/vendor/", 1))
        if exec_path.startswith("/odm/"):
            aliases.append("/vendor" + exec_path)
        if exec_path.startswith("/bin/") or exec_path.startswith("/apex/"):
            aliases.append("/system" + exec_path)
        for al in aliases:
            if al in runtime_files:
                return True, al
        if exec_path.startswith("/apex/"):
            return False, "APEX_RUNTIME_MOUNT"
        return False, "MISSING"

    # Write reports/property-audit.csv
    key_map: dict[str, list[dict]] = defaultdict(list)
    for r in all_props:
        key_map[r["key"]].append(r)

    with (REPORTS_DIR / "property-audit.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["key", "value", "source", "line", "duplicate_count", "conflict"])
        for r in all_props:
            occurrences = key_map[r["key"]]
            distinct_vals = {x["value"] for x in occurrences}
            writer.writerow(
                [
                    r["key"],
                    r["value"],
                    r["source"],
                    r["line"],
                    len(occurrences),
                    "YES" if len(distinct_vals) > 1 else "NO",
                ]
            )

    # Write reports/service-audit.csv
    svc_map: dict[str, list[dict]] = defaultdict(list)
    for s in all_services:
        svc_map[s["name"]].append(s)

    missing_services = []
    duplicate_services = []
    with (REPORTS_DIR / "service-audit.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(
            [
                "name",
                "exec_path",
                "exec_exists",
                "resolved_path",
                "source",
                "line",
                "class",
                "user",
                "group",
                "seclabel",
                "disabled",
                "oneshot",
                "duplicate_count",
            ]
        )
        for s in all_services:
            exists, resolved = path_exists_in_rom(s["exec_path"])
            dup_cnt = len(svc_map[s["name"]])
            s["exec_exists"] = exists
            s["resolved_path"] = resolved
            s["duplicate_count"] = dup_cnt
            if not exists and resolved != "APEX_RUNTIME_MOUNT":
                missing_services.append(s)
            if dup_cnt > 1:
                duplicate_services.append(s)
            writer.writerow(
                [
                    s["name"],
                    s["exec_path"],
                    "YES" if exists else ("APEX" if resolved == "APEX_RUNTIME_MOUNT" else "NO"),
                    resolved,
                    s["source"],
                    s["line"],
                    s["class"],
                    s["user"],
                    s["group"],
                    s["seclabel"],
                    s["disabled"],
                    s["oneshot"],
                    dup_cnt,
                ]
            )

    # VINTF cross-check: device manifests vs framework compatibility matrices
    device_manifests = [d for d in vintf_docs if d.get("root_tag") == "manifest" and d.get("type") == "device"]
    fw_manifests = [d for d in vintf_docs if d.get("root_tag") == "manifest" and d.get("type") == "framework"]
    fw_matrices = [d for d in vintf_docs if d.get("root_tag") == "compatibility-matrix" and d.get("type") == "framework"]
    dev_matrices = [d for d in vintf_docs if d.get("root_tag") == "compatibility-matrix" and d.get("type") == "device"]

    target_fcm_level = ""
    for dm in device_manifests:
        if dm.get("level_or_target_level"):
            target_fcm_level = dm["level_or_target_level"]
            break

    provided_device_hals: dict[str, list[dict]] = defaultdict(list)
    for dm in device_manifests:
        for h in dm.get("hals", []):
            provided_device_hals[h["name"]].append({"source": dm["source"], **h})

    provided_fw_hals: dict[str, list[dict]] = defaultdict(list)
    for fm in fw_manifests:
        for h in fm.get("hals", []):
            provided_fw_hals[h["name"]].append({"source": fm["source"], **h})

    matching_fcm = [m for m in fw_matrices if m.get("level_or_target_level") in ("", target_fcm_level)]
    missing_required_device_hals = []
    for m in matching_fcm:
        for h in m.get("hals", []):
            if h.get("optional") == "false" and h["name"] not in provided_device_hals:
                missing_required_device_hals.append({"matrix": m["source"], "level": m.get("level_or_target_level"), **h})

    missing_required_fw_hals = []
    for m in dev_matrices:
        for h in m.get("hals", []):
            if h.get("optional") == "false" and h["name"] not in provided_fw_hals:
                missing_required_fw_hals.append({"matrix": m["source"], **h})

    dumpstate_hals = {
        "device_manifests": provided_device_hals.get("android.hardware.dumpstate", []),
        "framework_matrices": [
            {"matrix": m["source"], "level": m.get("level_or_target_level"), **h}
            for m in fw_matrices
            for h in m.get("hals", [])
            if h["name"] == "android.hardware.dumpstate"
        ],
    }

    vintf_report = {
        "target_fcm_level": target_fcm_level,
        "document_count": len(vintf_docs),
        "device_manifest_sources": [d["source"] for d in device_manifests],
        "framework_manifest_sources": [d["source"] for d in fw_manifests],
        "framework_matrix_sources": [
            {"source": d["source"], "level": d.get("level_or_target_level")} for d in fw_matrices
        ],
        "device_matrix_sources": [d["source"] for d in dev_matrices],
        "provided_device_hal_names": sorted(provided_device_hals.keys()),
        "provided_framework_hal_names": sorted(provided_fw_hals.keys()),
        "missing_required_device_hals_at_target_level": missing_required_device_hals,
        "missing_required_framework_hals": missing_required_fw_hals,
        "dumpstate_hal_audit": dumpstate_hals,
        "documents": vintf_docs,
    }
    (REPORTS_DIR / "vintf-audit.json").write_text(json.dumps(vintf_report, indent=2), encoding="utf-8")

    # AVB summary
    avb_summary = {
        name: parse_avb_descriptors(IMAGES_DIR / name)
        for name in ("vbmeta.img", "vbmeta_system.img", "vbmeta_vendor.img")
    }

    # Key properties snapshot
    interesting_prefixes = (
        "ro.build.",
        "ro.system.build.",
        "ro.system_ext.build.",
        "ro.product.",
        "ro.vendor.",
        "ro.odm.",
        "ro.vndk.",
        "ro.board.",
        "ro.hardware",
        "ro.mediatek.",
        "ro.asus.",
        "ro.rog.",
        "ro.miui.",
        " persist.sys.usb",
        "ro.adb.",
        "ro.secure",
        "ro.debuggable",
    )
    key_props = [
        r
        for r in all_props
        if r["key"].startswith(interesting_prefixes)
        or r["key"] in ("ro.secure", "ro.debuggable", "ro.adb.secure", "persist.sys.usb.config")
    ]

    summary = {
        "partition_stats": part_stats,
        "total_properties": len(all_props),
        "conflicting_property_keys": sorted(
            [k for k, v in key_map.items() if len({x["value"] for x in v}) > 1]
        ),
        "key_properties": key_props,
        "total_services": len(all_services),
        "missing_executable_services": missing_services,
        "duplicate_services": duplicate_services,
        "apk_count": len(apks),
        "apks": apks,
        "xml_parse_errors": xml_errors,
        "hardware_features_count": len(hardware_features),
        "fstabs": fstabs,
        "avb": avb_summary,
        "vintf_target_fcm_level": target_fcm_level,
        "vintf_missing_required_device_hals": missing_required_device_hals,
        "vintf_missing_required_fw_hals": missing_required_fw_hals,
        "dumpstate_hal_audit": dumpstate_hals,
    }
    (REPORTS_DIR / "phase1-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("Phase 1 audit finished:")
    print("  Partitions:", json.dumps(part_stats))
    print("  Total props:", len(all_props), "Conflicts:", len(summary["conflicting_property_keys"]))
    print("  Total services:", len(all_services), "Missing execs:", len(missing_services), "Duplicates:", len(duplicate_services))
    print("  VINTF docs:", len(vintf_docs), "target FCM level:", target_fcm_level)
    print("  Dumpstate HAL:", json.dumps(dumpstate_hals))


if __name__ == "__main__":
    main()
