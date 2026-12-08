"""Phase 3 — SELinux, CIL policy linkage, on-disk xattr, and APK/privapp-permissions audit.
Produces:
- reports/sepolicy-findings.csv
- reports/privapp-permissions.csv
- reports/phase3-summary.json
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "inventory"))
from ext4_reader import Ext4Reader  # noqa: E402

IMAGES_DIR = ROOT / "extracted" / "images"
EXTRACTED_DIR = ROOT / "extracted"
REPORTS_DIR = ROOT / "reports"


# ---------------- Pure-Python CIL S-Expression Parser ---------------- #

def tokenize_cil(text: str) -> list[str]:
    tokens: list[str] = []
    append = tokens.append
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
        elif ch == ";":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
        elif ch in ("(", ")"):
            append(ch)
            i += 1
        elif ch == '"':
            end = text.find('"', i + 1)
            if end == -1:
                append(text[i:])
                break
            append(text[i : end + 1])
            i = end + 1
        else:
            j = i + 1
            while j < n and not text[j].isspace() and text[j] not in ("(", ")", ";"):
                j += 1
            append(text[i:j])
            i = j
    return tokens


def parse_cil_sexpr(text: str) -> list:
    tokens = tokenize_cil(text)
    stack: list[list] = [[]]
    for tok in tokens:
        if tok == "(":
            new_list: list = []
            stack[-1].append(new_list)
            stack.append(new_list)
        elif tok == ")":
            if len(stack) > 1:
                stack.pop()
        else:
            stack[-1].append(tok)
    return stack[0]


# ---------------- Pure-Python Android Binary XML (AXML) Parser ---------------- #

RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_STRING_POOL_TYPE = 0x0001
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_STRING = 0x03


def decode_string_pool(buf: bytes) -> list[str]:
    _type, hdr_size, _chunk_size, str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<HHIIIIII", buf, 0
    )
    is_utf8 = bool(flags & (1 << 8))
    offsets = [struct.unpack_from("<I", buf, hdr_size + 4 * i)[0] for i in range(str_count)]
    strings: list[str] = []
    for off in offsets:
        p = strings_start + off
        if is_utf8:
            # UTF-8: 1 or 2 bytes char len, then 1 or 2 bytes byte len
            c_len = buf[p]
            p += 1
            if c_len & 0x80:
                p += 1
            b_len = buf[p]
            p += 1
            if b_len & 0x80:
                b_len = ((b_len & 0x7F) << 8) | buf[p]
                p += 1
            strings.append(buf[p : p + b_len].decode("utf-8", "replace"))
        else:
            c_len = struct.unpack_from("<H", buf, p)[0]
            p += 2
            if c_len & 0x8000:
                c_len = ((c_len & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]
                p += 2
            strings.append(buf[p : p + c_len * 2].decode("utf-16le", "replace"))
    return strings


def parse_axml_manifest(data: bytes) -> dict:
    if len(data) < 8:
        return {"error": "too_short"}
    magic, total_size = struct.unpack_from("<II", data, 0)
    if magic != 0x00080003:
        return {"error": f"bad_axml_magic_0x{magic:08x}"}

    strings: list[str] = []
    pos = 8
    n = min(len(data), total_size)

    manifest_info: dict[str, object] = {
        "package": "",
        "sharedUserId": "",
        "versionCode": None,
        "versionName": "",
        "minSdkVersion": None,
        "targetSdkVersion": None,
        "uses_permissions": [],
        "defined_permissions": [],
        "exported_unprotected_components": [],
        "overlay_target": "",
        "overlay_priority": None,
    }

    elem_stack: list[str] = []
    while pos + 8 <= n:
        ctype, hdr_sz, csize = struct.unpack_from("<HHI", data, pos)
        if csize == 0:
            break
        chunk = data[pos : pos + csize]
        if ctype == RES_STRING_POOL_TYPE:
            strings = decode_string_pool(chunk)
        elif ctype == RES_XML_START_ELEMENT_TYPE and len(chunk) >= 36:
            _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<iiHHH", chunk, 16)
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            elem_stack.append(tag)
            attrs: dict[str, object] = {}
            abase = 16 + attr_start
            for i in range(attr_count):
                ao = abase + i * attr_size
                if ao + 20 > len(chunk):
                    break
                _ans, aname_idx, raw_val_idx, t_size, _res0, val_type, val_data = struct.unpack_from(
                    "<iiiHBBI", chunk, ao
                )
                aname = strings[aname_idx] if 0 <= aname_idx < len(strings) else f"attr_{aname_idx}"
                if val_type == TYPE_STRING:
                    aval: object = (
                        strings[val_data]
                        if 0 <= val_data < len(strings)
                        else (strings[raw_val_idx] if 0 <= raw_val_idx < len(strings) else "")
                    )
                elif val_type == TYPE_INT_BOOLEAN:
                    aval = val_data != 0
                elif val_type in (TYPE_INT_DEC, TYPE_INT_HEX):
                    aval = val_data
                elif 0 <= raw_val_idx < len(strings):
                    aval = strings[raw_val_idx]
                else:
                    aval = val_data
                attrs[aname] = aval

            if tag == "manifest":
                manifest_info["package"] = str(attrs.get("package", ""))
                manifest_info["sharedUserId"] = str(attrs.get("sharedUserId", ""))
                manifest_info["versionCode"] = attrs.get("versionCode")
                manifest_info["versionName"] = str(attrs.get("versionName", ""))
            elif tag == "uses-sdk":
                manifest_info["minSdkVersion"] = attrs.get("minSdkVersion")
                manifest_info["targetSdkVersion"] = attrs.get("targetSdkVersion")
            elif tag in ("uses-permission", "uses-permission-sdk-23"):
                pname = str(attrs.get("name", ""))
                if pname:
                    manifest_info["uses_permissions"].append(pname)  # type: ignore[union-attr]
            elif tag == "permission":
                pname = str(attrs.get("name", ""))
                plevel = attrs.get("protectionLevel", 0)
                if pname:
                    manifest_info["defined_permissions"].append({"name": pname, "protectionLevel": plevel})  # type: ignore[union-attr]
            elif tag == "overlay":
                manifest_info["overlay_target"] = str(attrs.get("targetPackage", ""))
                manifest_info["overlay_priority"] = attrs.get("priority")
            elif tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                exported = attrs.get("exported")
                perm = str(attrs.get("permission", ""))
                read_perm = str(attrs.get("readPermission", ""))
                write_perm = str(attrs.get("writePermission", ""))
                cname = str(attrs.get("name", ""))
                if exported is True and not perm and not read_perm and not write_perm:
                    manifest_info["exported_unprotected_components"].append(f"{tag}:{cname}")  # type: ignore[union-attr]
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if elem_stack:
                elem_stack.pop()
        pos += csize

    return manifest_info


# ---------------- SELinux Audit ---------------- #

def audit_selinux() -> tuple[list[dict], dict]:
    findings: list[dict] = []
    vers = (EXTRACTED_DIR / "vendor" / "etc" / "selinux" / "plat_sepolicy_vers.txt").read_text("utf-8").strip()

    # Check precompiled sepolicy & sha256 files
    vendor_se_dir = EXTRACTED_DIR / "vendor" / "etc" / "selinux"
    precompiled_exists = False
    with Ext4Reader(IMAGES_DIR / "vendor.img") as vr:
        for p, meta, _se, _lnk in vr.walk(""):
            if "precompiled_sepolicy" in p:
                precompiled_exists = True

    # Expected CIL compilation set per system/core/init/selinux.cpp
    cil_candidates = [
        ("plat", EXTRACTED_DIR / "system" / "system" / "etc" / "selinux" / "plat_sepolicy.cil", True),
        ("plat_mapping", EXTRACTED_DIR / "system" / "system" / "etc" / "selinux" / "mapping" / f"{vers}.cil", True),
        ("plat_compat", EXTRACTED_DIR / "system" / "system" / "etc" / "selinux" / "mapping" / f"{vers}.compat.cil", False),
        ("system_ext", EXTRACTED_DIR / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil", False),
        ("system_ext_mapping", EXTRACTED_DIR / "system_ext" / "etc" / "selinux" / "mapping" / f"{vers}.cil", False),
        ("system_ext_compat", EXTRACTED_DIR / "system_ext" / "etc" / "selinux" / "mapping" / f"{vers}.compat.cil", False),
        ("product", EXTRACTED_DIR / "product" / "etc" / "selinux" / "product_sepolicy.cil", False),
        ("product_mapping", EXTRACTED_DIR / "product" / "etc" / "selinux" / "mapping" / f"{vers}.cil", False),
        ("plat_pub_versioned", vendor_se_dir / "plat_pub_versioned.cil", True),
        ("vendor", vendor_se_dir / "vendor_sepolicy.cil", True),
        ("odm", EXTRACTED_DIR / "vendor" / "odm" / "etc" / "selinux" / "odm_sepolicy.cil", False),
    ]

    # Check product mapping specifically: in Android init selinux.cpp, if product_sepolicy.cil is non-empty,
    # product/etc/selinux/mapping/<vers>.cil IS REQUIRED!
    product_cil_path = EXTRACTED_DIR / "product" / "etc" / "selinux" / "product_sepolicy.cil"
    product_map_path = EXTRACTED_DIR / "product" / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    product_mapping_missing = product_cil_path.exists() and product_cil_path.stat().st_size > 0 and not product_map_path.exists()
    if product_mapping_missing:
        findings.append(
            {
                "category": "cil_compilation",
                "severity": "critical",
                "subject": f"/product/etc/selinux/mapping/{vers}.cil",
                "source": "/product/etc/selinux/product_sepolicy.cil",
                "detail": f"product_sepolicy.cil exists ({product_cil_path.stat().st_size} bytes) and vendor targets plat_sepolicy_vers={vers}, but /product/etc/selinux/mapping/{vers}.cil is MISSING! In Android init OpenSplitPolicy(), missing product mapping CIL causes SELinux policy load failure (fatal bootloop if enforcing).",
            }
        )

    # Also check what exists inside product.img /etc/selinux just in case
    product_selinux_tree = []
    with Ext4Reader(IMAGES_DIR / "product.img") as pr:
        for p, meta, _se, _lnk in pr.walk(""):
            if "/selinux" in p:
                product_selinux_tree.append(p)

    defined_types: set[str] = set()
    defined_attrs: set[str] = set()
    permissive_types: list[tuple[str, str]] = []
    init_transitions: dict[str, tuple[str, str]] = {}
    broad_allows: list[dict] = []
    referenced_symbols_by_file: dict[str, set[str]] = defaultdict(set)
    vibrator_rules: list[str] = []
    dumpstate_rules: list[str] = []

    dangerous_targets = {"file_type", "dev_type", "exec_type", "domain", "fs_type", "unlabeled", "default_prop"}

    for label, cpath, _req in cil_candidates:
        if not cpath.exists() or cpath.stat().st_size == 0:
            continue
        forms = parse_cil_sexpr(cpath.read_text("utf-8", "replace"))
        for form in forms:
            if not isinstance(form, list) or not form:
                continue
            op = form[0]
            if op in ("type", "typealias") and len(form) >= 2 and isinstance(form[1], str):
                defined_types.add(form[1])
            elif op == "typeattribute" and len(form) >= 2 and isinstance(form[1], str):
                defined_attrs.add(form[1])
            elif op == "typepermissive" and len(form) >= 2 and isinstance(form[1], str):
                permissive_types.append((form[1], label))
                findings.append(
                    {
                        "category": "permissive_domain",
                        "severity": "high",
                        "subject": form[1],
                        "source": label,
                        "detail": f"(typepermissive {form[1]}) declared in {cpath.name}",
                    }
                )
            elif op == "typetransition" and len(form) >= 5:
                src_t, tgt_t, cls_t = form[1], form[2], form[3]
                new_t = form[-1]
                if isinstance(src_t, str) and isinstance(tgt_t, str) and cls_t == "process" and isinstance(new_t, str):
                    if src_t in ("init", f"init_{vers.replace('.', '_')}"):
                        init_transitions[tgt_t] = (new_t, label)
                    referenced_symbols_by_file[label].update([src_t, tgt_t, new_t])
            elif op == "typeattributeset" and len(form) >= 3 and isinstance(form[1], str):
                referenced_symbols_by_file[label].add(form[1])
                if isinstance(form[2], list):
                    for tok in form[2]:
                        if isinstance(tok, str) and tok not in ("and", "or", "not", "all", "xor"):
                            referenced_symbols_by_file[label].add(tok)
            elif op == "allow" and len(form) >= 4:
                s_dom, t_dom, cls_perm = form[1], form[2], form[3]
                if isinstance(s_dom, str) and isinstance(t_dom, str):
                    referenced_symbols_by_file[label].update([s_dom, t_dom])
                    if "vibrator" in s_dom or "vibrator" in t_dom:
                        vibrator_rules.append(f"[{label}] (allow {s_dom} {t_dom} {cls_perm})")
                    if "dumpstate" in s_dom or "dumpstate" in t_dom:
                        if s_dom in ("system_app", "platform_app", "priv_app", "hal_dumpstate_default") or t_dom in (
                            "hal_dumpstate_hwservice",
                            "hal_dumpstate_service",
                            "hal_dumpstate_default",
                        ):
                            dumpstate_rules.append(f"[{label}] (allow {s_dom} {t_dom} {cls_perm})")
                    if t_dom in dangerous_targets and s_dom not in ("kernel", "init", "ueventd", "vold", "dumpstate"):
                        broad_allows.append({"source_file": label, "src": s_dom, "tgt": t_dom, "perms": str(cls_perm)})

    all_defined = defined_types | defined_attrs | {"self"}
    undefined_by_file: dict[str, list[str]] = {}
    for label, syms in referenced_symbols_by_file.items():
        undef = sorted(s for s in syms if s not in all_defined)
        if undef:
            undefined_by_file[label] = undef
            for u in undef:
                findings.append(
                    {
                        "category": "undefined_cil_symbol",
                        "severity": "critical",
                        "subject": u,
                        "source": label,
                        "detail": f"Symbol '{u}' referenced in {label} CIL is NOT defined in combined plat+system_ext+product+vendor CIL + {vers} mapping!",
                    }
                )

    # Audit on-disk security.selinux xattrs across all 4 images
    unlabeled_files: list[str] = []
    unknown_type_files: list[dict] = []
    runtime_xattrs: dict[str, str | None] = {}

    for part in ("system", "system_ext", "product", "vendor"):
        with Ext4Reader(IMAGES_DIR / f"{part}.img") as er:
            top = {n for n, _, _ in er.list_dir(er.read_inode(2))}
            sar = part == "system" and "system" in top and "init" in top
            for rp, meta, se, _lnk in er.walk(""):
                rt = rp if (part == "system" and sar) else (f"/system{rp}" if part == "system" else f"/{part}{rp}")
                runtime_xattrs[rt] = se
                if not se:
                    unlabeled_files.append(rt)
                else:
                    parts_se = se.split(":")
                    if len(parts_se) >= 3:
                        se_type = parts_se[2]
                        if se_type not in defined_types:
                            unknown_type_files.append({"path": rt, "selinux": se, "type": se_type})

    for uf in unlabeled_files:
        findings.append(
            {
                "category": "unlabeled_inode",
                "severity": "high",
                "subject": uf,
                "source": "ext4_xattr",
                "detail": "Inode has no security.selinux extended attribute (treated as u:object_r:unlabeled:s0 in enforcing mode)",
            }
        )

    unknown_types_grouped: dict[str, list[str]] = defaultdict(list)
    for item in unknown_type_files:
        unknown_types_grouped[item["type"]].append(item["path"])
    for utype, paths in sorted(unknown_types_grouped.items()):
        findings.append(
            {
                "category": "undefined_xattr_type",
                "severity": "high",
                "subject": utype,
                "source": f"{len(paths)} files (e.g. {paths[0]})",
                "detail": f"On-disk security.selinux type '{utype}' is undefined in compiled CIL policy -> kernel remaps {len(paths)} files to unlabeled!",
            }
        )

    # Trace normal-boot init services -> exec xattr -> init domain transition
    svc_rows = list(csv.DictReader((REPORTS_DIR / "service-audit.csv").open("r", encoding="utf-8")))
    missing_domain_transitions = []
    for s in svc_rows:
        if any(x in s["source"] for x in ("factory_init", "meta_init", "[vendor_ramdisk]")):
            continue
        if s["exec_exists"] != "YES":
            continue
        rpath = s["resolved_path"]
        se = runtime_xattrs.get(rpath)
        se_type = se.split(":")[2] if (se and len(se.split(":")) >= 3) else "NONE"
        has_seclabel = bool(s["seclabel"])
        trans = init_transitions.get(se_type)
        if not has_seclabel and not trans:
            missing_domain_transitions.append(
                {"service": s["name"], "exec_path": rpath, "exec_se_type": se_type, "rc_source": f"{s['source']}:{s['line']}"}
            )
            findings.append(
                {
                    "category": "missing_service_domain_transition",
                    "severity": "high",
                    "subject": s["name"],
                    "source": f"{s['source']}:{s['line']}",
                    "detail": f"Executable {rpath} has label '{se_type}' with NO (typetransition init {se_type} process ...) and no rc seclabel -> init refuses to start in enforcing mode!",
                }
            )

    with (REPORTS_DIR / "sepolicy-findings.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=["category", "severity", "subject", "source", "detail"])
        writer.writeheader()
        writer.writerows(findings)

    return findings, {
        "plat_sepolicy_vers": vers,
        "precompiled_sepolicy_present": precompiled_exists,
        "product_selinux_tree": product_selinux_tree,
        "product_mapping_missing": product_mapping_missing,
        "defined_types_count": len(defined_types),
        "defined_attrs_count": len(defined_attrs),
        "permissive_domains": permissive_types,
        "undefined_cil_symbols": undefined_by_file,
        "unlabeled_inode_count": len(unlabeled_files),
        "unlabeled_inodes_sample": unlabeled_files[:30],
        "undefined_xattr_types": {k: {"count": len(v), "sample": v[:5]} for k, v in unknown_types_grouped.items()},
        "missing_service_domain_transitions": missing_domain_transitions,
        "broad_allows_count": len(broad_allows),
        "broad_allows_sample": broad_allows[:25],
        "vibrator_rules_sample": vibrator_rules[:30],
        "dumpstate_app_rules": dumpstate_rules,
    }


# ---------------- APK & Privapp-Permissions Audit ---------------- #

def parse_privapp_allowlists() -> dict[str, dict[str, set[str]]]:
    # Returns {partition: {package: set(allowed_perms)}} plus denied tracking
    allowed: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    denied: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for part in ("system", "system_ext", "product", "vendor"):
        base = EXTRACTED_DIR / part
        for p in base.rglob("*.xml"):
            if "permissions" not in p.parts:
                continue
            try:
                root = ET.fromstring(p.read_text("utf-8", "replace"))
            except ET.ParseError:
                continue
            if root.tag != "permissions":
                continue
            for el in root.findall("privapp-permissions"):
                pkg = el.attrib.get("package", "")
                if not pkg:
                    continue
                for perm in el.findall("permission"):
                    pn = perm.attrib.get("name", "")
                    if pn:
                        allowed[part][pkg].add(pn)
                for dperm in el.findall("deny-permission"):
                    pn = dperm.attrib.get("name", "")
                    if pn:
                        denied[part][pkg].add(pn)
    return {"allowed": allowed, "denied": denied}  # type: ignore[return-value]


def inspect_apk_bytes(apk_bytes: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as zf:
        names = zf.namelist()
        manifest = {}
        if "AndroidManifest.xml" in names:
            manifest = parse_axml_manifest(zf.read("AndroidManifest.xml"))
        abis = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) >= 3})
        cert_hashes = []
        for n in names:
            if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")):
                cert_hashes.append(f"{n}:{hashlib.sha256(zf.read(n)).hexdigest()[:16]}")
        has_dex = any(n.endswith(".dex") for n in names)
    return {
        **manifest,
        "abis": abis,
        "cert_blocks": cert_hashes,
        "has_dex": has_dex,
    }


def audit_apks_and_privapps() -> tuple[list[dict], dict]:
    allowlists = parse_privapp_allowlists()
    allowed_map = allowlists["allowed"]
    denied_map = allowlists["denied"]

    # First read framework-res.apk to get authoritative privileged permission set
    privileged_perms: set[str] = set()
    signature_perms: set[str] = set()
    with Ext4Reader(IMAGES_DIR / "system.img") as sr:
        for rp, meta, _se, _lnk in sr.walk(""):
            if rp == "/system/framework/framework-res.apk" and meta.is_reg:
                fw_info = inspect_apk_bytes(sr.read_data(meta))
                for dp in fw_info.get("defined_permissions", []):
                    pl = dp["protectionLevel"]
                    if isinstance(pl, int):
                        base_pl = pl & 0x0F
                        if base_pl == 2:
                            signature_perms.add(dp["name"])
                        if pl & 0x10:  # PROTECTION_FLAG_PRIVILEGED
                            privileged_perms.add(dp["name"])

    all_allowed_union: dict[str, set[str]] = defaultdict(set)
    all_denied_union: dict[str, set[str]] = defaultdict(set)
    for part, pmap in allowed_map.items():
        for pkg, pset in pmap.items():
            all_allowed_union[pkg].update(pset)
    for part, pmap in denied_map.items():
        for pkg, pset in pmap.items():
            all_denied_union[pkg].update(pset)

    privapp_rows: list[dict] = []
    apk_inventory: list[dict] = []
    missing_allowlist_violations: list[dict] = []
    shared_uid_packages: list[dict] = []

    for part in ("system", "system_ext", "product", "vendor"):
        with Ext4Reader(IMAGES_DIR / f"{part}.img") as er:
            top = {n for n, _, _ in er.list_dir(er.read_inode(2))}
            sar = part == "system" and "system" in top and "init" in top
            for rp, meta, se, _lnk in er.walk(""):
                if not (meta.is_reg and rp.endswith(".apk")):
                    continue
                rt = rp if (part == "system" and sar) else (f"/system{rp}" if part == "system" else f"/{part}{rp}")
                is_priv = "/priv-app/" in rt
                is_overlay = "/overlay/" in rt
                try:
                    info = inspect_apk_bytes(er.read_data(meta))
                except Exception as e:
                    info = {"package": "PARSE_ERROR", "error": str(e), "uses_permissions": [], "exported_unprotected_components": []}

                pkg = str(info.get("package", ""))
                suid = str(info.get("sharedUserId", ""))
                req_perms = set(info.get("uses_permissions", []))
                req_priv = sorted(req_perms & privileged_perms)

                if suid:
                    shared_uid_packages.append(
                        {"runtime_path": rt, "package": pkg, "sharedUserId": suid, "certs": info.get("cert_blocks", [])}
                    )

                missing_priv: list[str] = []
                if is_priv and req_priv:
                    granted = all_allowed_union.get(pkg, set()) | all_denied_union.get(pkg, set())
                    missing_priv = [p for p in req_priv if p not in granted]
                    if missing_priv:
                        missing_allowlist_violations.append(
                            {
                                "runtime_path": rt,
                                "partition": part,
                                "package": pkg,
                                "sharedUserId": suid,
                                "missing_privileged_permissions": missing_priv,
                            }
                        )

                apk_rec = {
                    "partition": part,
                    "runtime_path": rt,
                    "package": pkg,
                    "is_priv_app": is_priv,
                    "is_overlay": is_overlay,
                    "overlay_target": info.get("overlay_target", ""),
                    "overlay_priority": info.get("overlay_priority"),
                    "sharedUserId": suid,
                    "versionName": info.get("versionName", ""),
                    "targetSdkVersion": info.get("targetSdkVersion"),
                    "abis": info.get("abis", []),
                    "cert_blocks": info.get("cert_blocks", []),
                    "priv_perm_count": len(req_priv),
                    "missing_allowlist_perms": missing_priv,
                    "exported_unprotected_count": len(info.get("exported_unprotected_components", [])),
                    "selinux": se,
                }
                apk_inventory.append(apk_rec)

                if is_priv or suid:
                    privapp_rows.append(
                        {
                            "partition": part,
                            "runtime_path": rt,
                            "package": pkg,
                            "is_priv_app": is_priv,
                            "sharedUserId": suid,
                            "targetSdk": info.get("targetSdkVersion"),
                            "cert_blocks": ";".join(info.get("cert_blocks", [])),
                            "requested_priv_perms": len(req_priv),
                            "missing_from_allowlist_count": len(missing_priv),
                            "missing_from_allowlist": ";".join(missing_priv),
                            "exported_unprotected_count": len(info.get("exported_unprotected_components", [])),
                        }
                    )

    with (REPORTS_DIR / "privapp-permissions.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(
            cf,
            fieldnames=[
                "partition",
                "runtime_path",
                "package",
                "is_priv_app",
                "sharedUserId",
                "targetSdk",
                "cert_blocks",
                "requested_priv_perms",
                "missing_from_allowlist_count",
                "missing_from_allowlist",
                "exported_unprotected_count",
            ],
        )
        writer.writeheader()
        writer.writerows(privapp_rows)

    (REPORTS_DIR / "apk-manifest-inventory.json").write_text(json.dumps(apk_inventory, indent=2), encoding="utf-8")

    return privapp_rows, {
        "framework_defined_privileged_perms": len(privileged_perms),
        "framework_defined_signature_perms": len(signature_perms),
        "total_apks_parsed": len(apk_inventory),
        "priv_or_shared_uid_count": len(privapp_rows),
        "shared_uid_packages_count": len(shared_uid_packages),
        "missing_privapp_allowlist_violations": missing_allowlist_violations,
        "bundled_port_apps": [
            a
            for a in apk_inventory
            if any(k in (a["package"] + a["runtime_path"]).lower() for k in ("transsion", "via", "mark.via", "camera", "ksu", "kernelsu"))
        ],
    }


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    _se_rows, se_summary = audit_selinux()
    _pa_rows, pa_summary = audit_apks_and_privapps()
    summary = {
        "selinux": se_summary,
        "privapp_and_apks": pa_summary,
    }
    (REPORTS_DIR / "phase3-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
