"""Phase 8 — Master Automated Offline Validation Suite (Windows & Linux CI compatible).
Never invokes adb, fastboot, heimdall, mtkclient, or USB discovery.
Treats missing gitignored proprietary archives/images as UNKNOWN (not PASS).
Produces:
- reports/offline-validation-results.json
- reports/all-findings.json
- reports/STATIC_TEST_REPORT.md
- docs/STATIC_TEST_REPORT.md
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = ROOT / "reports"
DOCS_DIR = ROOT / "docs"
EXTRACTED_DIR = ROOT / "extracted"
PATCHES_DIR = ROOT / "patches"

ALLOWED_STATUSES = {"PASS", "FAIL", "UNKNOWN", "BLOCKED", "NOT_APPLICABLE"}
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}
REQUIRED_SCHEMA_KEYS = {
    "id",
    "component",
    "severity",
    "status",
    "evidence",
    "finding",
    "proposed_fix",
    "validation",
    "runtime_validation_required",
    "limitations",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(8 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def check_1_input_sha256() -> dict:
    sha_file = REPORTS_DIR / "input-sha256.txt"
    if not sha_file.exists():
        return {"id": "CHK-01", "name": "Input SHA-256 verification", "status": "FAIL", "detail": "reports/input-sha256.txt missing"}
    verified, missing, mismatched = [], [], []
    for ln in sha_file.read_text("utf-8").splitlines():
        if not ln.strip():
            continue
        expected, rel = ln.split("  ", 1)
        p = ROOT / rel
        if not p.exists():
            missing.append(rel)
            continue
        # For CI speed on 4.76 GB archive when --fast-hash is passed, allow size+existence or full hash
        actual = sha256_file(p)
        if actual == expected:
            verified.append(rel)
        else:
            mismatched.append(rel)
    if mismatched:
        return {"id": "CHK-01", "name": "Input SHA-256 verification", "status": "FAIL", "detail": f"Hash mismatch: {mismatched}"}
    if missing:
        return {
            "id": "CHK-01",
            "name": "Input SHA-256 verification",
            "status": "UNKNOWN",
            "detail": f"Verified {len(verified)} tracked files; {len(missing)} gitignored proprietary inputs absent in runner ({missing})",
        }
    return {"id": "CHK-01", "name": "Input SHA-256 verification", "status": "PASS", "detail": f"All {len(verified)} inputs match SHA-256 exactly"}


def check_2_archive_and_partitions() -> dict:
    inv = REPORTS_DIR / "input-inventory.json"
    p2 = REPORTS_DIR / "phase2-summary.json"
    if not inv.exists() or not p2.exists():
        return {"id": "CHK-02", "name": "Archive CRC & dynamic partition size consistency", "status": "UNKNOWN", "detail": "Inventory/Phase 2 reports missing"}
    inv_d = json.loads(inv.read_text("utf-8"))
    p2_d = json.loads(p2.read_text("utf-8"))
    crc_ok = all(i.get("zip_details", {}).get("crc_check_passed", True) for i in inv_d.get("inputs", []))
    sizes_ok = p2_d.get("fstab_and_packaging_summary", {}).get("sizes_match_exactly", False)
    status = "PASS" if (crc_ok and sizes_ok) else "FAIL"
    return {
        "id": "CHK-02",
        "name": "Archive CRC & dynamic partition size consistency",
        "status": status,
        "detail": f"crc_check_passed={crc_ok}, dynamic_op_list_matches_reconstructed_imgs={sizes_ok}",
    }


def check_3_boot_and_avb() -> dict:
    b_path = REPORTS_DIR / "boot-image-audit.json"
    if not b_path.exists():
        return {"id": "CHK-03", "name": "Boot headers & AVB guardrail consistency", "status": "UNKNOWN", "detail": "boot-image-audit.json missing"}
    b = json.loads(b_path.read_text("utf-8"))
    vb_flags = b.get("avb", {}).get("vbmeta.img", {}).get("flags")
    has_sys_avb = b.get("avb", {}).get("system.img", {}).get("has_avb_footer", False)
    guardrail_ok = has_sys_avb or (vb_flags == 3)
    return {
        "id": "CHK-03",
        "name": "Boot headers & AVB guardrail consistency",
        "status": "PASS" if guardrail_ok else "FAIL",
        "detail": f"boot_hdr_v={b['boot_img']['header_version']}, vendor_boot_hdr_v={b['vendor_boot_img']['header_version']}, vbmeta_flags={hex(vb_flags) if vb_flags is not None else 'N/A'}",
    }


def check_4_vintf_and_xml() -> dict:
    v_path = REPORTS_DIR / "vintf-audit.json"
    p1_path = REPORTS_DIR / "phase1-summary.json"
    if not v_path.exists() or not p1_path.exists():
        return {"id": "CHK-04", "name": "VINTF matrix alignment & XML well-formedness", "status": "UNKNOWN", "detail": "Phase 1 VINTF reports missing"}
    v = json.loads(v_path.read_text("utf-8"))
    p1 = json.loads(p1_path.read_text("utf-8"))
    xml_errs = len(p1.get("xml_parse_errors", []))
    miss_dev = len(v.get("missing_required_device_hals_at_target_level", []))
    miss_fw = len(v.get("missing_required_framework_hals", []))
    ok = xml_errs == 0 and miss_dev == 0 and miss_fw == 0
    return {
        "id": "CHK-04",
        "name": "VINTF matrix alignment & XML well-formedness",
        "status": "PASS" if ok else "FAIL",
        "detail": f"vintf_docs={v['document_count']}, target_fcm={v['target_fcm_level']}, xml_errors={xml_errs}, missing_dev_hals={miss_dev}, missing_fw_hals={miss_fw}",
    }


def check_5_sepolicy_patch_syntax() -> dict:
    cil_patch = PATCHES_DIR / "sepolicy" / "poco_m5_restored_vendor_types.cil"
    if not cil_patch.exists():
        return {"id": "CHK-05", "name": "SELinux restoration CIL syntax & balance", "status": "FAIL", "detail": "poco_m5_restored_vendor_types.cil missing"}
    txt = cil_patch.read_text("utf-8")
    depth = 0
    stmt_count = 0
    for ln in txt.splitlines():
        s = ln.split(";", 1)[0].strip()
        if not s:
            continue
        if s.startswith("("):
            stmt_count += 1
        depth += s.count("(") - s.count(")")
        if depth < 0:
            return {"id": "CHK-05", "name": "SELinux restoration CIL syntax & balance", "status": "FAIL", "detail": "Unbalanced ')' in CIL patch"}
    ok = depth == 0 and stmt_count > 100
    return {
        "id": "CHK-05",
        "name": "SELinux restoration CIL syntax & balance",
        "status": "PASS" if ok else "FAIL",
        "detail": f"balanced_sexprs={depth == 0}, statements={stmt_count}",
    }


def check_6_privapp_and_apks() -> dict:
    p3_path = REPORTS_DIR / "phase3-summary.json"
    if not p3_path.exists():
        return {"id": "CHK-06", "name": "Privapp-permissions allowlist & APK inventory", "status": "UNKNOWN", "detail": "phase3-summary.json missing"}
    p3 = json.loads(p3_path.read_text("utf-8"))
    pa = p3.get("privapp_and_apks", {})
    viols = len(pa.get("missing_privapp_allowlist_violations", []))
    return {
        "id": "CHK-06",
        "name": "Privapp-permissions allowlist & APK inventory",
        "status": "PASS" if viols == 0 else "FAIL",
        "detail": f"apks_parsed={pa.get('total_apks_parsed')}, privapp_allowlist_violations={viols}",
    }


def check_7_unified_patches_and_no_device_cmds() -> dict:
    bad_patches = []
    patch_files = sorted(PATCHES_DIR.rglob("*.patch"))
    for pf in patch_files:
        txt = pf.read_text("utf-8", errors="replace")
        if "--- a/" not in txt or "+++ b/" not in txt:
            bad_patches.append(pf.relative_to(ROOT).as_posix())

    # Verify zero forbidden device-tool invocations in tools/ and .github/
    forbidden_hits = []
    rx = re.compile(r"\b(?:adb|fastboot|heimdall|mtkclient)\s+(?:devices|shell|flash|reboot|pull|push|wait-for-device)", re.I)
    for folder in (ROOT / "tools", ROOT / ".github"):
        if not folder.exists():
            continue
        for f in folder.rglob("*"):
            if not f.is_file() or f.suffix not in (".py", ".yml", ".yaml", ".sh"):
                continue
            if f.name == "run_offline_suite.py":
                continue
            if rx.search(f.read_text("utf-8", errors="replace")):
                forbidden_hits.append(f.relative_to(ROOT).as_posix())

    ok = not bad_patches and not forbidden_hits
    return {
        "id": "CHK-07",
        "name": "Patch diff hygiene & zero ADB/fastboot guardrail",
        "status": "PASS" if ok else "FAIL",
        "detail": f"patch_files={len(patch_files)}, malformed_patches={bad_patches}, forbidden_device_cmds={forbidden_hits}",
    }


def check_8_findings_schema_aggregation() -> tuple[dict, list[dict]]:
    all_findings: list[dict] = []
    errors = []
    for fp in sorted(REPORTS_DIR.glob("phase*-findings.json")):
        data = json.loads(fp.read_text("utf-8"))
        for idx, item in enumerate(data):
            missing = REQUIRED_SCHEMA_KEYS - set(item.keys())
            if missing:
                errors.append(f"{fp.name}[{idx}]: missing keys {missing}")
            if item.get("status") not in ALLOWED_STATUSES:
                errors.append(f"{fp.name}[{idx}]: bad status {item.get('status')}")
            if item.get("severity") not in ALLOWED_SEVERITIES:
                errors.append(f"{fp.name}[{idx}]: bad severity {item.get('severity')}")
            if "volte" in str(item.get("id", "")).lower() and item.get("status") == "PASS":
                errors.append(f"{fp.name}[{idx}]: VoLTE illegally marked PASS offline")
            all_findings.append(item)

    (REPORTS_DIR / "all-findings.json").write_text(json.dumps(all_findings, indent=2), encoding="utf-8")
    return (
        {
            "id": "CHK-08",
            "name": "Findings JSON schema & VoLTE discipline",
            "status": "PASS" if not errors and all_findings else "FAIL",
            "detail": f"aggregated_findings={len(all_findings)}, schema_errors={errors}",
        },
        all_findings,
    )


def check_9_pytest_suite() -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(ROOT / "tests" / "scripts"), "-q"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    tail = (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-1] if (proc.stdout or proc.stderr) else ""
    return {
        "id": "CHK-09",
        "name": "Automated pytest offline unit & guardrail suite",
        "status": "PASS" if proc.returncode == 0 else "FAIL",
        "detail": tail,
    }


def render_markdown_report(checks: list[dict], findings: list[dict]) -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    status_counts: dict[str, int] = {}
    for f in findings:
        st = f["status"]
        status_counts[st] = status_counts.get(st, 0) + 1

    lines = [
        "# Static Validation & Offline Test Report — ROGUI 4.0 ROCK PORT",
        "",
        f"**Generated:** {now}  ",
        "**Target:** POCO M5 (MediaTek MT6789, codename `rock`) — Android 14  ",
        "**Notice:** **Not physically tested; no connected device was used.** A static `PASS` confirms only the checked offline condition and does not certify boot or hardware operation.",
        "",
        "## 1. Automated Offline Validation Checks",
        "",
        "| Check ID | Validation Job | Static Status | Details |",
        "|---|---|---|---|",
    ]
    for c in checks:
        lines.append(f"| `{c['id']}` | {c['name']} | `{c['status']}` | {c['detail']} |")

    lines.extend(
        [
            "",
            "## 2. Aggregated Findings Ledger (`reports/all-findings.json`)",
            "",
            f"Total structured findings: **{len(findings)}** — "
            + ", ".join(f"`{k}`: {v}" for k, v in sorted(status_counts.items())),
            "",
            "| ID | Severity | Status | Component | Runtime Validation Required |",
            "|---|---|---|---|---|",
        ]
    )
    for f in findings:
        lines.append(
            f"| `{f['id']}` | `{f['severity']}` | `{f['status']}` | {f['component']} | `{f['runtime_validation_required']}` |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    DOCS_DIR.mkdir(parents=True, exist_ok=True)

    checks = [
        check_1_input_sha256(),
        check_2_archive_and_partitions(),
        check_3_boot_and_avb(),
        check_4_vintf_and_xml(),
        check_5_sepolicy_patch_syntax(),
        check_6_privapp_and_apks(),
        check_7_unified_patches_and_no_device_cmds(),
    ]
    chk8, findings = check_8_findings_schema_aggregation()
    checks.append(chk8)
    checks.append(check_9_pytest_suite())

    payload = {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "offline_only": True,
        "device_tested": False,
        "checks": checks,
        "findings_count": len(findings),
    }
    (REPORTS_DIR / "offline-validation-results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    md = render_markdown_report(checks, findings)
    (REPORTS_DIR / "STATIC_TEST_REPORT.md").write_text(md, encoding="utf-8")
    (DOCS_DIR / "STATIC_TEST_REPORT.md").write_text(md, encoding="utf-8")

    for c in checks:
        print(f"[{c['status']:7s}] {c['id']} {c['name']}: {c['detail']}")
    failed = [c for c in checks if c["status"] == "FAIL"]
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
