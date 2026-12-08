"""Offline CI guardrail & schema validation tests (PLAN.md §6 & Phase 8)."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = ROOT / "reports"
PATCHES_DIR = ROOT / "patches"

ALLOWED_STATUSES = {"PASS", "FAIL", "UNKNOWN", "BLOCKED", "NOT_APPLICABLE"}
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}
ALLOWED_VOLTE_STATES = {
    "IMPLEMENTATION_PRESENT_UNVERIFIED",
    "IMPLEMENTATION_INCOMPLETE",
    "NO_EVIDENCE_FOUND",
    "RUNTIME_TEST_REQUIRED",
}
REQUIRED_KEYS = {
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


def test_all_phase_findings_conform_to_plan_schema() -> None:
    files = sorted(REPORTS_DIR.glob("phase*-findings.json"))
    assert files, "At least one phase*-findings.json report must exist"
    seen_ids: set[str] = set()
    for fp in files:
        items = json.loads(fp.read_text("utf-8"))
        assert isinstance(items, list) and items
        for item in items:
            assert REQUIRED_KEYS.issubset(item.keys()), f"Missing keys in {fp.name}: {item}"
            assert item["status"] in ALLOWED_STATUSES
            assert item["severity"] in ALLOWED_SEVERITIES
            assert isinstance(item["evidence"], list) and len(item["evidence"]) >= 1
            assert isinstance(item["runtime_validation_required"], bool)
            assert item["id"] not in seen_ids, f"Duplicate finding ID: {item['id']}"
            seen_ids.add(item["id"])
            if "volte" in item["id"].lower():
                assert item["status"] != "PASS", "VoLTE must never be labeled PASS offline"


def test_hardware_matrix_volte_uses_allowed_classification() -> None:
    matrix = REPORTS_DIR / "hardware-integration-matrix.csv"
    assert matrix.exists()
    rows = list(csv.DictReader(matrix.open("r", encoding="utf-8")))
    volte_rows = [r for r in rows if r["feature"].strip().lower() == "volte"]
    assert len(volte_rows) == 1
    assert volte_rows[0]["static_audit_status"] in ALLOWED_VOLTE_STATES


def test_sepolicy_restoration_cil_is_balanced_and_nonempty() -> None:
    cil = PATCHES_DIR / "sepolicy" / "poco_m5_restored_vendor_types.cil"
    assert cil.exists()
    depth = 0
    stmts = 0
    for ln in cil.read_text("utf-8").splitlines():
        s = ln.split(";", 1)[0].strip()
        if not s:
            continue
        if s.startswith("("):
            stmts += 1
        depth += s.count("(") - s.count(")")
        assert depth >= 0
    assert depth == 0
    assert stmts >= 1000


def test_all_unified_patches_are_well_formed() -> None:
    patches = sorted(PATCHES_DIR.rglob("*.patch"))
    assert len(patches) >= 5
    for pf in patches:
        txt = pf.read_text("utf-8")
        assert "--- a/" in txt and "+++ b/" in txt, f"Malformed unified diff: {pf}"


def test_no_adb_or_fastboot_execution_in_tools_or_ci() -> None:
    rx = re.compile(r"\b(?:adb|fastboot|heimdall|mtkclient)\s+(?:devices|shell|flash|reboot|pull|push|wait-for-device)", re.I)
    for folder in (ROOT / "tools", ROOT / ".github"):
        if not folder.exists():
            continue
        for f in folder.rglob("*"):
            if f.is_file() and f.suffix in (".py", ".yml", ".yaml", ".sh") and f.name != "run_offline_suite.py":
                assert not rx.search(f.read_text("utf-8", errors="replace")), f"Forbidden device command in {f}"
