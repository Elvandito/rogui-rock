"""Phase 7 — Performance, memory, thermal, and battery static tuning audit.
Produces:
- reports/tuning-audit.csv
- reports/phase7-summary.json
"""

from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXTRACTED_DIR = ROOT / "extracted"
REPORTS_DIR = ROOT / "reports"

TUNING_PREFIXES = (
    "ro.lmk.",
    "persist.sys.minfree",
    "dalvik.vm.",
    "pm.dexopt.",
    "debug.sf.",
    "ro.surface_flinger.",
    "vendor.debug.sf.",
    "vendor.boostfwk.",
    "ro.mtk_perf",
    "persist.sys.powmillet",
    "persist.sys.brightmillet",
    "persist.sys.millet",
    "persist.sys.fpsctrl",
    "persist.sys.autofps",
    "persist.sys.thermal_policy",
    "ro.vendor.idle_fps",
    "ro.vendor.fps.",
    "ro.vendor.mtk_thermal",
    "ro.vendor.mtk_fast_charging",
    "ro.vendor.memsize",
    "ro.vendor.cpufreq",
    "ro.iorapd.",
    "ro.config.per_app_memcg",
    "ro.zygote.preload",
)


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    prop_rows = list(csv.DictReader((REPORTS_DIR / "property-audit.csv").open("r", encoding="utf-8")))
    tuning_props = [r for r in prop_rows if r["key"].startswith(TUNING_PREFIXES)]

    by_key: dict[str, list[dict]] = defaultdict(list)
    for r in tuning_props:
        by_key[r["key"]].append(r)

    audit_rows: list[dict] = []
    for k, occs in sorted(by_key.items()):
        vals = [o["value"] for o in occs]
        distinct = sorted(set(vals))
        conflict = len(distinct) > 1
        sources = "; ".join(f"{o['source']}:{o['line']}={o['value']}" for o in occs)

        category = "general"
        if k.startswith(("ro.lmk.", "persist.sys.minfree", "ro.config.per_app_memcg")):
            category = "memory_lmk"
        elif k.startswith(("dalvik.vm.", "pm.dexopt.", "ro.zygote.")):
            category = "art_dexopt"
        elif k.startswith(("debug.sf.", "ro.surface_flinger.", "vendor.debug.sf.", "ro.vendor.idle_fps", "ro.vendor.fps.", "persist.sys.fpsctrl", "persist.sys.autofps")):
            category = "display_surfaceflinger"
        elif k.startswith(("persist.sys.powmillet", "persist.sys.brightmillet", "persist.sys.millet")):
            category = "xiaomi_millet_freezer"
        elif k.startswith(("vendor.boostfwk.", "ro.mtk_perf", "ro.iorapd.")):
            category = "scheduler_boost"
        elif "thermal" in k or "charging" in k:
            category = "thermal_charging"
        elif k in ("ro.vendor.memsize", "ro.vendor.cpufreq"):
            category = "hardware_info_spoof"

        finding = "Retain (standard baseline)"
        action = "RETAIN"
        risk = "low"
        if conflict:
            finding = f"Conflicting values across partitions/blocks: {distinct}"
            action = "RESOLVE_CONFLICT"
            risk = "medium"
        elif k == "debug.sf.frame_rate_multiple_threshold" and "120" in distinct:
            finding = "ROG Phone 6D 120Hz+ threshold on POCO M5 90Hz IPS LCD"
            action = "REVIEW_REMOVE"
            risk = "low"
        elif k.startswith("persist.sys.powmillet") or k.startswith("persist.sys.millet"):
            finding = "Xiaomi Millet freezer enabled alongside ASUS ROG AsusFreezer/AsusOptiFlex (potential dual-freezer contention)"
            action = "DOCUMENT_RUNTIME_TEST"
            risk = "medium"
        elif k == "ro.vendor.memsize":
            finding = "Hardcoded '8 GB' UI display string in vendor/build.prop:715 (POCO M5 ships in 4GB/6GB RAM variants)"
            action = "REVIEW_REMOVE"
            risk = "low"

        audit_rows.append(
            {
                "category": category,
                "key": k,
                "values": " | ".join(distinct),
                "conflict": "YES" if conflict else "NO",
                "occurrences": len(occs),
                "sources": sources,
                "finding": finding,
                "recommended_action": action,
                "regression_risk": risk,
            }
        )

    # Check init.rc writes to thermal, zram, swappiness, cpufreq, schedtune, uclamp, charging
    init_tuning_writes = []
    disable_thermal_refs = []
    for rc in sorted(EXTRACTED_DIR.rglob("*.rc")):
        if "boot\\vendor_ramdisk" in str(rc) or "factory_init" in rc.name or "meta_init" in rc.name:
            continue
        rel = rc.relative_to(EXTRACTED_DIR).as_posix()
        for ln_no, raw in enumerate(rc.read_text("utf-8", "replace").splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if "disable_thermal" in s or "disable_throttling" in s or "thermal-nolimits" in s:
                disable_thermal_refs.append(f"{rel}:{ln_no}: {s}")
            if s.startswith(("write ", "swapon_all ")) and any(
                t in s for t in ("zram", "swappiness", "dirty_", "min_free_kbytes", "vfs_cache_pressure", "uclamp", "cpufreq", "thermal", "charge", "input_suspend")
            ):
                init_tuning_writes.append({"source": f"{rel}:{ln_no}", "statement": s})

    with (REPORTS_DIR / "tuning-audit.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(
            cf,
            fieldnames=[
                "category",
                "key",
                "values",
                "conflict",
                "occurrences",
                "sources",
                "finding",
                "recommended_action",
                "regression_risk",
            ],
        )
        writer.writeheader()
        writer.writerows(audit_rows)

    summary = {
        "tuning_property_keys_audited": len(audit_rows),
        "conflicting_tuning_keys": [r for r in audit_rows if r["conflict"] == "YES"],
        "disable_thermal_init_references": disable_thermal_refs,
        "init_tuning_writes_count": len(init_tuning_writes),
        "init_tuning_writes_sample": init_tuning_writes[:40],
        "zram_fstab": (EXTRACTED_DIR / "vendor" / "etc" / "fstab.enableswap").read_text("utf-8", "replace").strip(),
    }
    (REPORTS_DIR / "phase7-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
