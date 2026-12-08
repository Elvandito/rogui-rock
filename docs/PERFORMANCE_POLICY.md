# Performance, Memory & Battery Policy — ROGUI 4.0 ROCK PORT

**Target:** POCO M5 / MediaTek Helio G99 (MT6789, 90 Hz IPS LCD, 4 GB / 6 GB RAM, 5000 mAh)  
**Validation Type:** **Static configuration audit only.** No performance, FPS, or battery-life improvement is claimed from static inspection alone. **Not physically tested; no connected device was used.**

---

## 1. Safety & Baseline Verification

Evidence: [reports/tuning-audit.csv](file:///D:/workspace/reports/tuning-audit.csv) (144 tuning property keys audited), [reports/phase7-summary.json](file:///D:/workspace/reports/phase7-summary.json).

| Domain | Static Status | Observed Configuration |
|---|---|---|
| **Thermal Safety** | `PASS` | `vendor.thermal-hal-2-0.mtk` and `mi_thermald` are active; `0` init scripts reference `disable_thermal.conf`, `disable_throttling.conf`, or `thermal-nolimits.conf`. Early-boot CPU min-freq and `uclamp.min=100` boosts in `init.cgroup.rc` cleanly reset to `0` at `sys.boot_completed=1`. |
| **Charging Safety** | `PASS` | `health-hal-2-1`, `fuelgauged`, and `micharge-hal-1-0` remain enabled; no charging-limit bypasses detected. (`mi_thermald` and `micharge-hal-1-0` SELinux domains restored in `patches/sepolicy/`.) |
| **Adaptive Memory & zRAM** | `PASS` | `fstab.enableswap` configures `zram0` at `55%` RAM (`lz4`, `swappiness=100`); `lmkd` uses PSI stall monitoring (`psi_complete_stall_ms=35`, `thrashing_limit=30`, `swap_free_low_percentage=10`). Reclaim is adaptive and not disabled. |
| **SurfaceFlinger & Refresh Rate** | `FAIL` | `/product/etc/build.prop:55-58` (ROG Phone 6D 165 Hz OLED) conflicts with `/vendor/build.prop:634,677-678` (POCO M5 90 Hz IPS LCD) on `set_idle_timer_ms` (`1500` vs `3000`), `set_touch_timer_ms` (`1500` vs `3000`), `enable_frame_rate_override` (`0` vs `false`), and `debug.sf.frame_rate_multiple_threshold=120`. |
| **Idle Wake Sources** | `FAIL` | 3 non-`oneshot` init services target missing `/system/bin/*` binaries (`displayfeature`, `lbs_dbg`, duplicate `loghidlsysservice`), risking periodic `init` respawn wakeups. |
| **Dual Freezer Overlap** | `UNKNOWN` | `vendor/build.prop:687-690` enables Xiaomi Millet (`persist.sys.powmillet.enable=true`) alongside ASUS `AsusFreezer` / `AsusOptiFlex`. Retained unchanged offline pending runtime standby testing. |

---

## 2. Change Ledger (Removal of Contradictory/Harmful Residue Only)

Per `PLAN.md` §3 & Phase 7, **no arbitrary performance tweaks are added**; only contradictory source-device residue and dead respawn loops are patched reversibly:

| Change / Patch | Rationale & Evidence | Expected Effect | Regression Risk & Rollback | Runtime Verification Proposal |
|---|---|---|---|---|
| [patches/overlays/product_sf_tuning_cleanup.patch](file:///D:/workspace/patches/overlays/product_sf_tuning_cleanup.patch) | Removes ROG 6D 120Hz/165Hz SurfaceFlinger overrides (`set_idle_timer_ms=1500`, `set_touch_timer_ms=1500`, `frame_rate_multiple_threshold=120`, `enable_frame_rate_override=0`) from `/product/etc/build.prop:55-58` so POCO M5's stock `/vendor/build.prop:634,677-678` (`3000 ms`, `false`) governs the 90 Hz IPS panel without conflict. | Eliminates cross-partition SurfaceFlinger timer conflict; preserves stock 90 Hz -> 60 Hz idle step-down timing. | Low; revert patch to restore `1500 ms` ROG timers. | Measure `dumpsys SurfaceFlinger` refresh-rate transitions and jank stats (`dumpsys gfxinfo`) during 60/90 Hz scrolling. |
| [patches/init/init_mt6789_stop_respawn_loops.patch](file:///D:/workspace/patches/init/init_mt6789_stop_respawn_loops.patch) | Disables missing MIUI `/system/bin/displayfeature` (`init.mt6789.rc:1293-1305`), missing `/system/bin/lbs_dbg` (`init.connectivity.common.rc:54`), and duplicate `loghidlsysservice` (`init.mt6789.rc:1119`), and removes `init.hbt.rc`'s unconditional `zygote`/`surfaceflinger` overrides on native `zygote64_32` MT6789. | Eliminates dead-binary `init` respawn wakeups and restores `onrestart restart zygote_secondary`. | Low; revert single `.rc` diff. | Inspect `dmesg` / `logcat -b events` for 0 `init: Control message: Could not find` lines and check `dumpsys batterystats` idle wakeups over 8h overnight standby. |
| **Retained unchanged:** `zramsize=55%`, `ro.lmk.*`, `init.cgroup.rc`, `persist.sys.powmillet.*` | Stock MT6789 HyperOS adaptive memory/CPU/thermal policies; modifying without live memory-pressure traces risks app-kill regressions. | Preserves baseline stability. | N/A | Run `dumpsys meminfo`, `cat /proc/swaps`, and `dumpsys thermalservice` under 30-minute load on hardware. |
