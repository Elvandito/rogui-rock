# SELinux Policy Patches (`patches/sepolicy/`)

**Validation Status:** **Static validation only. Not physically tested; no connected device was used.**

## Provenance & Zero-Guess Rule

Every rule in this directory is extracted **verbatim** from POCO M5's stock HyperOS vendor policy backup present inside the ROM at `/vendor/etc/selinux/selinux.zip` (`vendor_sepolicy.cil` and `vendor_file_contexts`). **Zero guessed SELinux rules were added.**

## Artifacts

1. [poco_m5_restored_vendor_types.cil](file:///D:/workspace/patches/sepolicy/poco_m5_restored_vendor_types.cil)
   - Generated deterministically by [generate_sepolicy_patches.py](file:///D:/workspace/tools/audit/generate_sepolicy_patches.py).
   - Restores **191 missing Xiaomi/MediaTek vendor SELinux types** (1,736 CIL statements) that were wiped out when `/vendor/etc/selinux/vendor_sepolicy.cil` was overwritten with ASUS ROG Phone 6D Ultimate's `vendor_sepolicy.cil`.
   - Restores `init_31_0` domain transitions for 38 `/vendor/bin/*` and `/vendor/bin/hw/*` executables (including `hal_dumpstate_impl_exec`, `touchfeature_exec`, `hal_displayfeature_xiaomi_default_exec`, `hal_micharge_default_exec`, `hal_misys_default_exec`, `mi_thermald_exec`, and 9 MediaTek/Xiaomi IMS/VoLTE daemons) so they no longer map to `u:object_r:unlabeled:s0` or run inside `u:r:init:s0`.
   - Restores POCO M5's 5 `(genfscon sysfs .../leds/vibrator (u object_r sysfs_vibrator ...))` rules for Haptics.
2. [vendor_file_contexts.patch](file:///D:/workspace/patches/sepolicy/vendor_file_contexts.patch)
   - Comments out ASUS ROG Phone 6D's Awinic RichTap override (`/sys/class/leds/vibrator(/.*)? u:object_r:awinic_sysfs:s0`) so `/vendor/bin/hw/android.hardware.vibrator-service.mediatek` (`hal_vibrator_default`) retains `sysfs_vibrator` access.
   - Appends 158 missing POCO M5 `vendor_file_contexts` entries from `selinux.zip`.

## Why Enforcing Mode Is NOT Forced Offline

Per `PLAN.md` §3 & Phase 3:
- `(typepermissive init_31_0)` in `vendor_sepolicy.cil` and `androidboot.selinux=permissive` in `vendor_boot.img` are **not** flipped to enforcing offline because:
  1. Runtime `avc: denied` interactions between ASUS ROG Android 14 `system_server` / `AsusSystemServer` / `AsusRouteMonitor` and Xiaomi MT6789 vendor HALs/sysfs nodes cannot be observed without physical hardware `dmesg`/`logcat`.
  2. Host `secilc` binary compilation + `neverallow` verification against the merged CIL candidate must be validated alongside live boot logs before removing `androidboot.selinux=permissive`.
