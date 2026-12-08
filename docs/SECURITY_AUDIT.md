# Phase 3 — SELinux & Security Hardening Audit

**Target:** POCO M5 (`rock` / MT6789) — ROGUI 4.0 Android 14 Port  
**Validation Type:** **Static policy & APK manifest validation only.** Runtime SELinux validation requires physical hardware. **Not physically tested; no connected device was used.**

---

## 1. Executive Summary of Security & SELinux Architecture

Static inspection of all CIL policies, on-disk `ext4` `security.selinux` extended attributes (9,123 inodes), boot ramdisks, and all 322 bundled APKs uncovered the **exact root cause** of the port's permissive SELinux requirement, Haptics permissive dependency, and vendor HAL domain gaps:

1. **Overwritten `/vendor/etc/selinux/` (`SELINUX-001` — Critical):**
   - The porter backed up POCO M5's original Xiaomi HyperOS `/vendor/etc/selinux/` directory into [selinux.zip](file:///D:/workspace/extracted/vendor/etc/selinux/selinux.zip) and replaced active [vendor_sepolicy.cil](file:///D:/workspace/extracted/vendor/etc/selinux/vendor_sepolicy.cil) and [vendor_file_contexts](file:///D:/workspace/extracted/vendor/etc/selinux/vendor_file_contexts) with **ASUS ROG Phone 6D Ultimate's (`mt6983`) vendor SELinux policy**.
   - While this satisfied ASUS `system` vendor-property references (`plat_sepolicy_vers.txt = 31.0`, boot-time `secilc` compilation because `precompiled_sepolicy` was removed), it **deleted 191 POCO M5 Xiaomi/MediaTek SELinux types**.
   - As a result, **35 on-disk `security.selinux` file types across 38 `/vendor/bin/*` and `/vendor/bin/hw/*` executables are undefined** in the active policy — including:
     - `hal_dumpstate_impl_exec` (`/vendor/bin/hw/android.hardware.dumpstate@1.1-service.xiaomi` — Developer options dumpstate HAL)
     - `touchfeature_exec` (`/vendor/bin/hw/vendor.xiaomi.hardware.touchfeature@1.0-service` — DT2W / touch HAL)
     - `hal_displayfeature_xiaomi_default_exec`, `hal_micharge_default_exec`, `hal_misys_default_exec` (`misys@1.0..4.0`), `hal_mimd_default_exec`, `mi_thermald_exec`, `mi_ric_exec`, `mi_ic_exec`
     - All 9 MediaTek/Xiaomi IMS/VoLTE/VoWiFi daemons (`volte_ua_exec`, `volte_stack_exec`, `volte_imcb_exec`, `volte_imsm_93_exec`, `volte_md_status_exec`, `wfca_exec`, `epdg_wod_exec`, `xcap_exec`, `bip_exec`).
   - At runtime, the Linux kernel remaps undefined xattr types to `u:object_r:unlabeled:s0`. Because `init` has no domain transition from `unlabeled`, under `androidboot.selinux=permissive` **all 38 vendor daemons execute directly inside the privileged `u:r:init:s0` domain**, and under `enforcing` mode **`init` refuses to start every one of them**.

2. **Root Cause of `"Haptics | Pass, permissive"` (`SELINUX-002` — High):**
   - Active ASUS `vendor_file_contexts` relabels `/sys/class/leds/vibrator(/.*)?` to `u:object_r:awinic_sysfs:s0` (for ROG Phone 6D's Awinic RichTap linear motor) and drops POCO M5's 5 `(genfscon sysfs .../leds/vibrator (u object_r sysfs_vibrator ...))` rules from `selinux.zip`.
   - POCO M5's `/vendor/bin/hw/android.hardware.vibrator-service.mediatek` (`hal_vibrator_default`) only has SELinux `allow` rules for `sysfs_vibrator`, so enforcing mode blocks vibrator sysfs writes.

3. **Source-Backed Policy Restoration vs. Offline Enforcing Blocker (`SELINUX-003` — Blocked Offline):**
   - Because `selinux.zip` inside `/vendor/etc/selinux/` contains POCO M5's authentic vendor policy (which links against ASUS's `plat_sepolicy.cil` + `mapping/31.0.cil` with **0 undefined symbols**), we extracted **100% verbatim, zero-guess restoration patches** in [patches/sepolicy/](file:///D:/workspace/patches/sepolicy/README.md):
     - [poco_m5_restored_vendor_types.cil](file:///D:/workspace/patches/sepolicy/poco_m5_restored_vendor_types.cil) (191 types, 1,736 CIL statements, including POCO M5's `sysfs_vibrator` `genfscon` rules)
     - [vendor_file_contexts.patch](file:///D:/workspace/patches/sepolicy/vendor_file_contexts.patch) (disables the `awinic_sysfs` override on `/sys/class/leds/vibrator` and appends 158 POCO M5 `vendor_file_contexts` lines).
   - **Why Enforcing Is Not Forced Offline:** Even after restoring all 191 vendor types, `(typepermissive init_31_0)` and `androidboot.selinux=permissive` remain required until live `avc: denied` logs are captured on physical hardware for cross-OEM ASUS `system_server` <-> Xiaomi `vendor` calls.

---

## 2. On-Disk Inode Xattr & Domain Transition Inventory

Full machine-readable findings: [reports/sepolicy-findings.csv](file:///D:/workspace/reports/sepolicy-findings.csv) and [reports/phase3-findings.json](file:///D:/workspace/reports/phase3-findings.json).

- **Total inodes scanned across `system.img`, `system_ext.img`, `product.img`, `vendor.img`:** `9,123`
- **Inodes missing `security.selinux` xattr completely:** `0` (`PASS`)
- **Inodes with `security.selinux` types undefined in active CIL:** `38` files across `35` Xiaomi/MTK types (`FAIL` -> resolved statically by `poco_m5_restored_vendor_types.cil`)
- **Normal-boot `init` service definitions lacking `init`/`init_31_0` transition:** `64` (primarily the 38 Xiaomi/IMS vendor services above, plus `/system_ext/etc/init/init.hbt.rc:29` pointing `zygote` at symlink `/system/bin/app_process` (`system_file`) instead of `/system/bin/app_process64` (`zygote_exec`), and MediaTek `aee` helper services).
- **`/product/etc/selinux/product_sepolicy.cil`:** Defines 13 private ASUS product types (`rog_service`, `asus_game_mode_service`, `auralight_service`, etc.) with no vendor-facing public types; `init` treats `/product/etc/selinux/mapping/31.0.cil` as optional when absent.

---

## 3. APK Signatures, Shared UIDs & `privapp-permissions` Audit

Full ledger (202 privileged / `sharedUserId` packages): [reports/privapp-permissions.csv](file:///D:/workspace/reports/privapp-permissions.csv)  
Full 322-APK manifest inventory: [reports/apk-manifest-inventory.json](file:///D:/workspace/reports/apk-manifest-inventory.json)

| Check | Status | Static Evidence |
|---|---|---|
| `ro.control_privapp_permissions=enforce` compliance | `PASS` | **0 missing allowlist entries** across all `*/priv-app/*` APKs against the 326 `privileged` permissions defined in `framework-res.apk`. |
| `sharedUserId` X.509 certificate consistency (`android.uid.system`, `phone`, `systemui`, `nfc`, `se`, `shell`) | `PASS` | All 70 `android.uid.system` APKs, 10 `android.uid.phone` APKs, and 2 `android.uid.systemui` APKs are signed with the **same official ASUS `AI2203` release certificate** (`f63e66425633e0bc`, `CN=AI2203,O=ASUSTeK COMPUTER INC.`). Zero `test-keys`. |
| Engineering implication for `Settings.apk` patching | `INFO` | Because `Settings.apk` shares `android.uid.system` (`f63e66425633e0bc`), any bytecode patch to `Settings.apk` cannot simply be re-signed with `testkey` without either re-signing all 70 `android.uid.system` APKs + `framework-res.apk` or disabling package signature checks (which would weaken ROM security). |
| `TranssionCamera.apk` (`/system_ext/app/TranssionCamera/`) | `PASS` (with note) | Package `com.transsion.camera` (`v12.0.01.001`, `targetSdk=33`, `arm64-v8a`, signed by `InfinixMobility` `a2f1535b2e2e6b70`). Placed in unprivileged `/system_ext/app/` with no `sharedUserId`. Requests 2 privileged permissions (not granted) and declares 20 exported unprotected components (to be reviewed in Phase 5). |
| `AsusBrowser.apk` -> **Via Browser** (`/product/app/AsusBrowser/`) | `PASS` | Package `mark.via.gp` (`v7.3.3`, `targetSdk=36`, signed by `CN=Various Tu` `3df7f89d3b8d1315`). Unprivileged `/product/app/`, no `sharedUserId`, 0 privileged permissions requested. |

---

## 4. Root & ADB Debugging Security Review (`ROOTSEC-001`)

1. **KernelSU Integration (`boot.img` ramdisk):**
   - `/init` (`606,912` bytes) is `ksuinit`, loading `/kernelsu.ko` (`372,952` bytes, `version=g1a879d6a866f`, `vermagic=5.10.252-dirty`) before chaining `/init.real`.
   - String evidence in `kernelsu.ko` (`"KernelSU: Permissive SELinux, enforcing"`) indicates KernelSU manages its own `su` domain rules independently of global kernel permissive mode.
2. **Insecure ADB Defaults vs. Disabled Default USB Gadget:**
   - `boot.img` ramdisk includes `/force_debuggable` and [adb_debug.prop](file:///D:/workspace/extracted/boot/ramdisk/adb_debug.prop) (`ro.debuggable=1`, `ro.force.debuggable=1`, `ro.adb.secure=0`).
   - **Security Risk:** `ro.adb.secure=0` bypasses ADB's RSA public-key confirmation dialog (`/data/misc/adb/adb_keys`), allowing any USB host to gain shell access whenever `adbd` is active.
   - **Why ADB Still Needed a Maintainer Module:** [vendor/build.prop](file:///D:/workspace/extracted/vendor/build.prop#L170) (`lines 170, 692`) and [vendor/odm/etc/build.prop](file:///D:/workspace/extracted/vendor/odm/etc/build.prop#L30) force `persist.sys.usb.config=none` (and line `703` sets `ro.boot.verifiedbootstate=green`), preventing USB `adbd` gadget activation until overridden by a module or USB config toggle. In Phase 6 we will design a clean, secure USB/ADB configuration that keeps `ro.adb.secure=1` (host key prompt enabled).
