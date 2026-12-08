# Phase 6 — Kernel, Root (KernelSU Next), Recovery & Module Compatibility Audit

**Target:** POCO M5 / MT6789 (`rock` / `rock_p` / `stone_p`) — ROGUI 4.0 Android 14 Port  
**Validation Type:** **Static binary, IKCONFIG, ramdisk, and module audit only. Not physically tested; no connected device was used.**

---

## 1. Kernel Binary & Configuration Summary

Evidence: [reports/boot-image-audit.json](file:///D:/workspace/reports/boot-image-audit.json), [extracted/boot/kernel.config](file:///D:/workspace/extracted/boot/kernel.config), [reports/phase6-summary.json](file:///D:/workspace/reports/phase6-summary.json)

| Property | Observed Value |
|---|---|
| Kernel Banner | `Linux version 5.10.198-android12-9-00085-g226a9632f13d-ab11136126` |
| Toolchain | Android Clang 12.0.5 + LLD 12.0.5 (Google GKI build `Wed Nov 22 14:16:37 UTC 2023`) |
| Architecture | `arm64` (`CONFIG_ARM64=y`) |
| Boot Image Provenance | Stock HyperOS 1.0.12.0 Global (`V816.0.12.0.ULUMIXM`) GKI `boot.img` (`ANDROID!` v4) |
| Module Support | `CONFIG_MODULES=y`, `CONFIG_MODVERSIONS=y`, `CONFIG_MODULE_SIG` not set (allows unsigned LKM loading) |
| KernelSU In-Kernel Hooks | `CONFIG_KSU` not set (stock GKI kernel; KernelSU runs via **LKM mode** using `CONFIG_KPROBES=y`) |
| Filesystems | `CONFIG_EXT4_FS=y`, `CONFIG_F2FS_FS=y`, `CONFIG_EROFS_FS=y`, `CONFIG_OVERLAY_FS=y` |
| SELinux Kernel Config | `CONFIG_SECURITY_SELINUX=y`, `CONFIG_SECURITY_SELINUX_DEVELOP=y` (permits `androidboot.selinux=permissive`) |
| USB & BPF | `CONFIG_USB_CONFIGFS=y`, `CONFIG_USB_CONFIGFS_F_FS=y`, `CONFIG_USB_OTG=y`, `CONFIG_BPF_JIT_ALWAYS_ON=y` |
| Kernel Rebuild Policy | **No kernel source tree supplied.** Per `PLAN.md` §5 Phase 6, the kernel is **not** recompiled or replaced. |

### Kernel Module Loading & KMI Split (`BOOT-001`, `BOOT-004`)
- **`vendor_boot.img` vs. `input/OrangeFox_R12-Unofficial-rock.img`:**
  - `OrangeFox_R12-Unofficial-rock.img` (`VNDRBOOT` v4, SHA-256 `5e150208...13dcf993`) has the exact same `vendor_ramdisk_size` (`50,595,398` B), `dtb_size` (`197,217` B), and AVB fingerprint (`POCO/twrp_rock/rock:99.87.36/SP2A.220405.004/runner09250312:eng/test-keys`) as the ROM's `vendor_boot.img`.
  - The sole header difference is the cmdline: `OrangeFox_R12-Unofficial-rock.img` has `bootopt=64S3,32N2,64N2`, whereas the ROM's `vendor_boot.img` appends `androidboot.selinux=permissive`.
  - First-stage `vendor_ramdisk/lib/modules/` (`modules.load`: 340 lines) carries 193 `.ko` modules built against `5.10.101-perf-android12-9` (+ 2 flashlight modules from `5.10.168`), while `/vendor/lib/modules` (`init.insmod.mt6789.cfg`) carries 191 `.ko` modules built against `5.10.198-perf-android12-9` (+ 7 `millet_*.ko` modules from `5.10.168`).
- **Why Permissive SELinux Does NOT Guarantee Arbitrary Kernel Compatibility:**
  - Arbitrary kernel swaps require matching **Android 12-5.10 GKI KMI symbol CRCs** (`CONFIG_MODVERSIONS=y`) across both `vendor_ramdisk` (193 `.ko`s) and `/vendor/lib/modules` (198 `.ko`s), plus `CONFIG_KPROBES=y` for LKM `kernelsu.ko`. Permissive SELinux only masks MAC denials (such as the 38 unlabeled vendor binaries from `SELINUX-001` and `awinic_sysfs` vibrator from `SELINUX-002`); it does not resolve kernel symbol ABI mismatches.

---

## 2. Root & Helper Module Audit (`reports/root-module-audit.csv`)

### 2.1 KernelSU Next (`boot.img` LKM + `input/KernelSU-Next-Spoofed.apk`)
- **Boot Ramdisk Integration:** `boot.img` replaces `/init` with `ksuinit` (`606,912` B), which loads `/kernelsu.ko` (`372,952` B, `version=g1a879d6a866f`, `vermagic=5.10.252-dirty SMP preempt mod_unload modversions aarch64`) with `/ksu_config` (`allow_shell=1 bundled=1`) and chains `/init.real`.
- **Manager APK:** `input/KernelSU-Next-Spoofed.apk` (SHA-256 `84558aca...1f0e602b`) is `v3.4.0-spoofed` (`versionCode=33294`, spoofed package `yhaxhr.birgvn.bmwbne`, `arm64-v8a`/`x86_64`, `targetSdk=36`, APK Signature Scheme v2/v3, bundles `libksud.so`, `libkernelsu.so`, `libadbroot.so`).
- **Note:** `allow_shell=1` in `/ksu_config` pre-grants root capability to the `shell` UID (`2000`), which amplifies the severity of `adb_enable.zip` below.

### 2.2 Critical Security Finding — `input/adb_enable.zip` (`MOD-001` — CRITICAL)
- **Provenance:** `id=adb_enable`, `version=1.0`, `author=mohamad supangat`, SHA-256 `f431cff8...11ba9fb8`, originally written for a headless/broken-screen device (`README.md`).
- **What `system.prop` sets via `resetprop`:**
  - `persist.sys.usb.config=mtp,adb`
  - `ro.secure=0`
  - `ro.adb.secure=0` (disables USB host RSA key authorization!)
  - `ro.debuggable=1` (duplicates `boot.img`'s `/adb_debug.prop`)
  - `service.adb.root=1` & `persist.sys.root_access=1`
  - `persist.adb.notify=0` (hides the "USB debugging connected" notification!)
  - **`service.adb.tcp.port=7777` (opens unauthenticated ROOT ADB over Wi-Fi/TCP port 7777!!)**
- **What `sepolicy.rule` injects:** `allow adbd su process dyntransition` and **`allow su * * *`**.
- **Assessment:** **DO NOT SHIP OR RECOMMEND `adb_enable.zip` AS-IS.** Exposing unauthenticated root `adbd` over TCP port `7777` with `persist.adb.notify=0` and `ro.adb.secure=0` allows any host on the same Wi-Fi network to obtain a silent root shell. Instead, fix the underlying USB gadget default cleanly (removing `persist.sys.usb.config=none` overrides and keeping `ro.adb.secure=1` so Android's native Developer Options USB Debugging toggle + RSA authorization prompt work safely without `adb_enable.zip`).

### 2.3 DT2W Fix Module (`MOD-002` — `BLOCKED`)
- No DT2W module archive has been placed in `input/` yet. As established in Phase 4 (`DT2W-001`), POCO M5's Novatek touchscreen (`nt36672c.ko`) exposes DT2W via `/dev/xiaomi-touch` and `vendor.xiaomi.hardware.touchfeature@1.0-service` (mode `14`), whose SELinux domain `touchfeature_exec` was missing in active ASUS policy and is restored in [poco_m5_restored_vendor_types.cil](file:///D:/workspace/patches/sepolicy/poco_m5_restored_vendor_types.cil). Once supplied, the DT2W module must be audited for wakelocks and duplicate boot triggers.
