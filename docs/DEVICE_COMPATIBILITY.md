# Phase 1 — Port Architecture & Device Compatibility Audit

**Target:** POCO M5 (MediaTek Helio G99 / MT6789, codename `rock` / `rock_p` / `stone_p`)  
**Source Port Base:** ASUS ROG Phone 6D / 6D Ultimate (`ASUS_AI2203` / `ASUS_AI2203_D`, MediaTek Dimensity 9000+ `mt6983` `mssi`)  
**Validation Type:** **Static validation only.** Not physically tested; no connected device was used.

---

## 1. Partition & Provenance Matrix

All four dynamic partitions in `ROGUI4.0_ROCKPORT_Android14.zip` are standard Linux `ext4` images (`FILETYPE`, `EXTENTS`, `EXT_ATTR` with inline/block `security.selinux` labels preserved), plus Header v4 `boot.img` and `vendor_boot.img`.

| Partition / Image | Filesystem / Format | Entries | Actual Static Provenance | SDK / VNDK | Security Patch |
|---|---|---|---|---|---|
| `system.img` | `ext4` (`/` SAR) | 3,720 | ASUS ROG Phone 6D (`asus/WW_AI2203/ASUS_AI2203:14/UP1A.231005.007/34.0804.1204.107`, `sys_mssi_64_ww_armv82-user`, built `2025-03-04`; plus appended `google/husky/...` fingerprint at line 399) | SDK 34 | `2025-01-01` |
| `system_ext.img` | `ext4` (`/system_ext`) | 587 | ASUS ROG Phone 6D `mssi` (`34.0804.1204.107`), includes `/apex/com.android.vndk.v30.apex`, `v31.apex`, `v33.apex` | SDK 34 (provides VNDK 30/31/33) | `2025-01-01` |
| `product.img` | `ext4` (`/product`) | 404 | ASUS ROG Phone 6D (`34.0804.1204.107`), `ro.product.vndk.version=34`, GMS `14_202411` | SDK 34 / VNDK 34 | `2025-01-01` |
| `vendor.img` (incl. `/vendor/odm`, `/vendor/vendor_dlkm`) | `ext4` (`/vendor`) | 4,412 | Xiaomi HyperOS **2.0** (`POCO/stone_p_global/stone:14/UP1A.231005.007/OS2.0.20.0.UMOCNXM` in `vendor_dlkm/etc/build.prop:12`, `alps-mp-s0.mp1.tc8sp2-cs1-xm.V1.0.13_xiaomi.s0mp1.k6789v1.64_P129`, built `2024-10-11`), modified with `# rock` ASUS prop overrides | Vendor SDK 34 (overridden to 31 at line 195), `ro.vndk.version=31`, `first_api_level=31` | `2024-10-01` |
| `boot.img` | `ANDROID!` v4 (GKI) | 25 ramdisk entries | Android 12 GKI generic boot image (`Android/gsi_arm64/generic_arm64:12/SGR1.231107.001.A2/11139930`, `IKCONFIG` present) + `adb_debug.prop` (`ro.debuggable=1`, `ro.adb.secure=0`) | Header `12.0.0`, SDK 31 | `2023-11` |
| `vendor_boot.img` | `VNDRBOOT` v4 | 4,220 ramdisk entries | MT6789 first-stage + recovery/vendor ramdisk, `cmdline="bootopt=64S3,32N2,64N2 androidboot.selinux=permissive"` | — | — |

> **Important Provenance Correction:** Although maintainer notes state "Stock HyperOS 1.0.12 vendor", static evidence in [extracted/vendor/vendor_dlkm/etc/build.prop](file:///D:/workspace/extracted/vendor/vendor_dlkm/etc/build.prop#L10-L19) and [extracted/vendor/build_rock_p.prop](file:///D:/workspace/extracted/vendor/build_rock_p.prop#L4) shows the vendor tree was built on **2024-10-11** from **`OS2.0.20.0.UMOCNXM`** (`V1.0.13_xiaomi.s0mp1.k6789v1.64_P129`). Why both ROG Phone 6D (`mt6983`) and POCO M5 (`mt6789`) interoperate as well as they do is explained by MediaTek's shared **`mssi` (MediaTek Single System Image)** architecture and `/system_ext/apex/com.android.vndk.v31.apex` satisfying `ro.vndk.version=31`.

---

## 2. Compatibility Matrix (Static Validation)

Full machine-readable findings: [reports/phase1-findings.json](file:///D:/workspace/reports/phase1-findings.json)  
Full property ledger (1,467 entries, 148 conflicting keys): [reports/property-audit.csv](file:///D:/workspace/reports/property-audit.csv)  
Full VINTF audit (68 XML documents): [reports/vintf-audit.json](file:///D:/workspace/reports/vintf-audit.json)  
Full init service ledger (339 declarations): [reports/service-audit.csv](file:///D:/workspace/reports/service-audit.csv)

| ID | Area | Status | Severity | Summary & Evidence |
|---|---|---|---|---|
| `PROP-001` | SKU Properties (`rock` / `rock_p` vs `stone_p`) | `FAIL` | Critical | `vendor/build.prop:694` and `vendor/odm/etc/build.prop:32` import `build_${ro.boot.product.hardware.sku}.prop`. Only `build_stone_p.prop` (POCO M5 NFC SKU) is populated; `build_rock.prop` and `build_rock_p.prop` (non-NFC POCO M5 / Redmi 11 Prime) have blank `ro.product.{vendor,odm}.*` values and malformed `//:14/...` fingerprints ([build_rock_p.prop](file:///D:/workspace/extracted/vendor/build_rock_p.prop#L4-L16)). |
| `PROP-002` | ASUS Device Codename Typo (`A12203` vs `AI2203`) | `FAIL` | High | `system`, `system_ext`, and `product` use `ASUS_AI2203` (letter `I`), while `vendor/build.prop:179,726` and `vendor/odm/etc/build*.prop` use `ASUS_A12203` (digit `1`). With `ro.product.property_source_order=odm,vendor,product,system` ([system/build.prop](file:///D:/workspace/extracted/system/system/build.prop#L161)), `odm` wins and sets `ro.product.device=ASUS_A12203`. |
| `PROP-003` | Vendor SDK/Release Self-Overwrite & VNDK | `FAIL` | High | `vendor/build.prop:21-23` sets `ro.vendor.build.version.release=14` / `sdk=34`, then `# rock start` at lines `193-195` overwrites them with `release=12` / `sdk=31`. VNDK 31 (`ro.vndk.version=31`) **is** satisfied by `/system_ext/apex/com.android.vndk.v31.apex`. |
| `PROP-004` | Malformed `build.prop` Lines & Debug/Spoof Props | `FAIL` | Medium | `system/build.prop:49-55,59` contains invalid `[buildinfo.sh] KEY=VAL` lines; `system/build.prop:399` spoofs `google/husky/husky:14/...`; `boot/ramdisk/adb_debug.prop:1-3` sets `ro.debuggable=1` & `ro.adb.secure=0` against `system/build.prop:216-220`; `META-INF/com/android/metadata` still claims `stone` Android 13. |
| `VINTF-001` | VINTF Manifest & Matrix Alignment (FCM Level 6) | `PASS` | Info | 68 VINTF XML files parsed with 0 XML errors. Vendor declares target FCM level `6`; 0 non-optional framework or device HALs are missing at level 6 ([reports/vintf-audit.json](file:///D:/workspace/reports/vintf-audit.json)). |
| `VINTF-002` | Dumpstate Vendor HAL (`Developer options` ANR) | `UNKNOWN` | High | Vendor declares HIDL `android.hardware.dumpstate@1.1::IDumpstateDevice/default` ([android.hardware.dumpstate@1.1-service.xiaomi.xml](file:///D:/workspace/extracted/vendor/etc/vintf/manifest/android.hardware.dumpstate@1.1-service.xiaomi.xml)) and `/vendor/bin/hw/android.hardware.dumpstate@1.1-service.xiaomi` exists (`service vendor.dumpstate-1-1`, class `hal`). Android 14 FCM 6 permits HIDL 1.1 (FCM 7/8 moved to AIDL). Exact `Settings.apk` call chain and SELinux access will be audited in Phases 3 & 5. |
| `INIT-001` | MediaTek HBT `zygote` / `surfaceflinger` Override | `FAIL` | High | [init.hbt.rc](file:///D:/workspace/extracted/system_ext/etc/init/init.hbt.rc#L16-L51) (for 64-bit-only ARMv9 SoCs) uses `override` on `service surfaceflinger` and `service zygote`, unconditionally clobbering `init.zygote64_32.rc` on MT6789 (`ro.zygote=zygote64_32`) and dropping `onrestart restart zygote_secondary`. |
| `INIT-002` | Missing Service Executables & Duplicate Services | `FAIL` | Medium | 12 normal-boot services point to missing binaries, including 4 non-disabled services (`displayfeature` -> `/system/bin/displayfeature` non-oneshot; `lbs_dbg` -> `/system/bin/lbs_dbg` non-oneshot; `bootlogoupdater`; `vendor_flash_recovery`). `loghidlsysservice` is defined in both `init.mt6789.rc:1119` (missing `/system/bin` path) and `system_ext/etc/init/loghidlsysservice.rc:3` (valid `/system_ext/bin` path). |
| `OVL-001` | Duplicate RRO Overlays (`/product` vs `/vendor`) | `FAIL` | High | 7 overlay filenames appear in both `/product/overlay/` (ASUS ROG 6D) and `/vendor/overlay/` (POCO M5): `FrameworkResOverlay`, `FrameworkResOverlayExt`, `WifiResOverlay`, `WifiResMainlineOverlay`, `MtkSettingsResOverlay`, `SettingsProviderResOverlay`, `CellbroadcastUIResOverlay`. Higher-precedence `/product` overlays can shadow `rock` hardware values. |
| `FEAT-001` | Source-Device Hardware Feature XMLs | `FAIL` | Medium | `/system/etc/permissions/` advertises `asus.hardware.fingerprint_on_display` (contradicting POCO M5 side-mounted capacitive sensor `ro.hardware.fp.sideCap=true`), `asus.hardware.rogvision`, `asus.software.pixelworks`, and `asus.software.dual_wifi` (`ro.hardware.wlan.dbs=0`). Preserved untouched in Phase 1 pending consumer analysis in Phase 5. |
| `PART-001` | `fstab.mt6789` & AVB Consistency | `PASS` | Info | [fstab.mt6789](file:///D:/workspace/extracted/vendor/etc/fstab.mt6789#L9-L28) matches `[vendor_ramdisk]/first_stage_ramdisk/fstab.mt6789`: mounts logical `system`, `system_ext`, `vendor`, `product` (`ext4` or `erofs`), plus optional `mi_ext` (`nofail`). `vbmeta.img` has `flags=0x3` (verification + hashtree disabled), matching permissive/custom-port boot expectations. |

---

## 3. Exit Criteria Check (Phase 1)

- [x] Compare source-device (`ASUS_AI2203`, SDK 34) and target-device (`rock`/`stone_p`, MT6789, VNDK 31, FCM 6) properties across `system`, `system_ext`, `product`, `vendor`, `vendor/odm`, `vendor_dlkm`, and `boot` ramdisk.
- [x] Inspect VINTF manifests and compatibility matrices (`reports/vintf-audit.json`).
- [x] Inspect HAL declarations, service instances, and init service definitions (`reports/service-audit.csv`).
- [x] Check duplicate/conflicting properties (`reports/property-audit.csv`), services, overlays (7 duplicate RRO pairs), and hardware permission XMLs.
- [x] Inspect `fstab.mt6789`, logical partition groups, AVB headers/descriptors, and boot image headers.
- [x] Document all critical mismatches without blindly deleting source-device components.
