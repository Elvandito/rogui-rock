# Baseline Inventory — ROGUI 4.0 ROCK PORT

**Target:** POCO M5 (MediaTek MT6789, codename `rock`)  
**ROM:** ROGUI 4.0 ROCK PORT (`by:ChocoStyn` in `META-INF/com/google/android/updater-script`)  
**Validation Scope:** Static offline inspection only. **Not physically tested; no connected device was used.**

## 1. Original Inputs & Checksums

| File | Size (bytes) | SHA-256 | Status |
|---|---|---|---|
| `input/ROGUI4.0_ROCKPORT_Android14.zip` | 4,755,729,599 | `f9e94109afd9f880cbb3f46147a5be2d0392e9911787395755430404edb186d3` | Read-only, CRC-32 verified (`30/30` entries OK) |
| `PLAN.md` | 30,078 | `339296ff8daaa1a935b611566c48d68a758ce896896dd523ff20392d7b7795a7` | Reference plan |

Full machine-readable inventory: [reports/input-inventory.json](file:///D:/workspace/reports/input-inventory.json)  
Checksum manifest: [reports/input-sha256.txt](file:///D:/workspace/reports/input-sha256.txt)

## 2. Early Static Observations (Phase 0)

1. **OTA Metadata Residue (`extracted/images/META-INF/com/android/metadata`):**
   - `post-build=POCO/stone_p_id/stone:13/TP1A.220624.014/V14.0.5.0.TLUIDXM:user/release-keys`
   - `post-sdk-level=33`, `pre-device=ROCK,STONE`
   - Indicates leftover POCO X5 5G (`stone`) Android 13 metadata in the ROM ZIP wrapper.
2. **Permissive SELinux Kernel Cmdline (`reports/phase0-image-headers.json`):**
   - `vendor_boot.img` (`VNDRBOOT` v4) cmdline contains: `bootopt=64S3,32N2,64N2 androidboot.selinux=permissive`.
3. **AVB State (`reports/phase0-image-headers.json`):**
   - `vbmeta.img` has `flags=0x3` (verification and hashtree disabled), while `vbmeta_system.img` and `vbmeta_vendor.img` have `flags=0x0`.
4. **Boot Image Header (`reports/phase0-image-headers.json`):**
   - `boot.img` (`ANDROID!` v4) reports `os_version=12.0.0`, `os_patch_level=2023-11`, `kernel_size=19553919`, `ramdisk_size=1863796`.

## 3. Missing Prerequisites (Pending Maintainer Downloads)

The following items referenced in [PLAN.md](file:///D:/workspace/PLAN.md) are not yet present as separate inputs in `input/` (whether any are baked into the system/vendor/boot images will be determined in Phase 1/6):
- KernelSU Next package / source
- ADB debugging fix module
- DT2W fix module / patch
- Orfox R12.0 recovery image / metadata
- Settings / framework source code (for `EnableVerboseVendorLoggingPreferenceController` source-level fix)
- Python packages `brotli` and `pytest` (to be installed for Phase 1 dynamic partition decompression and automated tests)

## 4. Prioritized Patch Plan (Pending Phase 1+ Audit)

| Priority | Item | Status |
|---|---|---|
| P0 | Decompress & inspect `system`, `system_ext`, `product`, `vendor` (`build.prop`, VINTF, `init`, `fstab`) | Pending Phase 1 |
| P0 | Audit `Settings.apk` for `EnableVerboseVendorLoggingPreferenceController` -> vendor dumpstate HAL call | Pending Phase 1/5 |
| P0 | Audit SELinux contexts/policies and `privapp-permissions` | Pending Phase 3 |
| P1 | Hardware integration matrix (camera, audio, NFC, Wi-Fi, BT, cellular, DT2W, haptics) | Pending Phase 4 |
| P1 | Audit KernelSU Next, ADB fix, DT2W fix, and stock HyperOS 1.0.12 kernel/ramdisk | Pending Phase 6 |
| P2 | Fix `META-INF/com/android/metadata` (`stone` residue) and updater-script validation | Pending Phase 5/9 |
| P2 | Automated offline validation suite & CI | Pending Phase 8 |
| P3 | VoLTE static capability audit (runtime test required) | Pending Phase 4 |
