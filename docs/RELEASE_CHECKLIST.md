# Release & Boot-Chain Integrity Checklist

**ROM:** ROGUI 4.0 ROCK PORT (Android 14)  
**Target Hardware:** POCO M5 / Redmi 11 Prime 4G (MediaTek MT6789, codenames `rock`, `rock_p`, `stone_p`)  
**Documented Recovery Baseline:** Orfox R12.0  
**Validation Status:** **Static validation only. Not physically tested; no connected device was used.**

---

## 1. Boot Chain & Partition Integrity Summary (Phase 2 Audit)

Evidence files:
- [reports/boot-image-audit.json](file:///D:/workspace/reports/boot-image-audit.json)
- [reports/init-audit.csv](file:///D:/workspace/reports/init-audit.csv) (269 `.rc` files audited)
- [reports/fstab-audit.csv](file:///D:/workspace/reports/fstab-audit.csv) (5 `fstab` files cross-checked)
- [reports/phase2-findings.json](file:///D:/workspace/reports/phase2-findings.json)

### Boot & Verified Boot Topology
1. **`boot.img` (`ANDROID!` Header v4):**
   - Kernel: `Linux version 5.10.198-android12-9-00085-g226a9632f13d-ab11136126` (Google Android 12-5.10 GKI, `IKCONFIG` present).
   - AVB footer provenance: Stock HyperOS 1.0.12.0 (`V816.0.12.0.ULUMIXM`, security patch `2024-10-01`).
   - Ramdisk integration: Patched with KernelSU LKM loader (`init` = `ksuinit` -> `init.real`, `kernelsu.ko` `version=g1a879d6a866f` `vermagic=5.10.252-dirty`), `/force_debuggable`, and `/adb_debug.prop`.
2. **`vendor_boot.img` (`VNDRBOOT` Header v4):**
   - Cmdline: `bootopt=64S3,32N2,64N2 androidboot.selinux=permissive`.
   - AVB footer provenance: Custom recovery-repacked `vendor_boot` (`POCO/twrp_rock/rock:99.87.36/SP2A.220405.004`).
   - First-stage kernel modules: 193 `.ko` modules with `vermagic=5.10.101-perf-android12-9-...` + 2 flashlight `.ko` modules from `5.10.168`, whereas `/vendor/lib/modules` carries 191 `.ko` modules from `5.10.198-perf-android12-9-...` + 7 `millet_*.ko` modules from `5.10.168`.
3. **AVB (`vbmeta*.img`):**
   - `vbmeta.img` has **`flags=0x3`** (`VERIFICATION_DISABLED | HASHTREE_DISABLED`).
   - `system.img`, `system_ext.img`, `product.img`, and `vendor.img` have **no AVB footers** (`has_avb_footer=false`).
   - **Hard Guardrail:** `vbmeta.img` `flags=0x3` must **not** be altered unless full AVB hashtree footers and chained keys are regenerated.
4. **Filesystem & Encryption Guardrails (`fstab.mt6789`):**
   - `[vendor_ramdisk]/first_stage_ramdisk/fstab.mt6789` mounts `system`, `system_ext`, `vendor`, and `product` as **`ext4` only** (unlike `/vendor/etc/fstab.mt6789` which lists `ext4` and `erofs`). Repacked partitions **must remain `ext4`**.
   - `/vendor/etc/fstab.mt6789:31` uses `fileencryptable=...` (DFE / optional encryption on `/data`), whereas `vendor_boot` first-stage `fstab.mt6789:35` lists `fileencryption=...`.

---

## 2. Pre-Release Offline Gate Checklist (Static Validation)

- [x] **Input SHA-256 & ZIP CRC-32 verified** ([reports/input-sha256.txt](file:///D:/workspace/reports/input-sha256.txt), [reports/input-inventory.json](file:///D:/workspace/reports/input-inventory.json))
- [x] **Dynamic partition sizes match `dynamic_partitions_op_list` exactly** (`8,566,636,544` / `10,173,579,264` bytes; `1.50 GiB` super headroom)
- [x] **All dynamic partitions formatted as `ext4`** (required by `vendor_boot` `first_stage_ramdisk/fstab.mt6789`)
- [x] **`vbmeta.img` `flags=0x3` preserved** when dynamic partition AVB hashtree footers are absent
- [x] **SKU properties (`build_rock.prop`, `build_rock_p.prop`, `build_stone_p.prop`) & `ASUS_A12203` typo patched** ([vendor_sku_and_codename_fixes.patch](file:///D:/workspace/patches/vendor/vendor_sku_and_codename_fixes.patch))
- [x] **Init respawn-loop & NFC permission defects patched** ([init_mt6789_stop_respawn_loops.patch](file:///D:/workspace/patches/init/init_mt6789_stop_respawn_loops.patch), [init.rock.nfc.rc.patch](file:///D:/workspace/patches/init/init.rock.nfc.rc.patch))
- [x] **SELinux & privileged permission audit completed + 191 verbatim vendor types & Haptics fix prepared** ([docs/SECURITY_AUDIT.md](file:///D:/workspace/docs/SECURITY_AUDIT.md), [patches/sepolicy/](file:///D:/workspace/patches/sepolicy/README.md))
- [x] **Developer options `EnableVerboseVendorLoggingPreferenceController` -> dumpstate HAL ANR traced, source-patched, and offline-tested (`8/8` pytest); prebuilt APK rebuild explicitly documented as `BLOCKED` pending Settings source/platform key** ([0001-Async-EnableVerboseVendorLoggingPreferenceController.patch](file:///D:/workspace/patches/packages/ROGAsusSettings/0001-Async-EnableVerboseVendorLoggingPreferenceController.patch))
- [x] **Duplicate `/product/overlay` vs `/vendor/overlay` RRO conflicts audited (7 byte-identical pairs) + FOD/Lens/SurfaceFlinger patches prepared** ([patches/overlays/README.md](file:///D:/workspace/patches/overlays/README.md), [system_fod_and_buildprop.patch](file:///D:/workspace/patches/framework/system_fod_and_buildprop.patch), [product_sf_tuning_cleanup.patch](file:///D:/workspace/patches/overlays/product_sf_tuning_cleanup.patch))
- [x] **`updater-script` hardened with `rock`/`stone` device assertion, `|| abort(...)` guards on all 10 raw boot/vbmeta writes, and Android 14 `metadata` fix** ([updater-script-and-metadata.patch](file:///D:/workspace/patches/packages/updater-script-and-metadata.patch))
- [x] **Offline CI validation suite passes 100% of deterministic checks (`9/9` checks, `13/13` pytest)** ([reports/STATIC_TEST_REPORT.md](file:///D:/workspace/reports/STATIC_TEST_REPORT.md), [.github/workflows/offline-audit.yml](file:///D:/workspace/.github/workflows/offline-audit.yml))
- [x] **Output `SHA256SUMS`, `COMPONENTS.json`, rollback instructions, and `KNOWN_LIMITATIONS.md` generated** ([output/SHA256SUMS](file:///D:/workspace/output/SHA256SUMS), [output/COMPONENTS.json](file:///D:/workspace/output/COMPONENTS.json), [docs/KNOWN_LIMITATIONS.md](file:///D:/workspace/docs/KNOWN_LIMITATIONS.md))
- [ ] **Linux host `ext4` repack (`mke2fs` + `e2fsdroid`) preserving `security.selinux` xattrs** (blocked on Windows host without WSL; run on Linux builder when assembling flashable ZIP)

---

## 3. Physical-Device Validation Checklist (`RUNTIME_TEST_REQUIRED` — Cannot Be Certified Offline)

> **Warning:** None of the items below have been or can be tested in this offline environment. A physical POCO M5 maintainer test pass is mandatory before declaring any build release-ready.

- [ ] Backup stock `boot`, `vendor_boot`, `vbmeta*`, `super`, `nvram`, `nvdata`, `persist`, and `userdata` before flashing
- [ ] Flash in Orfox R12.0 recovery and verify `updater-script` exits cleanly on both `rock_p` (non-NFC) and `stone_p` (NFC) hardware
- [ ] Verify cold boot to launcher without `init` respawn spam in `dmesg`
- [ ] Open **Settings -> System -> Developer options** and verify zero ANR/crash
- [ ] Verify ADB debugging toggle, USB MTP, and OTG
- [ ] Verify Wi-Fi, Hotspot, Bluetooth, Bluetooth audio, Cellular data/voice, and test VoLTE registration on live carrier SIM
- [ ] Verify Camera (photo/video/torch), Audio/Mic, Haptics, Side-mounted Fingerprint, NFC (`stone_p`), SD card, DT2W, Charging, and Deep Sleep
