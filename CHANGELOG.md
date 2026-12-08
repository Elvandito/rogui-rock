# Changelog

All notable changes to the ROGUI 4.0 ROCK PORT offline audit and improvement workspace are documented here.

## [0.1.0-offline-audit] — 2026-12-08

**Validation Status:** Static validation only (`9/9` offline checks, `13/13` pytest tests). **Not physically tested; no connected device was used.**

### Added
- **Phase 0:** Workspace governance (`AGENTS.md`, `.gitignore`), immutable SHA-256 intake (`tools/inventory/intake.py`, `reports/input-sha256.txt`, `reports/input-inventory.json`), and `docs/BASELINE.md`, `docs/PARTITION_MAP.md`, `docs/COMPONENT_PROVENANCE.md`.
- **Phase 1:** Windows-native streaming `sdat_br_to_img.py`, `ext4_reader.py`, and `audit_phase1_compatibility.py` producing `docs/DEVICE_COMPATIBILITY.md`, `reports/vintf-audit.json`, `reports/property-audit.csv`, and `reports/service-audit.csv`.
- **Phase 2:** Pure-Python `unpack_boot.py` and `audit_phase2_boot_init.py` producing `reports/boot-image-audit.json`, `reports/init-audit.csv`, `reports/fstab-audit.csv`, and `docs/RELEASE_CHECKLIST.md`.
- **Phase 3:** SELinux CIL/xattr/APK audit (`audit_phase3_security.py`) and verbatim source-backed SELinux restoration patches (`patches/sepolicy/poco_m5_restored_vendor_types.cil` restoring 191 missing POCO M5 types, `patches/sepolicy/vendor_file_contexts.patch` fixing Haptics `awinic_sysfs` override), plus `docs/SECURITY_AUDIT.md`, `reports/sepolicy-findings.csv`, and `reports/privapp-permissions.csv`.
- **Phase 4:** Hardware integration audit (`audit_phase4_hardware.py`), `reports/hardware-integration-matrix.csv` (VoLTE classified `IMPLEMENTATION_PRESENT_UNVERIFIED`), `docs/KNOWN_LIMITATIONS.md`, and `patches/init/init.rock.nfc.rc.patch`.
- **Phase 5:** DEX bytecode disassembly of `ROGAsusSettings.apk` confirming `EnableVerboseVendorLoggingPreferenceController` main-thread blocking (`waitForDeclaredService` + `getService(retry=true)`), source patch (`patches/packages/ROGAsusSettings/0001-Async-EnableVerboseVendorLoggingPreferenceController.patch`), `8/8` offline `pytest` suite (`tests/scripts/test_verbose_vendor_logging_controller.py`), RRO overlay audit (`reports/overlay-audit.csv`), `reports/apk-audit.csv`, and framework/overlay patches.
- **Phase 6:** Intake and audit of `adb_enable.zip` (flagged critical `FAIL`: opens unauthenticated root TCP port 7777 — rejected), `KernelSU-Next-Spoofed.apk`, and `OrangeFox_R12-Unofficial-rock.img`; produced `reports/kernel-audit.md` and `reports/root-module-audit.csv`.
- **Phase 7:** Performance, thermal, zRAM, and LMK audit (`reports/tuning-audit.csv`, `docs/PERFORMANCE_POLICY.md`) and reversible cleanup patches (`patches/overlays/product_sf_tuning_cleanup.patch`, `patches/init/init_mt6789_stop_respawn_loops.patch`, `patches/vendor/vendor_sku_and_codename_fixes.patch`).
- **Phase 8:** Automated offline validation suite (`tools/validate/run_offline_suite.py`), CI guardrail tests (`tests/scripts/test_findings_schema_and_ci.py`), GitHub Actions workflow (`.github/workflows/offline-audit.yml`), and `reports/STATIC_TEST_REPORT.md`.
- **Phase 9:** Hardened `patches/packages/updater-script-and-metadata.patch`, release manifest generator (`tools/packaging/generate_release_manifest.py`), `output/SHA256SUMS`, and `output/COMPONENTS.json`.
