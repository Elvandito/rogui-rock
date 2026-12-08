# ROGUI 4.0 ROCK PORT — Offline Audit & Improvement Workspace

Offline-only audit, defect remediation, CI validation, and release engineering workspace for **ROGUI 4.0 ROCK PORT** (Android 14 port from ASUS ROG Phone 6D Ultimate onto POCO M5 / MediaTek MT6789 / `rock`).

> **Validation Notice:** **Not physically tested; no connected device was used.** All checks in this repository are deterministic offline static validations. A physical POCO M5 test pass is mandatory before declaring any build stable or release-ready.

## Summary of Audited Baseline & Patches

- **Base ROM:** `ROGUI4.0_ROCKPORT_Android14.zip` (`system`/`system_ext`/`product`: ASUS ROG Phone 6D `34.0804.1204.107` Android 14 `mssi`; `vendor`: Xiaomi HyperOS MT6789 `OS2.0.20.0.UMOCNXM` / `V1.0.13` VNDK 31; `boot.img`: Google GKI `5.10.198-android12-9` + KernelSU LKM `kernelsu.ko`; `vendor_boot.img`: `OrangeFox_R12-Unofficial-rock.img` + `androidboot.selinux=permissive`).
- **Reports:** [docs/STATIC_TEST_REPORT.md](file:///D:/workspace/docs/STATIC_TEST_REPORT.md), [docs/BASELINE.md](file:///D:/workspace/docs/BASELINE.md), [docs/PARTITION_MAP.md](file:///D:/workspace/docs/PARTITION_MAP.md), [docs/DEVICE_COMPATIBILITY.md](file:///D:/workspace/docs/DEVICE_COMPATIBILITY.md), [docs/SECURITY_AUDIT.md](file:///D:/workspace/docs/SECURITY_AUDIT.md), [docs/PERFORMANCE_POLICY.md](file:///D:/workspace/docs/PERFORMANCE_POLICY.md), [docs/KNOWN_LIMITATIONS.md](file:///D:/workspace/docs/KNOWN_LIMITATIONS.md), [docs/RELEASE_CHECKLIST.md](file:///D:/workspace/docs/RELEASE_CHECKLIST.md), [reports/kernel-audit.md](file:///D:/workspace/reports/kernel-audit.md).
- **Scoped Reversible Patches:** `patches/sepolicy/`, `patches/init/`, `patches/vendor/`, `patches/framework/`, `patches/overlays/`, `patches/packages/`.
- **Release Manifests:** [output/SHA256SUMS](file:///D:/workspace/output/SHA256SUMS), [output/COMPONENTS.json](file:///D:/workspace/output/COMPONENTS.json).

## Running Offline Validation Locally

```powershell
python tools/validate/run_offline_suite.py
python -m pytest tests/scripts/ -v
```

## Backup & Rollback Guidance (Physical Device Stage Only)

1. Before flashing any modified ROM on a physical POCO M5 in Orfox R12.0, back up stock `boot_a/b`, `vendor_boot_a/b`, `vbmeta_a/b`, `vbmeta_system_a/b`, `vbmeta_vendor_a/b`, `nvram`, `nvdata`, `persist`, and `userdata`.
2. **Rollback:** Restore stock `boot`, `vendor_boot`, and `vbmeta*` backups or re-flash stock HyperOS fastboot/recovery package (`V816.0.12.0.ULUMIXM` or matching regional firmware). Do **not** flash `OrangeFox_R12-Unofficial-rock.img` over the ROM's `vendor_boot.img` without keeping `androidboot.selinux=permissive` until SELinux enforcing mode is verified on hardware.
3. **Repacking Notice:** Rebuilding modified `ext4` dynamic partition images (`system.img`, `system_ext.img`, `product.img`, `vendor.img`) while preserving Linux `security.selinux` extended attributes requires Linux `mke2fs` + `e2fsdroid` host tools (not available natively on Windows); do not repack `ext4` images on Windows without xattrs, and never repack as EROFS without updating `vendor_boot`'s `first_stage_ramdisk/fstab.mt6789`.
