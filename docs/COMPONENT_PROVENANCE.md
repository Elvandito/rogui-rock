# Component Provenance

**Validation Scope:** Static offline inspection only. **Not physically tested; no connected device was used.**

## 1. Supplied Input Archives & Images (`reports/input-sha256.txt`)

| Input Path | Size (bytes) | SHA-256 | Provenance & Static Verification |
|---|---|---|---|
| `input/ROGUI4.0_ROCKPORT_Android14.zip` | 4,755,729,599 | `f9e94109afd9f880cbb3f46147a5be2d0392e9911787395755430404edb186d3` | Maintainer-supplied ROM port (`by:ChocoStyn` in `updater-script`), read-only, CRC-32 `30/30` OK |
| `input/OrangeFox_R12-Unofficial-rock.img` | 67,108,864 | `5e150208a9a82d23c59ad8cce2ce607335c4c4de2f569f2bfe57af9c13dcf993` | Unofficial OrangeFox R12 `VNDRBOOT` v4 recovery (`POCO/twrp_rock/rock:99.87.36`), exact base of ROM's `vendor_boot.img` minus `androidboot.selinux=permissive` |
| `input/KernelSU-Next-Spoofed.apk` | 11,859,167 | `84558aca2f82367f66534a7776aacb08f71d19fcb4e82d712c689d961f0e602b` | KernelSU Next `v3.4.0-spoofed` (`yhaxhr.birgvn.bmwbne`, `versionCode=33294`, `arm64-v8a`/`x86_64`, APK v2/v3 signed) |
| `input/adb_enable.zip` | 2,318 | `f431cff87717535d240b14035e40e849c57465690184d8f76fcdb65d11ba9fb8` | Third-party Magisk module (`id=adb_enable` v1.0, author `mohamad supangat`) — **REJECTED (`MOD-001` critical TCP port 7777 root ADB exposure)** |
| `PLAN.md` | 30,078 | `339296ff8daaa1a935b611566c48d68a758ce896896dd523ff20392d7b7795a7` | Project specification |

## 2. Verified In-ROM Component Provenance

| Component | Verified Static Provenance | Signing / Build Evidence |
|---|---|---|
| `system`, `system_ext`, `product` | ASUS ROG Phone 6D (`ASUS_AI2203`, `sys_mssi_64_ww_armv82-user`, Android 14 `UP1A.231005.007/34.0804.1204.107`, patch `2025-01-01`) | Official ASUS `AI2203` release X.509 platform key (`f63e66425633e0bc`) across all 70 `android.uid.system` APKs |
| `vendor` / `vendor_dlkm` | Xiaomi HyperOS MT6789 (`POCO/stone_p_global/stone:14/UP1A.231005.007/OS2.0.20.0.UMOCNXM`, `V1.0.13_xiaomi.s0mp1.k6789v1.64_P129`, VNDK 31, patch `2024-10-01`) | Stock Xiaomi policy backed up at `/vendor/etc/selinux/selinux.zip`; active `/vendor/etc/selinux/` was overwritten with ROG 6D policy |
| `boot.img` kernel & KernelSU LKM | Google GKI `5.10.198-android12-9-00085-g226a9632f13d-ab11136126` (HyperOS 1.0.12 `V816.0.12.0.ULUMIXM` AVB footer) + `ksuinit` + `kernelsu.ko` (`g1a879d6a866f`, `vermagic=5.10.252-dirty`) | `CONFIG_KSU` not set; LKM mode via `CONFIG_KPROBES=y` |
| Transsion Camera | `/system_ext/app/TranssionCamera/TranssionCamera.apk` (`com.transsion.camera` v12.0.01.001, `targetSdk=33`, `arm64-v8a`) | Signed by `InfinixMobility` (`a2f1535b2e2e6b70`); unprivileged `/system_ext/app/` |
| Via Browser | `/product/app/AsusBrowser/AsusBrowser.apk` (`mark.via.gp` v7.3.3, `targetSdk=36`) | Signed by `CN=Various Tu` (`3df7f89d3b8d1315`); unprivileged `/product/app/` |
| Boot animation | `/system/media/bootanimation.zip` (`1080 2408 60`, 482 entries, 100% STORED) | Matches POCO M5 1080×2408 FHD+ display |
| DT2W fix module | `BLOCKED` — not yet supplied in `input/` | Pending maintainer download |
