# Known Limitations & Runtime Validation Requirements

**ROM:** ROGUI 4.0 ROCK PORT (Android 14)  
**Target:** POCO M5 / Redmi 11 Prime 4G (`rock` / `rock_p` / `stone_p`, MediaTek MT6789)  
**Audit Scope:** **Offline static validation only. Not physically tested; no connected device was used.**

---

## 1. Fundamental Offline Audit Boundary

Static analysis of `ext4` filesystem images, VINTF manifests, `init` scripts, SELinux CIL policies, kernel binaries, and APK bytecode can prove **configuration consistency, symbol/interface presence, and deterministic defects**, but **cannot certify physical hardware operation or boot success**.

None of the following can be claimed as working from offline analysis alone:
- Booting to Android launcher on physical hardware
- VoLTE / ViLTE / VoWiFi registration and call audio
- Camera sensor capture, autofocus, torch current, and video encoding
- Charging negotiation, thermal throttling under load, and deep-sleep battery drain
- Speaker/microphone acoustic routing, Dirac DSP stability, and Bluetooth audio latency
- Wi-Fi throughput, SoftAP tethering NAT, GPS lock, NFC tap/HCE, SD card I/O, OTG power, and Haptics

---

## 2. Subsystem-Specific Known Limitations

### 2.1 VoLTE / IMS (`IMPLEMENTATION_PRESENT_UNVERIFIED`)
- **Static State:** `IMPLEMENTATION_PRESENT_UNVERIFIED` ([reports/hardware-integration-matrix.csv](file:///D:/workspace/reports/hardware-integration-matrix.csv)).
- **What Exists:** `/system_ext/priv-app/ImsService/ImsService.apk` (`com.mediatek.ims`, `android.uid.phone`) contains HIDL `vendor.mediatek.hardware.mtkradioex@3.0` client bindings matching `vendor`'s `IMtkRadioEx@3.0` (`imsSlot1`/`imsSlot2`) and `IRadio@1.6` (`imsAospSlot1`/`imsAospSlot2`), alongside all 9 vendor IMS/VoWiFi daemons (`volte_ua`, `volte_stack`, `volte_imcb`, `volte_imsm_93`, `volte_md_status`, `wfca`, `epdg_wod`, `xcap`, `bip`).
- **Known Risks:**
  1. All 9 vendor IMS daemons had undefined SELinux file types in the active ASUS `vendor_sepolicy.cil` (restored statically in [poco_m5_restored_vendor_types.cil](file:///D:/workspace/patches/sepolicy/poco_m5_restored_vendor_types.cil)).
  2. `ImsService.apk` originates from ASUS's Android 14 `alps-mp-u0.mssi1` branch (`mt6983`), whereas `mtkfusionrild` and modem `md1img` originate from Xiaomi's `alps-mp-s0.mp1` branch (`mt6789`). Live carrier SIM + modem MBN + SIP registration testing is mandatory.

### 2.2 SELinux Permissive Mode (`SELINUX-003` — `BLOCKED` Offline)
- `vendor_boot.img` currently passes `androidboot.selinux=permissive` and `vendor_sepolicy.cil` includes `(typepermissive init_31_0)`.
- While Phase 3 restored 191 missing POCO M5 vendor SELinux types and fixed the `/sys/class/leds/vibrator` (`awinic_sysfs` vs `sysfs_vibrator`) conflict, switching to `enforcing` offline is unsafe until live `dmesg` / `logcat` `avc: denied` logs are collected on hardware.

### 2.3 NFC Hardware Variant Limitation (`stone_p` Only)
- POCO M5 exists in **NFC (`stone_p`)** and **non-NFC (`rock_p` / `rock`)** hardware SKUs.
- NFC HAL (`android.hardware.nfc@1.2-service`) and `android.hardware.nfc*.xml` feature permissions are SKU-gated under `/vendor/odm/.../stone_p/`. Non-NFC `rock_p` devices physically lack the NXP NFC controller.

### 2.4 Double-Tap to Wake (DT2W) & ADB Debugging External Modules
- **DT2W (`MOD-002` — `BLOCKED`):** POCO M5's Novatek touchscreen (`nt36672c.ko`) exposes DT2W via `/dev/xiaomi-touch` and `vendor.xiaomi.hardware.touchfeature@1.0-service` (mode `14`), which ASUS ROG Settings does not natively call without a userspace helper/module. The DT2W module archive has not yet been supplied in `input/`.
- **ADB Debugging (`MOD-001` — Critical Security Risk):** `input/adb_enable.zip` (`id=adb_enable`, SHA-256 `f431cff8...11ba9fb8`) sets `service.adb.tcp.port=7777`, `ro.secure=0`, `ro.adb.secure=0`, `service.adb.root=1`, `persist.adb.notify=0`, and `allow su * * *`, exposing silent unauthenticated root ADB over Wi-Fi TCP port 7777. Do **not** ship `adb_enable.zip`; instead remove `persist.sys.usb.config=none` overrides cleanly while keeping `ro.adb.secure=1`.

### 2.5 ROG Phone 6D Hardware Features Absent on POCO M5
- ROG Phone 6D hardware features present in `/system/etc/permissions/` — including **AirTrigger ultrasonic grip sensors**, **ROG Vision rear matrix display** (`asus.hardware.rogvision`), **Pixelworks display processor** (`asus.software.pixelworks`), **Dual-Band Simultaneous Wi-Fi** (`asus.software.dual_wifi`), and **Optical Under-Display Fingerprint (FOD)** (`asus.hardware.fingerprint_on_display`) — have **no physical hardware** on POCO M5 (which has a 90 Hz IPS LCD and a side-mounted capacitive FPC/Goodix fingerprint sensor).

### 2.6 Kernel, OrangeFox Recovery & First-Stage Module Split (`BOOT-001`, `BOOT-004`)
- `boot.img` runs Google GKI `5.10.198-android12-9` with `kernelsu.ko` (`version=g1a879d6a866f`, `vermagic=5.10.252-dirty`, `ksu_config='allow_shell=1 bundled=1'`). `input/KernelSU-Next-Spoofed.apk` (`yhaxhr.birgvn.bmwbne` v3.4.0-spoofed) is a user-installed manager APK whose live `ksud` handshake requires physical boot.
- `input/OrangeFox_R12-Unofficial-rock.img` is the exact base image of the ROM's `vendor_boot.img`, except the ROM's `vendor_boot.img` appends `androidboot.selinux=permissive` to cmdline. Flashing `OrangeFox_R12-Unofficial-rock.img` *after* flashing the ROM would revert cmdline to enforcing (triggering `SELINUX-001`/`SELINUX-002` failures unless SELinux patches are applied).
- `vendor_boot.img` bundles 193 first-stage `.ko` modules from `5.10.101-perf-android12-9`, while `/vendor/lib/modules` bundles 191 `.ko` modules from `5.10.198-perf-android12-9`. Arbitrary third-party kernel replacement is **not** guaranteed compatible solely because SELinux is permissive; any replacement kernel must preserve Android 12-5.10 GKI KMI symbol CRCs (`CONFIG_MODVERSIONS=y`).
