# Static Validation & Offline Test Report — ROGUI 4.0 ROCK PORT

**Generated:** 2026-12-08 08:42:00 UTC  
**Target:** POCO M5 (MediaTek MT6789, codename `rock`) — Android 14  
**Notice:** **Not physically tested; no connected device was used.** A static `PASS` confirms only the checked offline condition and does not certify boot or hardware operation.

## 1. Automated Offline Validation Checks

| Check ID | Validation Job | Static Status | Details |
|---|---|---|---|
| `CHK-01` | Input SHA-256 verification | `PASS` | All 5 inputs match SHA-256 exactly |
| `CHK-02` | Archive CRC & dynamic partition size consistency | `PASS` | crc_check_passed=True, dynamic_op_list_matches_reconstructed_imgs=True |
| `CHK-03` | Boot headers & AVB guardrail consistency | `PASS` | boot_hdr_v=4, vendor_boot_hdr_v=4, vbmeta_flags=0x3 |
| `CHK-04` | VINTF matrix alignment & XML well-formedness | `PASS` | vintf_docs=68, target_fcm=6, xml_errors=0, missing_dev_hals=0, missing_fw_hals=0 |
| `CHK-05` | SELinux restoration CIL syntax & balance | `PASS` | balanced_sexprs=True, statements=1736 |
| `CHK-06` | Privapp-permissions allowlist & APK inventory | `PASS` | apks_parsed=322, privapp_allowlist_violations=0 |
| `CHK-07` | Patch diff hygiene & zero ADB/fastboot guardrail | `PASS` | patch_files=9, malformed_patches=[], forbidden_device_cmds=[] |
| `CHK-08` | Findings JSON schema & VoLTE discipline | `PASS` | aggregated_findings=40, schema_errors=[] |
| `CHK-09` | Automated pytest offline unit & guardrail suite | `PASS` | 13 passed in 2.58s |

## 2. Aggregated Findings Ledger (`reports/all-findings.json`)

Total structured findings: **40** — `BLOCKED`: 3, `FAIL`: 26, `PASS`: 8, `UNKNOWN`: 3

| ID | Severity | Status | Component | Runtime Validation Required |
|---|---|---|---|---|
| `PROP-001` | `critical` | `FAIL` | vendor/odm SKU build properties | `True` |
| `PROP-002` | `high` | `FAIL` | ASUS project/device codename properties | `True` |
| `PROP-003` | `high` | `FAIL` | vendor/build.prop concatenated blocks & SDK/release override | `True` |
| `PROP-004` | `medium` | `FAIL` | system/build.prop malformed lines and spoofed props | `False` |
| `VINTF-001` | `info` | `PASS` | VINTF device manifest vs framework compatibility matrix (FCM level 6) | `True` |
| `VINTF-002` | `high` | `UNKNOWN` | android.hardware.dumpstate@1.1-service.xiaomi (Developer options ANR target) | `True` |
| `INIT-001` | `high` | `FAIL` | HBT zygote override on zygote64_32 MT6789 target | `True` |
| `INIT-002` | `medium` | `FAIL` | Init services referencing missing executables & duplicate service names | `True` |
| `OVL-001` | `high` | `FAIL` | Duplicate RRO overlays between /product/overlay (ROG 6D) and /vendor/overlay (rock) | `True` |
| `FEAT-001` | `medium` | `FAIL` | ASUS ROG Phone 6D hardware feature XMLs on POCO M5 | `True` |
| `BOOT-001` | `high` | `FAIL` | vendor_boot.img ramdisk provenance & kernel module vermagic mismatch | `True` |
| `BOOT-002` | `high` | `PASS` | AVB chain & stripped dynamic partition hashtrees | `True` |
| `FSTAB-001` | `high` | `FAIL` | First-stage vs second-stage fstab.mt6789 discrepancy (ext4-only & FBE vs DFE) | `True` |
| `FSTAB-002` | `info` | `PASS` | Dynamic partition sizes vs dynamic_partitions_op_list | `False` |
| `INIT-003` | `high` | `FAIL` | Static init respawn-loop services (displayfeature, lbs_dbg, loghidlsysservice) | `True` |
| `INIT-004` | `low` | `FAIL` | Stale start triggers targeting renamed/undefined vendor services | `True` |
| `PKG-001` | `high` | `FAIL` | META-INF/com/google/android/updater-script safety & device assertions | `True` |
| `SELINUX-001` | `critical` | `FAIL` | Active vendor_sepolicy.cil replaced with ASUS ROG 6D policy (38 vendor binaries unlabeled) | `True` |
| `SELINUX-002` | `high` | `FAIL` | Vibrator HAL sysfs labeling conflict ('Haptics: Pass, permissive') | `True` |
| `SELINUX-003` | `high` | `BLOCKED` | Global permissive SELinux (vendor_boot cmdline + typepermissive init_31_0) | `True` |
| `PRIVAPP-001` | `info` | `PASS` | Privileged permission allowlists (ro.control_privapp_permissions=enforce) & X.509 platform certs | `False` |
| `APPSEC-001` | `medium` | `PASS` | Bundled third-party port APKs (TranssionCamera & Via Browser) | `True` |
| `ROOTSEC-001` | `high` | `FAIL` | KernelSU LKM + /force_debuggable & /adb_debug.prop in boot.img | `True` |
| `VOLTE-001` | `medium` | `UNKNOWN` | IMS / VoLTE / VoWiFi stack (IMPLEMENTATION_PRESENT_UNVERIFIED) | `True` |
| `DT2W-001` | `medium` | `FAIL` | Double-Tap to Wake (ASUS framework vs Xiaomi TouchFeature HAL) | `True` |
| `FP-001` | `medium` | `FAIL` | Side-mounted capacitive fingerprint vs ASUS under-display FOD permission XML | `True` |
| `CAM-001` | `low` | `FAIL` | Camera props, Google Lens OEM camera target, and TranssionCamera integration | `True` |
| `NFC-001` | `medium` | `FAIL` | NFC SKU gating (stone_p only) and world-writable /dev/nq-nci permissions | `True` |
| `DEVOPT-001` | `critical` | `BLOCKED` | ROGAsusSettings EnableVerboseVendorLoggingPreferenceController -> dumpstate HAL ANR | `True` |
| `OVL-002` | `medium` | `FAIL` | 7 byte-identical duplicate RRO packages across /product/overlay and /vendor/overlay | `True` |
| `FOD-001` | `medium` | `FAIL` | False asus.hardware.fingerprint_on_display feature read by AsusSystemUI & AsusLauncher | `True` |
| `BOOTANIM-001` | `info` | `PASS` | /system/media/bootanimation.zip format and POCO M5 display geometry | `False` |
| `LENS-001` | `low` | `FAIL` | Google Lens OEM camera target & TranssionCamera / Via Browser APK integration | `True` |
| `MOD-001` | `critical` | `FAIL` | adb_enable.zip (ADB debugging fix module) | `True` |
| `ROOT-001` | `medium` | `FAIL` | KernelSU Next LKM (boot.img) & KernelSU-Next-Spoofed.apk | `True` |
| `BOOT-004` | `info` | `PASS` | OrangeFox_R12-Unofficial-rock.img vs ROM vendor_boot.img | `True` |
| `MOD-002` | `medium` | `BLOCKED` | DT2W fix module (not yet supplied in input/) | `True` |
| `PERF-001` | `medium` | `FAIL` | Conflicting SurfaceFlinger refresh-rate & idle timer properties | `True` |
| `PERF-002` | `info` | `PASS` | Thermal safety, charging limits, zRAM & PSI LMK baseline | `True` |
| `PERF-003` | `low` | `UNKNOWN` | Dual freezer overlap (Xiaomi Millet + ASUS Freezer) & hardcoded ro.vendor.memsize | `True` |
