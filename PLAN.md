# ROGUI 4.0 ROCK PORT — ROM Improvement Project Plan

**Target:** POCO M5 (MediaTek MT6789, codename `rock`)  
**ROM:** ROGUI 4.0 ROCK PORT  
**Android base:** Android 14  
**Port base:** ROG Phone 6D Ultimate  
**Current device-side baseline:** Stock HyperOS 1.0.12 kernel and vendor  
**Development agent:** Google Antigravity CLI (`agy`)  
**Execution constraint:** All work must be possible without a connected POCO M5.

> This is a source-first improvement and audit plan. The supplied board checklist is a report of the current port, not independent proof that every feature is reliable. A feature must not be marked fixed or verified solely because its configuration, APK, module, or service exists.

---

## 1. Project goal

Turn the existing ROGUI 4.0 ROCK port into a maintainable, reproducible, safer, and better-integrated Android 14 ROM for POCO M5.

The work must:

- Preserve working hardware functionality reported in the current board check.
- Identify and fix port-specific defects through source, image, configuration, and binary analysis.
- Remove unnecessary port residue, duplicated services, conflicting overlays, and unsafe defaults.
- Improve boot reliability, framework/vendor compatibility, security policy, app integration, battery behavior, and user-facing consistency.
- Produce reproducible artifacts and a clear evidence-based release report.
- Never require a phone, ADB session, fastboot session, live logs, or physical device for the planned development and offline validation stages.

## 2. Current baseline supplied by the maintainer

### Reported board check

| Feature | Reported state | Offline work |
|---|---|---|
| OTG | Pass | Inspect USB configuration, init rules, permissions, and framework overlays |
| Flashlight | Pass | Inspect torch camera/HAL integration and overlays |
| Charging | Pass | Inspect power supply nodes, health HAL, power profiles, and init permissions |
| Camera | Pass | Audit camera provider, libraries, XML, permissions, and bundled camera app |
| Microphone | Pass | Audit audio policy, mixer paths, and permissions |
| Audio | Pass | Audit audio policy, mixer paths, effects, and vendor dependencies |
| Haptics | Pass, permissive | Audit vibrator HAL, service contexts, and SELinux denials/policy |
| NFC | Pass | Audit NFC HAL, firmware references, permissions, and overlays |
| Bluetooth | Pass | Audit Bluetooth stack/HAL, permissions, and vendor dependencies |
| Bluetooth audio | Pass | Audit audio routing, codecs/configuration, and policy |
| Wi-Fi | Pass | Audit Wi-Fi HAL, firmware paths, supplicant, init, and permissions |
| Hotspot | Pass | Audit tethering overlays, hostapd, and framework configuration |
| Cellular signal | Pass | Audit RIL/vendor interface, radio config, and telephony overlays |
| SD card | Pass | Audit vold, fstab, permissions, and storage overlays |
| VoLTE | Unknown | Static IMS/RIL/vendor capability audit; cannot certify without network/device testing |
| ADB debugging | Pass via module | Audit the module and its service/property changes; avoid duplicate mechanisms |
| Developer options | Opening page reportedly causes ANR/crash | Audit `EnableVerboseVendorLoggingPreferenceController` and vendor dumpstate HAL call path; prevent HAL work from blocking the main thread |

### Reported ROM details

- Base: ROG Phone 6D Ultimate.
- Android: 14.
- Kernel: Stock HyperOS 1.0.12.
- Vendor: Stock HyperOS 1.0.12.
- SELinux: Permissive; maintainer reports this permits changing kernels.
- Included: new boot animation, Transsion Camera, Via Browser, KernelSU Next.
- Separate fixes/modules referenced: ADB debugging fix and DT2W fix.
- Recovery instruction supplied by maintainer: Orfox R12.0.
- ROM status: port.

### Important unknowns

Do not guess these values. Discover them from the ROM package, source tree, metadata, or maintainer-provided files:

- Exact ROM archive name, checksum, partition layout, and image format.
- Exact POCO M5 firmware/build fingerprint and required firmware baseline.
- Exact source device fingerprint and framework/vendor provenance.
- Exact kernel image/config and whether the kernel is GKI or vendor-specific.
- Exact partition list and whether dynamic partitions, AVB, and retrofit metadata are used.
- Exact versions and source of KernelSU Next, ADB fix, DT2W fix, camera app, and recovery.
- Whether IMS/VoLTE is implemented, merely exposed in configuration, or unsupported.
- Exact Settings APK/source revision and whether `EnableVerboseVendorLoggingPreferenceController` is present or modified.
- Exact dumpstate vendor HAL interface/version and whether its service is declared, available, responsive, or absent in the target vendor image.
- Whether the ROM is currently built from source, assembled from extracted images, or modified as a prebuilt ZIP.

---

### Known Developer options ANR/crash

Maintainer-provided diagnosis: opening Developer options invokes `EnableVerboseVendorLoggingPreferenceController`, which calls the vendor dumpstate HAL synchronously on the main/UI thread. If that HAL service is absent, unavailable, or unresponsive, the call can block the UI thread and cause an ANR; the failure path may also crash the Settings page/process.

Treat this as the current working root-cause report, not independently verified source evidence. Confirm the exact call chain against the Settings APK/source revision and vendor service declarations before patching.

**Required fix direction:** remove synchronous dumpstate HAL work from the main-thread lifecycle path. Run optional HAL work asynchronously with a bounded timeout and lifecycle-safe cancellation. If the HAL is missing or unavailable, hide or disable only the vendor-logging preference and let the rest of Developer options load normally. Do not fake a successful HAL response or make the entire Developer options page depend on this optional service.

**Offline validation:** add tests/mocks for absent service, Binder lookup failure, remote exception, timeout/non-response, successful response, and lifecycle cancellation. Add a main-thread blocking assertion/static check. If only a prebuilt Settings APK is available and no source/buildable module exists, report that as a blocker rather than claiming the fix is implemented. Physical opening of Developer options remains a later device-only validation.

---

## 3. Non-negotiable constraints

1. **No connected device.** Do not run `adb`, `fastboot`, `heimdall`, `mtkclient`, device shell commands, or commands that wait for a USB device.
2. **No fake validation.** Static inspection cannot prove camera operation, VoLTE registration, charging behavior, Wi-Fi throughput, haptics, or boot success.
3. **No blind flashing instructions.** Do not change partition layout, firmware, boot chain, AVB state, or recovery requirements without evidence from the actual package and target device metadata.
4. **No destructive source operations.** Never delete original ROM images, proprietary blobs, or source archives. Work on copies and keep checksums.
5. **No invented proprietary binaries.** Do not fabricate HALs, firmware, modem files, vendor libraries, or device-specific blobs.
6. **No random property tweaks.** Every property or overlay change must have a documented reason, source, expected effect, and regression check.
7. **Do not claim VoLTE works** based only on an IMS APK, overlay, property, or manifest entry.
8. **Do not leave SELinux permissive as an unexamined final state.** First inventory denials and service domains; move toward enforcing only when policy can be justified and validated. If enforcing cannot be safely established offline, report it as unresolved rather than forcing it.
9. **Preserve a known-good baseline.** Every patch must be isolated, reversible, and documented.
10. **Respect licensing and provenance.** Record sources and redistribution constraints for every imported binary, APK, module, and firmware component.

---

## 4. Repository and workspace layout

Create this structure in the project workspace. Adapt names only after inspecting the actual input package.

```text
rogui-rock/
├── PLAN.md
├── AGENTS.md
├── README.md
├── CHANGELOG.md
├── docs/
│   ├── BASELINE.md
│   ├── DEVICE_COMPATIBILITY.md
│   ├── PARTITION_MAP.md
│   ├── COMPONENT_PROVENANCE.md
│   ├── SECURITY_AUDIT.md
│   ├── STATIC_TEST_REPORT.md
│   ├── KNOWN_LIMITATIONS.md
│   └── RELEASE_CHECKLIST.md
├── input/
│   └── README.md
├── extracted/
│   ├── system/
│   ├── system_ext/
│   ├── product/
│   ├── vendor/
│   ├── odm/
│   └── boot/
├── device/
│   └── xiaomi/rock/
├── patches/
│   ├── framework/
│   ├── vendor/
│   ├── sepolicy/
│   ├── init/
│   ├── overlays/
│   ├── packages/
│   └── kernel/
├── tools/
│   ├── inventory/
│   ├── audit/
│   ├── validate/
│   └── packaging/
├── tests/
│   ├── fixtures/
│   ├── expected/
│   └── scripts/
├── output/
│   └── .gitkeep
└── reports/
    └── .gitkeep
```

Keep large proprietary images and blobs out of Git unless the maintainer has the rights and the repository is explicitly private. Store input checksums and provenance records instead.

---

## 5. Work phases

### Phase 0 — Workspace intake and immutable baseline

**Tasks**

- Identify every supplied archive, image, script, module, APK, and text document.
- Record file size, SHA-256, detected format, and source.
- Detect ZIP integrity, nested archives, sparse images, Android sparse image headers, ext4, EROFS, boot images, vendor boot images, and payload-based OTA packages.
- Create a read-only copy of the original input and a separate working copy.
- Extract only formats that can be handled safely with available tools.
- Produce a partition and component inventory; do not assume partition names.

**Deliverables**

- `docs/BASELINE.md`
- `docs/PARTITION_MAP.md`
- `docs/COMPONENT_PROVENANCE.md`
- `reports/input-inventory.json`
- `reports/input-sha256.txt`

**Exit criteria**

- Every input is identified or explicitly listed as unknown.
- Original files remain unchanged.
- No device connection was used.

### Phase 1 — Port architecture and compatibility audit

**Tasks**

- Compare source-device and target-device properties: SDK, build fingerprint, ABI, VNDK level, vendor API level, security patch level, init version, and framework/vendor expectations.
- Inspect `build.prop` files across system, system_ext, product, vendor, and odm.
- Inspect VINTF manifests and compatibility matrices.
- Inspect framework compatibility matrix, HAL declarations, service instances, and init service definitions.
- Check for duplicate or conflicting services, properties, overlays, packages, and permission XML files.
- Inspect fstab, mount flags, logical partition metadata, dynamic partition groups, AVB metadata, and boot image headers.
- Identify dependencies on source-device-only paths, libraries, services, and hardware features.
- Build a compatibility matrix with `PASS`, `FAIL`, `UNKNOWN`, and evidence fields.

**Deliverables**

- `docs/DEVICE_COMPATIBILITY.md`
- `reports/vintf-audit.json`
- `reports/property-audit.csv`
- `reports/service-audit.csv`

**Exit criteria**

- All critical compatibility mismatches are documented.
- No source-device component is removed merely because its name looks unrelated.

### Phase 2 — Boot chain, init, and partition integrity

**Tasks**

- Inspect boot, vendor_boot, dtbo, vbmeta, recovery, and other supplied images when present.
- Parse boot header versions, page sizes, kernel/ramdisk presence, command line, OS version, and security patch metadata.
- Inspect ramdisk init scripts, fstab entries, first-stage mount rules, module loading, and property triggers.
- Check duplicate init actions, missing executable paths, invalid permissions, stale paths, and service restart loops that can be detected statically.
- Validate partition references against the discovered partition map.
- Check AVB descriptors and signing assumptions without attempting to bypass or rewrite verified boot.
- Compare the ROM's flash script with its actual image/partition contents.

**Deliverables**

- `reports/boot-image-audit.json`
- `reports/init-audit.csv`
- `reports/fstab-audit.csv`
- `docs/RELEASE_CHECKLIST.md`

**Exit criteria**

- Every image and partition reference is accounted for.
- No unsupported partition changes are introduced.

### Phase 3 — SELinux and security hardening

**Tasks**

- Inventory all file contexts, service contexts, property contexts, sepolicy rules, and policy version metadata.
- Find broad `allow` rules, wildcard access, duplicate rules, permissive domains, and suspicious `neverallow` conflicts.
- Trace each HAL and init service to its executable, domain transition, file labels, properties, and required device nodes.
- Audit the current permissive state and classify each policy gap by component and risk.
- Check APK permissions, shared UID use, privileged permissions, signature permissions, exported components, and privileged permission allowlists.
- Review root/module behavior, especially KernelSU Next and the ADB debugging fix.
- Do not generate policy rules from guessed denials. Require a source-backed explanation for every new rule.
- Prepare an enforcing candidate only if the policy can be checked against all available static policy constraints.

**Deliverables**

- `docs/SECURITY_AUDIT.md`
- `reports/sepolicy-findings.csv`
- `reports/privapp-permissions.csv`
- `patches/sepolicy/`

**Exit criteria**

- Every high-risk finding has a fix, a documented reason to defer, or a blocker.
- The report clearly distinguishes policy validation from runtime SELinux validation.

### Phase 4 — Hardware integration audit

Audit each reported board-check feature using only the ROM contents and available source references.

**Tasks**

- USB/OTG: USB configfs, init, permissions, gadget functions, and role-switch references.
- Flashlight/camera: camera provider declarations, camera HAL libraries, XML configuration, permissions, overlays, and Transsion Camera package compatibility.
- Charging/power: health and power HALs, power profiles, thermal configuration, charger services, and sysfs permissions.
- Audio/microphone/BT audio: audio policy XML, mixer paths, effects, Bluetooth audio configuration, codec declarations, and service dependencies.
- Haptics: vibrator HAL, service contexts, framework overlays, and required device-node access.
- NFC: HAL, firmware references, NFC permissions, and feature declarations.
- Wi-Fi/hotspot: HAL, firmware, supplicant, hostapd, tethering overlays, country-code defaults, and service permissions.
- Cellular: RIL, radio config, telephony overlays, carrier config, APN resources, IMS packages, and vendor dependencies.
- SD card: fstab, vold, storage permissions, and framework configuration.
- DT2W: identify the exact patch/module and determine whether its implementation is kernel-side, userspace-side, or both.

**VoLTE classification**

Use exactly one of these states:

- `IMPLEMENTATION_PRESENT_UNVERIFIED`
- `IMPLEMENTATION_INCOMPLETE`
- `NO_EVIDENCE_FOUND`
- `RUNTIME_TEST_REQUIRED`

Do not label VoLTE `PASS` without modem, carrier, IMS registration, and call-path runtime evidence.

**Deliverables**

- `reports/hardware-integration-matrix.csv`
- `docs/KNOWN_LIMITATIONS.md`
- Component-specific patches with evidence.

**Exit criteria**

- Each feature has evidence, a static finding, and a runtime-only limitation where applicable.
- Existing reported working features are not casually changed.

### Phase 5 — Framework, UI, and app integration

**Tasks**

- Audit ROG framework/resource overlays for source-device assumptions and invalid target references.
- Check overlay priority, duplicate resource definitions, invalid resource names, and package targeting.
- Audit Settings resources and trace the reported `EnableVerboseVendorLoggingPreferenceController` → vendor dumpstate HAL call. Fix the main-thread blocking path and make the optional vendor-logging preference fail safely when the HAL is unavailable.
- Check SystemUI, launcher, power menu, status bar, navigation, permissions, and default-app configuration.
- Review boot animation dimensions, frame format, archive structure, and references.
- Audit Via Browser and Transsion Camera APK metadata, ABI compatibility, SDK targeting, permissions, signatures, and privileged placement.
- Remove only demonstrably redundant or broken packages; preserve the supplied ROM identity and intended ROG experience.
- Avoid visual redesign unrelated to functional defects.

**Deliverables**

- `reports/overlay-audit.csv`
- `reports/apk-audit.csv`
- `patches/framework/`
- `patches/overlays/`
- `patches/packages/`

**Exit criteria**

- No invalid or conflicting overlay references remain in the audited scope.
- Trace the Developer options dumpstate-HAL call chain. Remove blocking HAL work from the UI thread or safely disable the optional preference when the service is unavailable. If source/build inputs are insufficient, document the blocker.
- App integration is documented without claiming runtime success.

### Phase 6 — Kernel, root, and module compatibility

**Tasks**

- Inspect the supplied stock HyperOS 1.0.12 kernel image and configuration if available.
- Record kernel version, architecture, build metadata, module support, module versioning, and relevant config options.
- Inspect KernelSU Next version, install method, boot integration, service scripts, and module directory layout.
- Audit the ADB debugging fix for property changes, init scripts, permissions, persistence, and conflicts with Android's native debugging controls.
- Audit DT2W fix for duplicated triggers, kernel interfaces, wakelock behavior, and boot-time assumptions.
- Check whether the ROM's permissive SELinux state is being used to hide integration failures.
- Do not compile or replace the kernel unless the exact matching source, toolchain, config, and required proprietary dependencies are available.
- Do not claim arbitrary kernel compatibility based on permissive SELinux alone.

**Deliverables**

- `reports/kernel-audit.md`
- `reports/root-module-audit.csv`
- `docs/KNOWN_LIMITATIONS.md`

**Exit criteria**

- Root and helper modules have documented install/uninstall behavior and no duplicate service ownership.
- Kernel changes are not made without matching source and build evidence.

### Phase 7 — Performance, memory, and battery review

**Tasks**

- Audit `init` tweaks, `build.prop`, power profiles, thermal profiles, scheduler settings, LMK/minfree settings, zRAM configuration, and background service policies.
- Detect duplicate, obsolete, contradictory, or unsupported tuning.
- Check that thermal safety is not weakened and that charging limits are not bypassed.
- Prefer removal of harmful or redundant tweaks over adding arbitrary values.
- Keep memory management adaptive; do not disable reclaim or force aggressive app killing.
- Check idle-related services and wake sources only where static configuration provides evidence.
- Produce a change ledger with the expected effect and regression risk for every tuning change.

**Deliverables**

- `reports/tuning-audit.csv`
- `docs/PERFORMANCE_POLICY.md`
- Reversible tuning patches.

**Exit criteria**

- Every retained tweak has a rationale and a measurable runtime test proposal.
- No performance or battery improvement is claimed from static inspection alone.

### Phase 8 — Automated offline validation and CI

Build scripts that can run on a Linux host or GitHub Actions runner without a phone.

**Validation jobs**

1. Input integrity and SHA-256 verification.
2. Archive integrity and extraction checks.
3. Image-format and partition inventory.
4. Boot image header parsing.
5. fstab and partition-reference consistency.
6. VINTF manifest/matrix checks using available Android host tools.
7. XML parsing for manifests, permissions, overlays, audio policy, and configuration files.
8. Duplicate property, service, package, and resource checks.
9. Init script syntax/path/permission checks.
10. SELinux policy compilation and static checks where policy sources and compatible tools exist.
11. APK metadata, signature, ABI, and permission inventory.
12. ZIP packaging integrity and expected file layout.
13. Reproducibility check: same inputs and toolchain should produce matching outputs where deterministic packaging is possible.
14. Generate machine-readable JSON and human-readable Markdown reports.

**CI behavior**

- Run on pull requests and main-branch updates.
- Fail on archive corruption, malformed XML, missing required files, invalid partition references, and other deterministic errors.
- Treat unavailable proprietary tools or missing source inputs as `UNKNOWN`/blocked, not as a pass.
- Never invoke ADB, fastboot, USB discovery, or physical-device tests.
- Store build logs and reports as CI artifacts.
- Do not publish or label a package as device-tested.

**Deliverables**

- `.github/workflows/offline-audit.yml`
- `tools/inventory/`
- `tools/audit/`
- `tools/validate/`
- `tools/packaging/`
- `reports/STATIC_TEST_REPORT.md`

### Phase 9 — Packaging and release engineering

**Tasks**

- Preserve the original package format and installation assumptions unless the audit proves they are wrong.
- Validate updater scripts and recovery compatibility against the supplied recovery version and documented recovery environment.
- Check ZIP paths, permissions, symlinks, duplicate entries, script line endings, and required files.
- Ensure installation scripts fail safely when required partitions or files are missing.
- Add backup/restore guidance and a clear rollback path where technically supported.
- Generate SHA-256 checksums and a component manifest.
- Separate static-validation status from physical-device validation status.
- Do not silently alter wipe/format behavior or add destructive commands.

**Deliverables**

- Reproducible ROM package, if all required inputs and tools exist.
- `CHANGELOG.md`
- `README.md`
- `docs/RELEASE_CHECKLIST.md`
- `output/SHA256SUMS`
- `output/COMPONENTS.json`

**Exit criteria**

- Package passes all available offline checks.
- Unknowns and device-only tests are clearly disclosed.
- No false claim of boot-tested or hardware-tested status.

---

## 6. Required automated test result format

Every finding must use this schema:

```json
{
  "id": "SELINUX-001",
  "component": "vibrator HAL",
  "severity": "high",
  "status": "FAIL",
  "evidence": [
    "path/to/file:line or extracted image reference"
  ],
  "finding": "Specific observed issue",
  "proposed_fix": "Minimal reversible change",
  "validation": "Offline test that proves the static property",
  "runtime_validation_required": true,
  "limitations": "What cannot be established without hardware"
}
```

Allowed statuses: `PASS`, `FAIL`, `UNKNOWN`, `BLOCKED`, `NOT_APPLICABLE`.

Severity: `critical`, `high`, `medium`, `low`, `info`.

A static `PASS` means only that the checked static condition passed. It does not mean the feature works on a physical phone.

---

## 7. Antigravity CLI execution workflow

### Install and verify

Use the official Google Antigravity CLI installation instructions for the host OS. On Linux:

```bash
curl -fsSL https://antigravity.google/cli/install.sh | bash
agy --help
agy models
```

### Initialize the workspace

```bash
mkdir -p ~/projects/rogui-rock
cd ~/projects/rogui-rock
git init
```

Copy the ROM ZIP, source files, modules, and this `PLAN.md` into the workspace's `input/` directory. Do not extract or modify the only copy of the original archive.

### Start in planning mode

```bash
agy --mode plan
```

Paste this instruction into Antigravity:

```text
Read PLAN.md completely. Work only within this repository.

Objective:
Audit and improve the ROGUI 4.0 ROCK Android 14 port for POCO M5 (MT6789) using offline source and image analysis only.

Hard constraints:
- No connected phone.
- Never run adb, fastboot, USB discovery, or device shell commands.
- Never claim runtime hardware functionality from static evidence.
- Preserve original input files and checksums.
- Do not invent proprietary binaries, firmware, HALs, logs, or test results.
- Do not perform destructive partition, AVB, bootloader, or flashing changes.
- Do not change permissive SELinux to enforcing without a complete evidence-backed policy audit.
- Mark missing evidence UNKNOWN or BLOCKED.

First task:
1. Inventory the workspace and identify all supplied inputs.
2. Hash every original input.
3. Detect archive and image formats.
4. Produce the baseline, partition map, and provenance documents.
5. Identify missing prerequisites.
6. Propose a prioritized patch plan.
7. Do not modify ROM contents until the inventory and plan are reviewed.

Use small, reversible changes. For each patch, show the evidence, diff, offline validation, risk, and runtime-only limitations.
```

### Execute in controlled stages

After reviewing the inventory and plan, use one task per phase:

```text
/goal Execute Phase 1 from PLAN.md. Produce the requested reports.
Do not start Phase 2. Do not use a connected device.
```

Repeat for each phase. Keep the CLI in plan mode for investigation and design; use an edit-capable mode only after the patch scope is approved. Review changes with:

```text
/diff
```

For a non-interactive single task, the CLI also supports:

```bash
agy -p "Read PLAN.md and perform Phase 0 only. Do not modify original inputs. Do not use ADB or fastboot."
```

Use the CLI's documented flags and slash commands for the installed version; do not assume every version exposes identical options.

---

## 8. Antigravity agent rules (`AGENTS.md`)

Create `AGENTS.md` at the repository root with these rules:

```text
# Repository Rules

- Target is POCO M5 / MT6789 / rock / Android 14.
- Treat the supplied board check as maintainer-reported status, not proof.
- Offline-only development. No physical device is available.
- Never execute adb, fastboot, USB discovery, or device shell commands.
- Never fabricate logs, proprietary files, firmware, HALs, or test results.
- Never overwrite original input files.
- Hash source inputs before processing.
- Keep changes small, reversible, and scoped.
- Do not alter partition layout, AVB, boot chain, or flash behavior without evidence.
- Do not claim VoLTE, camera, charging, audio, Wi-Fi, or boot success without runtime evidence.
- Static validation must be labelled static validation.
- Use PASS, FAIL, UNKNOWN, BLOCKED, or NOT_APPLICABLE for findings.
- Cite exact file paths and line numbers or image/partition offsets as evidence.
- Preserve license and provenance information for all imported components.
- Do not add performance tweaks without a technical rationale and regression plan.
- Do not change SELinux policy by copying guessed rules.
- Do not mark a phase complete until its exit criteria are met.
```

---

## 9. Priority order

| Priority | Work | Reason |
|---|---|---|
| P0 | Input inventory, checksums, partition map | Prevents unsafe assumptions and source loss |
| P0 | Boot/init/fstab/VINTF compatibility audit | Highest impact on boot and service integration |
| P0 | SELinux and privileged permission audit | Security and HAL stability |
| P1 | Hardware integration audit | Preserves existing reported functionality |
| P1 | KernelSU Next, ADB fix, DT2W audit | Root/module conflicts and kernel integration |
| P0 | Developer options dumpstate-HAL ANR fix | Reported main-thread HAL blocking can make Settings unusable |
| P1 | Framework/overlay/app audit | Port quality and system consistency |
| P2 | Performance and battery configuration audit | Avoids harmful or contradictory tuning |
| P2 | Offline validation CI | Repeatable regression detection |
| P2 | Packaging, documentation, release manifest | Safer and maintainable releases |
| P3 | VoLTE implementation investigation | Requires modem/carrier/runtime evidence to confirm |

---

## 10. Definition of done

The project is complete only when:

- All supplied inputs are inventoried and checksummed.
- Partition layout, boot images, fstab, init, VINTF, and framework/vendor compatibility have been audited.
- The reported hardware feature set has an evidence-based integration matrix.
- SELinux, privileged permissions, root modules, and bundled apps have been audited.
- Developer options has a documented dumpstate-HAL call-chain finding and an offline-tested non-blocking/fail-safe fix where source permits, or an explicit source-availability blocker.
- VoLTE has an explicit finding and unresolved runtime requirements where applicable.
- All applied patches are reversible and documented.
- Automated offline validation runs in CI without ADB or fastboot.
- The package passes every applicable deterministic offline check.
- Release notes, checksums, component provenance, known limitations, and rollback notes are included.
- The release report explicitly states: **Not physically tested; no connected device was used.**

A successful offline audit is not a guarantee that the ROM boots or that hardware works. A later physical validation stage will still be required before calling any build stable or release-ready.

---

## 11. Reference links

- [Google Antigravity CLI — Getting started](https://antigravity.google/docs/cli/getting-started)
- [Google Antigravity CLI — Command reference](https://antigravity.google/docs/cli/reference)
- [Google Antigravity CLI — Feature overview](https://antigravity.google/docs/cli-features)
- [Android Open Source Project](https://source.android.com/)
- [Android Verified Boot](https://source.android.com/docs/security/features/verifiedboot)
- [Android VINTF](https://source.android.com/docs/core/architecture/vintf)
- [Android SELinux](https://source.android.com/docs/security/features/selinux)
