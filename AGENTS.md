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
