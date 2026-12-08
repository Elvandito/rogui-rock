"""Offline validation tests for Developer options EnableVerboseVendorLoggingPreferenceController
(PLAN.md §2 & Phase 5):
1. Absent service -> preference safely hidden/disabled, non-blocking
2. Binder lookup failure -> preference safely hidden/disabled, no crash
3. RemoteException on read/write -> preference safely hidden/disabled, no crash
4. Timeout / unresponsive HAL -> bounded timeout expires cleanly without blocking UI thread
5. Successful HAL response -> preference visible, enabled, checked state synced, toggle works
6. Lifecycle cancellation (onStop before HAL returns) -> stale callback ignored
7. Main-thread blocking assertion -> direct main-thread HAL invocation raises AssertionError
8. Static DEX bytecode check against prebuilt ROGAsusSettings.apk -> deterministically detects
   blocking waitForDeclaredService and IDumpstateDevice.getService(retry=true) calls
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "inventory"))
sys.path.insert(0, str(ROOT / "tools" / "validate"))

from check_settings_dumpstate_nonblocking import (  # noqa: E402
    AsyncVerboseVendorLoggingController,
    BinderLookupException,
    RemoteException,
    scan_apk_bytes_for_blocking_dumpstate,
)
from ext4_reader import Ext4Reader  # noqa: E402


class FakeDumpstateHal:
    def __init__(self, enabled: bool = False, delay_sec: float = 0.0, fail_exc: Exception | None = None) -> None:
        self.enabled = enabled
        self.delay_sec = delay_sec
        self.fail_exc = fail_exc

    def get_verbose_logging_enabled(self) -> bool:
        if self.delay_sec:
            time.sleep(self.delay_sec)
        if self.fail_exc:
            raise self.fail_exc
        return self.enabled

    def set_verbose_logging_enabled(self, val: bool) -> None:
        if self.delay_sec:
            time.sleep(self.delay_sec)
        if self.fail_exc:
            raise self.fail_exc
        self.enabled = val


def test_absent_service_hides_preference_without_blocking() -> None:
    ctrl = AsyncVerboseVendorLoggingController(hal_lookup=lambda: None, timeout_sec=0.1)
    ctrl.display_preference()
    assert ctrl.is_available() is True
    ctrl.on_start().result(timeout=1.0)
    assert ctrl.preference.visible is False
    assert ctrl.preference.enabled is False
    assert ctrl.preference.checked is False
    ctrl.on_destroy()


def test_binder_lookup_failure_fails_safely() -> None:
    def failing_lookup() -> object | None:
        raise BinderLookupException("NoSuchElementException: IDumpstateDevice/default")

    ctrl = AsyncVerboseVendorLoggingController(hal_lookup=failing_lookup, timeout_sec=0.1)
    ctrl.display_preference()
    ctrl.on_start().result(timeout=1.0)
    assert ctrl.preference.visible is False
    assert ctrl.preference.enabled is False
    ctrl.on_destroy()


def test_remote_exception_on_read_and_write_fails_safely() -> None:
    hal = FakeDumpstateHal(fail_exc=RemoteException("DeadObjectException"))
    ctrl = AsyncVerboseVendorLoggingController(hal_lookup=lambda: hal, timeout_sec=0.1)
    ctrl.display_preference()
    ctrl.on_start().result(timeout=1.0)
    assert ctrl.preference.visible is False
    assert ctrl.preference.enabled is False

    # Now start healthy, then fail during toggle write
    hal2 = FakeDumpstateHal(enabled=False)
    ctrl2 = AsyncVerboseVendorLoggingController(hal_lookup=lambda: hal2, timeout_sec=0.1)
    ctrl2.display_preference()
    ctrl2.on_start().result(timeout=1.0)
    assert ctrl2.preference.visible is True
    hal2.fail_exc = RemoteException("Transaction failed on write")
    fut = ctrl2.on_preference_change(True)
    assert fut is not None
    fut.result(timeout=1.0)
    assert ctrl2.preference.visible is False
    assert ctrl2.preference.enabled is False
    ctrl.on_destroy()
    ctrl2.on_destroy()


def test_unresponsive_hal_times_out_rapidly_without_blocking_ui() -> None:
    # HAL blocks for 5 seconds (ANR duration), controller timeout is 80ms
    hal = FakeDumpstateHal(enabled=True, delay_sec=5.0)
    ctrl = AsyncVerboseVendorLoggingController(hal_lookup=lambda: hal, timeout_sec=0.08)
    ctrl.display_preference()

    t0 = time.perf_counter()
    fut = ctrl.on_start()
    ui_dispatch_elapsed = time.perf_counter() - t0
    assert ui_dispatch_elapsed < 0.05, "on_start() must return immediately on main thread"

    fut.result(timeout=0.5)
    total_elapsed = time.perf_counter() - t0
    assert total_elapsed < 0.4, "Bounded timeout must not wait for hung 5s HAL"
    assert ctrl.preference.visible is False
    assert ctrl.preference.enabled is False
    ctrl.on_destroy()


def test_successful_response_and_toggle() -> None:
    hal = FakeDumpstateHal(enabled=True)
    ctrl = AsyncVerboseVendorLoggingController(hal_lookup=lambda: hal, timeout_sec=0.2)
    ctrl.display_preference()
    ctrl.on_start().result(timeout=1.0)
    assert ctrl.preference.visible is True
    assert ctrl.preference.enabled is True
    assert ctrl.preference.checked is True

    fut = ctrl.on_preference_change(False)
    assert fut is not None
    fut.result(timeout=1.0)
    assert hal.enabled is False
    assert ctrl.preference.checked is False
    assert ctrl.preference.enabled is True
    ctrl.on_destroy()


def test_lifecycle_cancellation_ignores_stale_hal_result() -> None:
    hal = FakeDumpstateHal(enabled=True, delay_sec=0.15)
    ctrl = AsyncVerboseVendorLoggingController(hal_lookup=lambda: hal, timeout_sec=0.5)
    ctrl.display_preference()
    fut = ctrl.on_start()
    time.sleep(0.02)
    ctrl.on_stop()  # User navigated out of Developer options before HAL replied
    fut.result(timeout=1.0)
    assert ctrl.preference.visible is False
    assert ctrl.preference.checked is False
    ctrl.on_destroy()


def test_main_thread_blocking_assertion_triggers_if_called_on_ui_thread() -> None:
    hal = FakeDumpstateHal(enabled=True)
    ctrl = AsyncVerboseVendorLoggingController(hal_lookup=lambda: hal, timeout_sec=0.1)
    with pytest.raises(AssertionError, match="Main-thread blocking violation"):
        ctrl._probe_and_read_worker()
    ctrl.on_destroy()


def test_static_dex_detector_catches_prebuilt_rog_asus_settings_blocking_calls() -> None:
    sys_img = ROOT / "extracted" / "images" / "system.img"
    if not sys_img.exists():
        pytest.skip("extracted/images/system.img not present")
    apk_bytes = b""
    with Ext4Reader(sys_img) as sr:
        for p, m, _, _ in sr.walk(""):
            if p == "/system/priv-app/ROGAsusSettings/ROGAsusSettings.apk":
                apk_bytes = sr.read_data(m)
                break
    assert apk_bytes, "ROGAsusSettings.apk must exist in system.img"
    violations = scan_apk_bytes_for_blocking_dumpstate(apk_bytes)
    assert any("waitForDeclaredService" in v for v in violations)
    assert any("retry=true" in v for v in violations)
    assert any("isAvailable:" in v for v in violations)
    assert any("updateState:" in v for v in violations)
