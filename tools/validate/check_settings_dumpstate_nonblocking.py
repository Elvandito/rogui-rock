"""Static DEX main-thread blocking detector and offline behavioral reference model
for EnableVerboseVendorLoggingPreferenceController (PLAN.md §2 & Phase 5).
"""

from __future__ import annotations

import concurrent.futures
import io
import struct
import sys
import threading
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "audit"))
from audit_phase5_framework_ui import parse_uleb128  # noqa: E402


# ---------------- 1. Static DEX Main-Thread Blocking Detector ---------------- #

def detect_blocking_dumpstate_calls_in_dex(dex: bytes) -> list[str]:
    """Scans DEX bytecode of EnableVerboseVendorLoggingPreferenceController for:
    - ServiceManager->waitForDeclaredService(...)
    - IDumpstateDevice->getService(Z) invoked with const/4 #1 (retry=true)
    - Synchronous HAL calls inside isAvailable() or updateState()
    """
    str_sz, str_off, typ_sz, typ_off, _pro_sz, _pro_off, _fld_sz, _fld_off, mth_sz, mth_off, cls_sz, cls_off = (
        struct.unpack_from("<12I", dex, 56)
    )

    def gs(idx: int) -> str:
        if not (0 <= idx < str_sz):
            return ""
        o = struct.unpack_from("<I", dex, str_off + idx * 4)[0]
        _, p = parse_uleb128(dex, o)
        return dex[p : dex.find(b"\x00", p)].decode("utf-8", "replace")

    def gt(idx: int) -> str:
        return gs(struct.unpack_from("<I", dex, typ_off + idx * 4)[0]) if 0 <= idx < typ_sz else ""

    def gm(idx: int) -> str:
        if not (0 <= idx < mth_sz):
            return ""
        ci, _pi, ni = struct.unpack_from("<HHI", dex, mth_off + idx * 8)
        return f"{gt(ci)}->{gs(ni)}"

    violations: list[str] = []
    for i in range(cls_sz):
        ct, _, _, _, _, _, cd, _ = struct.unpack_from("<8I", dex, cls_off + i * 32)
        if "EnableVerboseVendorLoggingPreferenceController" not in gt(ct) or cd == 0:
            continue
        p = cd
        sf, p = parse_uleb128(dex, p)
        inf, p = parse_uleb128(dex, p)
        dm, p = parse_uleb128(dex, p)
        vm, p = parse_uleb128(dex, p)
        for _ in range(sf + inf):
            _, p = parse_uleb128(dex, p)
            _, p = parse_uleb128(dex, p)
        for cnt in (dm, vm):
            mi = 0
            for _ in range(cnt):
                d, p = parse_uleb128(dex, p)
                mi += d
                _, p = parse_uleb128(dex, p)
                co, p = parse_uleb128(dex, p)
                mname = gm(mi).split("->", 1)[-1]
                if co == 0:
                    continue
                insns_sz = struct.unpack_from("<I", dex, co + 12)[0]
                insns = dex[co + 16 : co + 16 + insns_sz * 2]
                reg_const: dict[int, int] = {}
                ip = 0
                while ip + 2 <= len(insns):
                    w0 = struct.unpack_from("<H", insns, ip)[0]
                    op = w0 & 0xFF
                    if op == 0x12:  # const/4 vA, #+B
                        va = (w0 >> 8) & 0x0F
                        vb = (w0 >> 12) & 0x0F
                        if vb & 0x8:
                            vb -= 16
                        reg_const[va] = vb
                        ip += 2
                    elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72) and ip + 6 <= len(insns):
                        ref_m = struct.unpack_from("<H", insns, ip + 2)[0]
                        arg_word = struct.unpack_from("<H", insns, ip + 4)[0]
                        first_arg_reg = arg_word & 0x0F
                        callee = gm(ref_m)
                        if "ServiceManager;->waitForDeclaredService" in callee:
                            violations.append(f"{mname}: calls blocking {callee}")
                        if "IDumpstateDevice;->getService" in callee and reg_const.get(first_arg_reg) == 1:
                            violations.append(f"{mname}: calls blocking {callee}(retry=true)")
                        if mname in ("isAvailable", "updateState") and (
                            "getDumpstateDevice" in callee
                            or "isIDumpstateDevice" in callee
                            or "getVerboseLoggingEnabled" in callee
                        ):
                            violations.append(f"{mname}: synchronous UI-thread HAL call chain via {callee}")
                        ip += 6
                    elif op in (0x74, 0x75, 0x76, 0x77, 0x78) and ip + 6 <= len(insns):
                        ip += 6
                    elif op == 0x1A and ip + 4 <= len(insns):
                        ip += 4
                    elif op == 0x1B and ip + 6 <= len(insns):
                        ip += 6
                    else:
                        ip += 2
    return violations


def scan_apk_bytes_for_blocking_dumpstate(apk_bytes: bytes) -> list[str]:
    out: list[str] = []
    with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as zf:
        for n in zf.namelist():
            if n.endswith(".dex"):
                out.extend(detect_blocking_dumpstate_calls_in_dex(zf.read(n)))
    return out


# ---------------- 2. Async Fail-Safe Controller Behavioral Model ---------------- #

class RemoteException(Exception):
    pass


class BinderLookupException(Exception):
    pass


@dataclass
class PreferenceViewState:
    visible: bool = False
    enabled: bool = False
    checked: bool = False


@dataclass
class AsyncVerboseVendorLoggingController:
    """Reference behavioral implementation matching
    patches/packages/ROGAsusSettings/0001-Async-EnableVerboseVendorLoggingPreferenceController.patch.
    Enforces main-thread non-blocking assertion, bounded timeout, and lifecycle cancellation.
    """

    hal_lookup: Callable[[], object | None]
    timeout_sec: float = 0.5
    main_thread_id: int = field(default_factory=lambda: threading.current_thread().ident or 0)
    preference: PreferenceViewState = field(default_factory=PreferenceViewState)
    _active: bool = False
    _hal_confirmed: bool = False
    _executor: concurrent.futures.ThreadPoolExecutor = field(
        default_factory=lambda: concurrent.futures.ThreadPoolExecutor(max_workers=2)
    )
    _generation: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def _assert_not_main_thread(self) -> None:
        if threading.current_thread().ident == self.main_thread_id:
            raise AssertionError("Main-thread blocking violation: HAL binder call attempted on UI thread")

    def display_preference(self) -> None:
        self.preference.visible = False
        self.preference.enabled = False

    def is_available(self) -> bool:
        # Must return immediately on main thread without touching HAL
        return True

    def on_start(self) -> concurrent.futures.Future:
        with self._lock:
            self._active = True
            self._generation += 1
            gen = self._generation
        return self._refresh_async(gen)

    def on_stop(self) -> None:
        with self._lock:
            self._active = False
            self._generation += 1

    def on_destroy(self) -> None:
        self.on_stop()
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _hide_and_disable(self) -> None:
        self._hal_confirmed = False
        self.preference.enabled = False
        self.preference.visible = False

    def _probe_and_read_worker(self) -> bool | None:
        self._assert_not_main_thread()
        svc = self.hal_lookup()
        if svc is None:
            return None
        return bool(svc.get_verbose_logging_enabled())  # type: ignore[attr-defined]

    def _refresh_async(self, gen: int) -> concurrent.futures.Future:
        def coordinator() -> None:
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            fut = pool.submit(self._probe_and_read_worker)
            result: bool | None = None
            try:
                result = fut.result(timeout=self.timeout_sec)
            except Exception:
                result = None
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

            with self._lock:
                if not self._active or self._generation != gen:
                    return
                if result is None:
                    self._hide_and_disable()
                else:
                    self._hal_confirmed = True
                    self.preference.visible = True
                    self.preference.enabled = True
                    self.preference.checked = result

        return self._executor.submit(coordinator)

    def on_preference_change(self, new_value: bool) -> concurrent.futures.Future | None:
        if not self._hal_confirmed:
            return None
        self.preference.enabled = False
        with self._lock:
            self._generation += 1
            gen = self._generation

        def coordinator() -> None:
            def write_worker() -> bool:
                self._assert_not_main_thread()
                svc = self.hal_lookup()
                if svc is None:
                    return False
                svc.set_verbose_logging_enabled(new_value)  # type: ignore[attr-defined]
                return True

            pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            fut = pool.submit(write_worker)
            ok = False
            try:
                ok = fut.result(timeout=self.timeout_sec)
            except Exception:
                ok = False
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

            with self._lock:
                if not self._active or self._generation != gen:
                    return
                if ok:
                    self.preference.checked = new_value
                    self.preference.enabled = True
                else:
                    self._hide_and_disable()

        return self._executor.submit(coordinator)
