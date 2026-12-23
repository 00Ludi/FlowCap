"""
FlowCap — TimerManager, TriggerWatcher ve Autostart XML Testleri (tests/test_timers.py)
=======================================================================================
Yönetici yetkisi gerektirmez; sahte saat ve sahte sistem sağlayıcılarıyla
uygulama/uyku zamanlayıcılarını, kenar-tetiklemeli uyandırıcıyı ve Task
Scheduler XML şablonunu doğrular.
"""

from __future__ import annotations

import sys
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import STATE_MUTE, STATE_THROTTLE, STATE_VIP  # noqa: E402
from core.throttler import PolicyEngine, TimerManager  # noqa: E402
from core.trigger import TriggerWatcher  # noqa: E402
from core.winsys import _build_task_xml  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_app_timer_restores_previous_throttle_and_mute() -> None:
    clock = FakeClock()
    policy = PolicyEngine(throttle_rate_kbps=10, clock=clock)
    timers = TimerManager(clock=clock)

    policy.set_rule("steam.exe", STATE_THROTTLE)
    policy.set_rule("onedrive.exe", STATE_MUTE)

    # İkisini de 60 saniyeliğine geçici VIP yap
    policy.set_timer_override("steam.exe", STATE_VIP)
    timers.start_app_timer("steam.exe", 60.0, lambda: policy.clear_timer_override("steam.exe"))

    policy.set_timer_override("onedrive.exe", STATE_VIP)
    timers.start_app_timer("onedrive.exe", 120.0, lambda: policy.clear_timer_override("onedrive.exe"))

    assert policy.effective_state("steam.exe") == STATE_VIP
    assert policy.effective_state("onedrive.exe") == STATE_VIP
    assert "steam.exe" in timers.remaining_app_timers()

    # 60 sn sonra steam.exe -> THROTTLE'a dönmeli, onedrive.exe hâlâ VIP olmalı
    clock.advance(60.0)
    timers.process_due()
    assert policy.effective_state("steam.exe") == STATE_THROTTLE
    assert policy.effective_state("onedrive.exe") == STATE_VIP

    # 60 sn daha sonra onedrive.exe -> MUTE'a dönmeli
    clock.advance(60.0)
    timers.process_due()
    assert policy.effective_state("onedrive.exe") == STATE_MUTE


def test_app_timer_cancel_prevents_callback() -> None:
    clock = FakeClock()
    timers = TimerManager(clock=clock)
    fired = []

    timers.start_app_timer("zen.exe", 30.0, lambda: fired.append("zen"))
    assert timers.cancel_app_timer("zen.exe") is True

    clock.advance(60.0)
    timers.process_due()
    assert fired == []


def test_sleep_timer_fires_and_cancels() -> None:
    clock = FakeClock()
    timers = TimerManager(clock=clock)
    woke = []

    timers.start_sleep_timer(90.0, lambda: woke.append("wake"))
    assert 89.0 <= (timers.remaining_sleep_seconds() or 0.0) <= 90.0

    clock.advance(90.0)
    timers.process_due()
    assert woke == ["wake"]
    assert timers.remaining_sleep_seconds() is None

    # İptal testi
    timers.start_sleep_timer(60.0, lambda: woke.append("should_not_fire"))
    timers.cancel_sleep_timer()
    clock.advance(120.0)
    timers.process_due()
    assert woke == ["wake"]


def test_trigger_edge_triggered_adapter_ssid_and_exe() -> None:
    adapters = {"Wi-Fi", "USB Already Plugged"}
    ssid_box = ["EvWiFi"]
    exes = {"explorer.exe", "already_open.exe"}
    reasons: list[str] = []

    watcher = TriggerWatcher(
        on_trigger=lambda r: reasons.append(r),
        adapter_keywords=["RNDIS", "Mobile", "USB"],
        wifi_ssids=["iPhone-Hotspot"],
        target_exes=["valorant.exe", "already_open.exe"],
        adapter_provider=lambda: set(adapters),
        ssid_provider=lambda: ssid_box[0],
        exe_provider=lambda: set(exes),
    )

    # 1. Baseline: zaten takılı USB ve zaten açık exe tetiklememeli
    assert watcher.check_once() is None
    assert reasons == []

    # 2. Değişiklik yok -> tetiklememeli
    assert watcher.check_once() is None

    # 3. Yeni RNDIS adaptörü bağlandı -> tetiklemeli
    adapters.add("Remote NDIS based Internet Sharing Device (RNDIS)")
    res = watcher.check_once()
    assert res is not None and "RNDIS" in res
    assert len(reasons) == 1

    # 4. Aynı adaptör takılı kalırken tekrar tetiklememeli
    assert watcher.check_once() is None

    # 5. Telefon hotspot Wi-Fi ağına geçiş -> tetiklemeli
    ssid_box[0] = "iPhone-Hotspot"
    res2 = watcher.check_once()
    assert res2 is not None and "iPhone-Hotspot" in res2

    # 6. Hedef exe yeni açıldı -> tetiklemeli
    exes.add("valorant.exe")
    res3 = watcher.check_once()
    assert res3 is not None and "valorant.exe" in res3


def test_task_scheduler_xml_contains_critical_flags(tmp_path: Path) -> None:
    xml = _build_task_xml(tmp_path / "pythonw.exe", tmp_path / "main.py")
    assert "<RunLevel>HighestAvailable</RunLevel>" in xml
    assert "<LogonType>InteractiveToken</LogonType>" in xml
    assert "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" in xml
    assert "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>" in xml
    assert "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>" in xml
    assert "--autostart" in xml
