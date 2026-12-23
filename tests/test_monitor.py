"""
FlowCap — SystemMonitor Temel Birim Testleri (tests/test_monitor.py)
====================================================================
Yönetici yetkisi gerektirmez; `SystemMonitor`'un standart kullanıcı yetkisinde
bile AccessDenied hatalarını yutarak güvenle çalışabildiğini doğrular.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from core.monitor import SystemMonitor  # noqa: E402


def test_monitor_refresh_and_lookup_safe() -> None:
    monitor = SystemMonitor(port_interval_s=1.0, disk_interval_active_s=1.0)
    monitor.refresh_once(force_port=True, force_disk=True)

    # Bilinmeyen port None dönmeli (hata fırlatmamalı)
    assert monitor.lookup("tcp", 65534) is None

    snap = monitor.process_snapshot()
    assert isinstance(snap, dict)
    assert len(snap) > 0

    stats = monitor.self_stats()
    assert stats["ram_mb"] > 0


def test_monitor_start_stop_lifecycle() -> None:
    monitor = SystemMonitor(port_interval_s=0.5, disk_interval_active_s=1.0)
    monitor.start()
    try:
        monitor.set_ui_visible(False)
        monitor.set_port_scan_enabled(False)
        time.sleep(0.2)
    finally:
        monitor.stop(timeout=2.0)

    # Durduktan sonra thread kapalı olmalı
    assert monitor._thread is None


def test_flow_port_registration_immediate_lookup() -> None:
    """FLOW katmanından gelen yeni port 1.5 s taramasını beklemeden bulunabilmeli."""
    import os

    monitor = SystemMonitor()
    own_pid = os.getpid()
    monitor.register_flow_port("udp", 59999, own_pid)

    found = monitor.lookup("udp", 59999)
    assert found is not None
    assert found.pid == own_pid
    assert found.exe_name is not None


def test_isolated_svchost_services_separates_only_single_managed_pids() -> None:
    """
    Yalnızca kendi PID'inde tek başına çalışan DoSvc / wuauserv / BITS / DiagTrack
    ayrıştırılmalı; Dnscache, Dhcp veya paylaşımlı PID'ler %100 Protected kalmalı!
    """
    from core.monitor import resolve_isolated_svchost_services
    from core.safety_filter import is_protected_process

    class _FakeSvc:
        def __init__(self, name: str, pid: int, status: str = "running") -> None:
            self._name = name
            self._pid = pid
            self._status = status

        def name(self) -> str:
            return self._name

        def pid(self) -> int:
            return self._pid

        def status(self) -> str:
            return self._status

    svcs = [
        _FakeSvc("DoSvc", 2001),
        _FakeSvc("wuauserv", 2002),
        _FakeSvc("BITS", 2003),
        _FakeSvc("DiagTrack", 2004),
        _FakeSvc("Dnscache", 2005),      # Hayati DNS -> ASLA ayrıştırılmamalı!
        _FakeSvc("Dhcp", 2006),          # Hayati DHCP -> ASLA ayrıştırılmamalı!
        # Paylaşımlı PID (2 servis aynı PID'de): güvenli değil -> ASLA ayrıştırılmamalı!
        _FakeSvc("DoSvc", 2007),
        _FakeSvc("NlaSvc", 2007),
        # Durmuş servis -> yoksayılmalı
        _FakeSvc("wuauserv", 2008, status="stopped"),
    ]

    isolated = resolve_isolated_svchost_services(services_iter=svcs)
    assert isolated == {
        2001: "svchost:dosvc",
        2002: "svchost:wuauserv",
        2003: "svchost:bits",
        2004: "svchost:diagtrack",
    }
    # İzole servisler yönetilebilir (Protected değil), normal svchost.exe ise %100 Protected!
    assert is_protected_process(2001, "svchost:dosvc") is False
    assert is_protected_process(2005, "svchost.exe") is True


