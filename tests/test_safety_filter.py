"""
FlowCap — 4 Katmanlı Güvenlik Filtresi Birim Testleri (tests/test_safety_filter.py)
===================================================================================
Yönetici yetkisi gerektirmez; hem Python karar mantığını hem de WinDivert
çekirdek filtre dizesinin geçerliliğini doğrular.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import pydivert

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from core.monitor import ProcessInfo  # noqa: E402
from core.safety_filter import (  # noqa: E402
    PacketMeta,
    SafetyDecision,
    SafetyFilter,
    WINDIVERT_FILTER,
)


def _normal_meta(**overrides) -> PacketMeta:
    base = {
        "proto": "tcp",
        "src_addr": "192.168.1.10",
        "dst_addr": "93.184.216.34",
        "src_port": 54321,
        "dst_port": 443,
        "is_outbound": True,
        "is_loopback": False,
    }
    base.update(overrides)
    return PacketMeta(**base)


def test_windivert_kernel_filter_syntax_is_valid() -> None:
    """WinDivert DLL filtre derleyicisi filtre dizemizi hatasız kabul etmeli."""
    valid, pos, msg = pydivert.WinDivert.check_filter(WINDIVERT_FILTER)
    assert valid is True, f"WinDivert filtresi geçersiz (pos={pos}): {msg}"


def test_layer1_fail_open_when_owner_missing() -> None:
    sf = SafetyFilter(self_pid=9999)
    meta = _normal_meta()

    assert sf.classify(meta, None) == SafetyDecision.PASS_SAFE
    assert sf.classify(meta, ProcessInfo(1234, None, None)) == SafetyDecision.PASS_SAFE


@pytest.mark.parametrize(
    "pid,exe",
    [
        (0, "system idle process"),
        (4, "system"),
        (9999, "python.exe"),  # FlowCap'in kendi PID'si
        (1000, "lsass.exe"),
        (1001, "csrss.exe"),
        (1002, "services.exe"),
        (1003, "wininit.exe"),
        (1004, "smss.exe"),
        (1005, "svchost.exe"),
        (1006, "SVCHOST.EXE"),  # büyük/küçük harf duyarsız olmalı
    ],
)
def test_layer2_protected_processes_always_pass(pid: int, exe: str) -> None:
    sf = SafetyFilter(self_pid=9999)
    meta = _normal_meta()
    assert sf.classify(meta, ProcessInfo(pid, exe, None)) == SafetyDecision.PASS_SAFE


@pytest.mark.parametrize(
    "overrides",
    [
        {"is_loopback": True},
        {"src_addr": "127.0.0.1"},
        {"dst_addr": "127.0.0.5"},
        {"src_addr": "::1"},
        {"dst_addr": "::1"},
        {"proto": "udp", "dst_port": 53},   # DNS UDP
        {"proto": "tcp", "dst_port": 53},   # DNS TCP
        {"proto": "udp", "src_port": 53},   # DNS yanıtı
        {"proto": "udp", "dst_port": 67},   # DHCP sunucu
        {"proto": "udp", "src_port": 68},   # DHCP istemci
    ],
)
def test_layer3_vital_protocols_always_pass(overrides: dict) -> None:
    sf = SafetyFilter(self_pid=9999)
    meta = _normal_meta(**overrides)
    owner = ProcessInfo(4321, "curl.exe", None)
    assert sf.classify(meta, owner) == SafetyDecision.PASS_SAFE


def test_normal_app_traffic_needs_policy() -> None:
    sf = SafetyFilter(self_pid=9999)
    meta = _normal_meta()
    owner = ProcessInfo(4321, "curl.exe", "C:\\Windows\\System32\\curl.exe")
    assert sf.classify(meta, owner) == SafetyDecision.NEEDS_POLICY
