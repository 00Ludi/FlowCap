"""
FlowCap — 4 Katmanlı Güvenlik Filtresi (core/safety_filter.py)
==============================================================
Bu modül, Windows ağının ve kritik sistem süreçlerinin hiçbir koşulda
kesintiye uğramamasını garanti eden 4 katmanlı güvenlik mimarisinin karar
mantığını içerir (PROJECT_SPEC §5):

1. **Fail-Open (Hata Anında Serbest Bırak):**
   Paketin sahibi (PID / .exe) belirlenemezse veya paket işleme sırasında
   herhangi bir `Exception` oluşursa paket asla düşürülmez, doğrudan sisteme
   geri bırakılır (`PASS_SAFE`).
2. **Dokunulmaz Sistem Süreçleri:**
   `PID 0`, `PID 4`, `lsass.exe`, `csrss.exe`, `services.exe`, `wininit.exe`,
   `smss.exe`, `svchost.exe` ve FlowCap'in kendi PID'si kesinlikle kısıtlanmaz.
3. **Hayati Ağ Protokolleri:**
   Uygulamadan bağımsız olarak Localhost (`127.0.0.0/8`, `::1`), DNS (Port 53)
   ve DHCP (Port 67, 68) trafiğine asla dokunulmaz. Bu koruma çift katmanlıdır:
   - Çekirdek katmanı: `WINDIVERT_FILTER` dizesi bu paketleri sürücüde hiç
     yakalamaz (sıfır kullanıcı modu yükü).
   - Python katmanı: `SafetyFilter.classify()` yine de her paketi ikinci kez
     doğrular.
4. **Temiz Kapanış (Clean Shutdown):**
   `PacketEngine` ve `main.py` içindeki `try/finally` + sinyal yakalayıcıları
   tarafından sağlanır.
"""

from __future__ import annotations

from enum import Enum
import os
from typing import NamedTuple

from config import (
    PROTECTED_PIDS,
    PROTECTED_PROCESS_NAMES,
    VITAL_PORTS,
    VITAL_TCP_PORTS,
    VITAL_UDP_PORTS,
)
from core.monitor import ProcessInfo


# ---------------------------------------------------------------------------
# WinDivert Çekirdek Filtre Dizesi (Katman 3 — Sıfır Maliyetli Ön Eleme)
# ---------------------------------------------------------------------------
# Dikkat: WinDivert dilinde `tcp.SrcPort != 53` ifadesi UDP paketlerinde
# False üretir. Bu nedenle TCP ve UDP dalları ayrı `or` blokları halinde
# yazılmıştır. ICMP (ping) bu filtreye girmediği için her zaman serbesttir.
WINDIVERT_FILTER: str = (
    "not loopback and ("
    "(tcp and tcp.SrcPort != 53 and tcp.DstPort != 53) or "
    "(udp and udp.SrcPort != 53 and udp.DstPort != 53 "
    "and udp.SrcPort != 67 and udp.DstPort != 67 "
    "and udp.SrcPort != 68 and udp.DstPort != 68 "
    "and udp.SrcPort != 546 and udp.DstPort != 546 "
    "and udp.SrcPort != 547 and udp.DstPort != 547)"
    ")"
)


class SafetyDecision(str, Enum):
    """Güvenlik filtresinin paket hakkındaki kararı."""

    PASS_SAFE = "pass_safe"        # Dokunma, doğrudan re-inject et
    NEEDS_POLICY = "needs_policy"  # PolicyEngine / TokenBucket kararına gönder


class PacketMeta(NamedTuple):
    """
    Güvenlik filtresinin değerlendirmesi için paketten çıkarılan hafif özet.
    WinDivert bağımlılığı olmadan saf birim testleri yazılabilmesini sağlar.
    """

    proto: str              # "tcp" veya "udp"
    src_addr: str | None
    dst_addr: str | None
    src_port: int | None
    dst_port: int | None
    is_outbound: bool
    is_loopback: bool = False


def is_loopback_address(addr: str | None) -> bool:
    """IPv4 (`127.x.x.x`), IPv6 (`::1`) veya IPv4-mapped IPv6 (`::ffff:127.x`) localhost kontrolü."""
    if not addr:
        return False
    low = addr.lower()
    return low.startswith("127.") or low == "::1" or low.startswith("::ffff:127.")


def is_protected_process(
    pid: int | None,
    exe_name: str | None,
    self_pid: int | None = None,
) -> bool:
    """
    Verilen PID veya `.exe` adının Katman 2 dokunulmaz sistem süreçlerinden
    biri olup olmadığını döndürür.

    UI tarafında bu süreçlerin satırlarını "Korumalı" (değiştirilemez) olarak
    işaretlemek için de bu fonksiyon kullanılır.
    """
    own_pid = os.getpid() if self_pid is None else self_pid
    if pid is not None:
        if pid in PROTECTED_PIDS or pid == own_pid:
            return True
    if exe_name:
        if exe_name.strip().lower() in PROTECTED_PROCESS_NAMES:
            return True
    return False


class SafetyFilter:
    """
    Durumsuz, yüksek hızlı güvenlik sınıflandırıcısı.
    Her paket için önce hayati protokolleri, ardından fail-open ve korumalı
    süreç kurallarını sırayla denetler.
    """

    def __init__(self, self_pid: int | None = None) -> None:
        self.self_pid: int = os.getpid() if self_pid is None else int(self_pid)

    def is_vital_or_protected(
        self,
        meta: PacketMeta,
        owner: ProcessInfo | None,
    ) -> bool:
        """
        Katman 3 (Hayati Ağ Protokolleri: Loopback, DNS, DHCP) veya
        Katman 2 (Dokunulmaz Windows Süreçleri ve FlowCap'in kendi PID'si)
        kapsamına giren paketler için True döndürür.

        Bu kontrol 0 ms IP kara listesinden ÖNCE çalışır; böylece paylaşımlı
        bir CDN IP'si kara listeye alınsa bile kritik sistem süreçleri ve
        DNS/DHCP trafiği hiçbir koşulda kesintiye uğramaz.
        """
        # --- Katman 3: Hayati Ağ Protokolleri (uygulamadan bağımsız) ---
        if meta.is_loopback:
            return True

        if is_loopback_address(meta.src_addr) or is_loopback_address(meta.dst_addr):
            return True

        vital_ports = VITAL_TCP_PORTS if meta.proto == "tcp" else VITAL_UDP_PORTS
        if meta.src_port in vital_ports or meta.dst_port in vital_ports:
            return True

        # --- Katman 2: Dokunulmaz Sistem Süreçleri ve FlowCap'in Kendi PID'si ---
        if owner is not None and is_protected_process(owner.pid, owner.exe_name, self.self_pid):
            return True

        return False

    def is_vital_or_protected_fast(
        self,
        src_addr: str | None,
        dst_addr: str | None,
        src_port: int | None,
        dst_port: int | None,
        is_loopback: bool,
        owner: ProcessInfo | None,
        *,
        is_tcp: bool | None = None,
    ) -> bool:
        """
        Paket motorunun sıcak yolu için `PacketMeta` ayırmayan sıfır-tahsisli
        Katman 2 + Katman 3 kontrolü (`is_vital_or_protected` ile birebir eşdeğer).
        """
        if is_loopback:
            return True
        if is_tcp is True:
            vital_ports = VITAL_TCP_PORTS
        elif is_tcp is False:
            vital_ports = VITAL_UDP_PORTS
        else:
            vital_ports = VITAL_PORTS
        if src_port in vital_ports or dst_port in vital_ports:
            return True
        if src_addr and (src_addr.startswith("127.") or src_addr == "::1" or src_addr.lower().startswith("::ffff:127.")):
            return True
        if dst_addr and (dst_addr.startswith("127.") or dst_addr == "::1" or dst_addr.lower().startswith("::ffff:127.")):
            return True
        if owner is not None:
            pid = owner.pid
            if pid in PROTECTED_PIDS or pid == self.self_pid:
                return True
            exe = owner.exe_name
            if exe and exe.strip().lower() in PROTECTED_PROCESS_NAMES:
                return True
        return False

    def classify(
        self,
        meta: PacketMeta,
        owner: ProcessInfo | None,
    ) -> SafetyDecision:
        """
        Paketin güvenlik filtresinden geçip doğrudan serbest bırakılıp
        bırakılmayacağını (`PASS_SAFE`) yoksa politika motoruna mı
        (`NEEDS_POLICY`) aktarılacağını belirler.
        """
        if self.is_vital_or_protected(meta, owner):
            return SafetyDecision.PASS_SAFE

        # --- Katman 1: Fail-Open (sahip bilinmiyorsa asla düşürme) ---
        if owner is None or not owner.exe_name:
            return SafetyDecision.PASS_SAFE

        return SafetyDecision.NEEDS_POLICY
