"""
FlowCap — Sistem, Port Haritası ve Canlı Disk I/O İzleyici (core/monitor.py)
============================================================================
Bu modül iki kritik işi düşük CPU kullanımıyla tek bir arka plan thread'inde
yürütür:

1. **O(1) Port -> (PID, Exe) Eşleştirme Haritası:**
   Her 1.5 saniyede bir `psutil.net_connections(kind="inet")` ile aktif TCP/UDP
   soketlerini tarar ve `("tcp" | "udp", yerel_port) -> ProcessInfo` sözlüğünü
   oluşturur. Paket motoru sıcak yolda hiçbir sistem çağrısı yapmadan sadece
   `monitor.lookup(proto, port)` (O(1) dict okuması) yapar.
   Sözlük her turda yeni bir `dict` olarak inşa edilip tek referans atamasıyla
   değiştirilir; böylece okuyucu thread kilit beklemeden tutarlı veri görür.

2. **Canlı Disk I/O Yazma Takibi:**
   Çalışan süreçlerin `io_counters().write_bytes` sayaçlarını PID bazında
   örnekler, `.exe` adına göre toplar ve hem anlık yazma hızını (bayt/sn) hem
   oturum içi toplam yazılan veriyi hesaplar. UI kapalıyken örnekleme aralığı
   2 saniyeden 5 saniyeye düşürülerek CPU tasarrufu sağlanır.

Doğrudan terminal testi:
    python -m core.monitor
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
from typing import Any, Iterable, NamedTuple

import psutil

from config import MANAGED_SVCHOST_SERVICES

logger = logging.getLogger("flowcap.monitor")


def resolve_isolated_svchost_services(
    services_iter: Iterable[Any] | None = None,
) -> dict[int, str]:
    """
    Yönetici yetkisiyle çalışan Windows servislerini tarar ve **YALNIZCA** kendi
    PID'inde tek başına (izole) çalışan yönetilebilir yüksek-veri servislerini
    (`DoSvc`, `wuauserv`, `BITS`, `DiagTrack`) `pid -> "svchost:<servis>"`
    biçiminde eşler.

    Kritik Fail-Safe Garantisi:
    - Bir PID birden fazla servis paylaşıyorsa (shared host) → ASLA eklenmez
      (`svchost.exe` olarak kalır ve Katman 2 tarafından %100 korunur).
    - DNS (`Dnscache`), DHCP (`Dhcp`), ağ çekirdeği (`NlaSvc`, `Netman`) veya
      listede olmayan herhangi bir servis → ASLA eklenmez!
    """
    if services_iter is None:
        if os.name != "nt":
            return {}
        try:
            services_iter = psutil.win_service_iter()
        except Exception:
            return {}

    pid_services: dict[int, list[str]] = {}
    uncertain_pids: set[int] = set()
    had_unknown_pid_error = False
    _ACTIVE_STATES = (
        "running",
        "start_pending",
        "continue_pending",
        "stop_pending",
        "paused",
        "pause_pending",
    )
    try:
        for svc in services_iter:
            status = ""
            pid = None
            name = ""
            read_ok = False
            try:
                # Tek SCM çağrısı (as_dict) mümkünse onu kullan; PPL/AccessDenied veya mock'ta metotlara düş
                if hasattr(svc, "as_dict"):
                    try:
                        d = svc.as_dict()
                        status = str(d.get("status") or "").lower()
                        pid = d.get("pid")
                        name = str(d.get("name") or "").strip().lower()
                        read_ok = True
                    except Exception:
                        read_ok = False
                if not read_ok:
                    status = str(svc.status() or "").lower()
                    pid = svc.pid()
                    name = (svc.name() or "").strip().lower()
                    read_ok = True
            except Exception:
                # Hata durumunda mümkünse en azından PID'yi öğrenip o PID'yi güvensiz işaretle
                try:
                    fallback_pid = svc.pid() if hasattr(svc, "pid") else None
                except Exception:
                    fallback_pid = None
                if fallback_pid and int(fallback_pid) > 4:
                    uncertain_pids.add(int(fallback_pid))
                else:
                    had_unknown_pid_error = True
                continue

            # Başlayan, duran veya duraklatılmış servisleri de say ki paylaşımlı svchost izole sanılmasın
            if status not in _ACTIVE_STATES:
                continue
            if pid and int(pid) > 4:
                pid_int = int(pid)
                if name:
                    pid_services.setdefault(pid_int, []).append(name)
                else:
                    uncertain_pids.add(pid_int)
    except Exception:
        return {}

    # PID'si okunamayan (ör. PPL/WinDefend) bir servis varsa yalnızca komut satırında
    # `-s <servis>` (tek-servisli izole svchost) doğrulanan adayları kabul et; doğrulamayanları
    # fail-closed reddet (paylaşımlı kritik svchost ASLA izole sanılmaz!).
    isolated: dict[int, str] = {}
    for pid, svc_names in pid_services.items():
        if pid in uncertain_pids:
            continue
        if len(svc_names) == 1 and svc_names[0] in MANAGED_SVCHOST_SERVICES:
            svc_name = svc_names[0]
            if had_unknown_pid_error:
                verified_single = False
                try:
                    cmdline = [arg.lower() for arg in psutil.Process(pid).cmdline()]
                    for i in range(len(cmdline) - 1):
                        if cmdline[i] == "-s" and cmdline[i + 1] == svc_name:
                            verified_single = True
                            break
                except Exception:
                    verified_single = False
                if not verified_single:
                    continue
            isolated[pid] = f"svchost:{svc_name}"
    return isolated

# `psutil.net_connections` soket tiplerini okunaklı protokol adlarına çevirir
_SOCK_TYPE_TO_PROTO: dict[int, str] = {
    socket.SOCK_STREAM: "tcp",
    socket.SOCK_DGRAM: "udp",
}

# WinDivert FLOW katmanı IP protokol numaraları (RFC 790)
_IP_PROTO_NUM_TO_NAME: dict[int, str] = {
    6: "tcp",
    17: "udp",
}


class ProcessInfo(NamedTuple):
    """Bir ağ soketinin veya sürecin kimlik bilgilerini tutan hafif yapı."""

    pid: int
    exe_name: str | None  # Küçük harf .exe adı (erişim yoksa None -> fail-open)
    exe_path: str | None  # Tam dosya yolu (yalnızca UI gösterimi için)


class SystemMonitor:
    """
    Periyodik Port -> (PID, Exe) haritası ve canlı Disk I/O takibi yapan
    arka plan izleyicisi.
    """

    def __init__(
        self,
        port_interval_s: float = 1.5,
        disk_interval_active_s: float = 2.0,
        disk_interval_idle_s: float = 5.0,
    ) -> None:
        self._port_interval_s = max(0.5, float(port_interval_s))
        self._disk_interval_active_s = max(1.0, float(disk_interval_active_s))
        self._disk_interval_idle_s = max(2.0, float(disk_interval_idle_s))

        # O(1) sıcak yol haritası: (proto, local_port) -> ProcessInfo
        # Tek referans atamasıyla güncellenir (kilitsiz okuma).
        self._port_map: dict[tuple[str, int], ProcessInfo] = {}

        # WinDivert FLOW katmanından 0 ms'de yakalanan taze portlar:
        # (proto, local_port) -> (ProcessInfo, eklenme_monotonic_zamanı)
        self._flow_ports: dict[tuple[str, int], tuple[ProcessInfo, float]] = {}
        self._flow_refcounts: dict[tuple[str, int], int] = {}
        self._flow_lock = threading.Lock()
        self._flow_handle: Any = None
        self._flow_stop = threading.Event()
        self._flow_thread: threading.Thread | None = None

        # Snapshot verileri için hafif kilit (sadece 1.5–2 s'de bir güncellenir)
        self._lock = threading.Lock()
        self._exe_ports: dict[str, int] = {}
        self._exe_pids: dict[str, list[int]] = {}
        self._exe_paths: dict[str, str | None] = {}
        self._disk_write_bps: dict[str, float] = {}
        self._disk_session_bytes: dict[str, int] = {}

        # PID önbellekleri (FlowWatcher + Monitor thread'leri arasında _cache_lock ile korunur)
        self._cache_lock = threading.RLock()
        self._proc_cache: dict[int, psutil.Process] = {}
        self._pid_meta: dict[int, ProcessInfo] = {}
        self._pid_create_time: dict[int, float] = {}
        self._prev_pid_write_bytes: dict[int, int] = {}
        self._disk_baseline_ready: bool = False
        self._last_port_scan: float = 0.0
        self._last_disk_scan: float = 0.0

        # İzole svchost PID -> "svchost:<servis>" haritası (30 sn'de bir yenilenir — SCM GIL yükünü azaltır)
        self._svchost_service_map: dict[int, str] = {}
        self._last_svchost_scan: float = 0.0
        self._svchost_scan_interval_s: float = 30.0

        # Çalışma durumu bayrakları
        self._ui_visible: bool = True
        self._port_scan_enabled: bool = True
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        # FlowCap'in kendi CPU ve RAM tüketimini izlemek için süreç tutamacı
        self._self_pid = os.getpid()
        self._self_proc = psutil.Process(self._self_pid)
        # İlk çağrı psutil'in CPU ölçüm tabanını başlatır
        try:
            self._self_proc.cpu_percent(interval=None)
        except Exception:
            pass
        self._self_cpu_percent: float = 0.0
        self._self_ram_mb: float = 0.0

    # ------------------------------------------------------------------
    # Yaşam Döngüsü Kontrolü
    # ------------------------------------------------------------------
    def start(self) -> None:
        """Arka plan izleme thread'ini başlatır (zaten çalışıyorsa yoksayar)."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        # İlk veriler hemen hazır olsun diye bir tur senkron yenileme yap
        self.refresh_once(force_port=True, force_disk=True)
        self._thread = threading.Thread(
            target=self._run_loop,
            name="FlowCap-Monitor",
            daemon=True,
        )
        self._thread.start()
        logger.info("SystemMonitor başlatıldı (port=%.1fs).", self._port_interval_s)

    def stop(self, timeout: float = 3.0) -> None:
        """Arka plan thread'ini ve varsa FLOW dinleyicisini temiz şekilde durdurur."""
        self.stop_flow_watcher(timeout=timeout)
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        self._thread = None
        logger.info("SystemMonitor durduruldu.")

    # ------------------------------------------------------------------
    # WinDivert FLOW Katmanı (0 ms Anlık Yeni Bağlantı Takibi)
    # ------------------------------------------------------------------
    def start_flow_watcher(self) -> bool:
        """
        WinDivert `Layer.FLOW` (salt-okunur SNIFF + RECV_ONLY) oturumu açar.
        Bir uygulama yeni TCP/UDP bağlantısı kurduğu milisaniyede `(proto, port) -> PID`
        bilgisini anında haritaya işler; böylece 1.5 saniyelik `psutil` tarama
        aralığındaki fail-open sızıntısı sıfırlanır.

        Güvenlik notu: Salt-okunur dinleme yapar, trafiğe dokunmaz. Yakalanan
        PID'ler yine `SafetyFilter`'ın 4 katmanlı korumasından geçer.
        """
        with self._flow_lock:
            if self._flow_thread is not None and self._flow_thread.is_alive():
                return True

            try:
                import pydivert

                handle = pydivert.WinDivert(
                    "tcp or udp",
                    layer=pydivert.Layer.FLOW,
                    flags=pydivert.Flag.SNIFF | pydivert.Flag.RECV_ONLY,
                )
                handle.open()
            except Exception as exc:
                logger.warning("FLOW katmanı açılamadı (1.5s psutil ile devam): %s", exc)
                return False

            stop_ev = threading.Event()
            self._flow_stop = stop_ev
            self._flow_handle = handle
            self._flow_thread = threading.Thread(
                target=self._flow_loop,
                args=(handle, stop_ev),
                name="FlowCap-FlowWatcher",
                daemon=True,
            )
            self._flow_thread.start()
            logger.info("WinDivert FLOW anlık port dinleyicisi başlatıldı.")
            return True

    @property
    def is_flow_watcher_active(self) -> bool:
        """WinDivert 0 ms FLOW port dinleyicisi şu an canlı mı?"""
        t = self._flow_thread
        return t is not None and t.is_alive()

    def stop_flow_watcher(self, timeout: float = 2.0) -> None:
        """FLOW dinleyicisini ve WinDivert tutamacını yarışsız şekilde kapatır (gerçek uyku)."""
        from core.fast_batch import WINDIVERT_SHUTDOWN_RECV, shutdown_windivert_handle

        with self._flow_lock:
            stop_ev = self._flow_stop
            handle = self._flow_handle
            thread = self._flow_thread
            self._flow_handle = None
            self._flow_thread = None
            stop_ev.set()

        if handle is not None:
            # Önce recv() bloklamasını kır, sonra thread'in çıkmasını bekle, ardından close()
            shutdown_windivert_handle(handle, WINDIVERT_SHUTDOWN_RECV)

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=min(timeout, 1.5))

        if handle is not None:
            try:
                handle.close()
            except Exception:
                pass

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=max(0.2, timeout - 1.5))

        with self._cache_lock:
            self._flow_ports.clear()
            self._flow_refcounts.clear()

    def register_flow_port(self, proto: str, local_port: int, pid: int) -> None:
        """
        FLOW katmanından gelen yeni bağlantıyı 0 ms'de taze port tablosuna işler.
        Aynı yerel portta birden çok eş (QUIC/UDP vb.) varsa referans sayacını artırır.
        (Birim testleri tarafından da doğrudan çağrılabilir.)
        """
        if not local_port or proto not in ("tcp", "udp"):
            return
        info = self._resolve_pid(pid)
        key = (proto, int(local_port))
        now = time.monotonic()
        with self._cache_lock:
            existing = self._flow_ports.get(key)
            if existing is not None and existing[0].pid == info.pid:
                self._flow_refcounts[key] = self._flow_refcounts.get(key, 1) + 1
            else:
                self._flow_refcounts[key] = 1
            self._flow_ports[key] = (info, now)

    def unregister_flow_port(self, proto: str, local_port: int, pid: int) -> None:
        """
        Kapanan soketi (FLOW_DELETED) yalnızca aynı PID'e aitse ve o portta
        başka aktif eş kalmadıysa haritadan siler.
        """
        if not local_port or proto not in ("tcp", "udp"):
            return
        key = (proto, int(local_port))
        with self._cache_lock:
            existing = self._flow_ports.get(key)
            if existing is not None and existing[0].pid == pid:
                remaining = self._flow_refcounts.get(key, 1) - 1
                if remaining <= 0:
                    self._flow_ports.pop(key, None)
                    self._flow_refcounts.pop(key, None)
                else:
                    self._flow_refcounts[key] = remaining

    def _evict_flow_ports_for_pids_locked(self, pids: set[int]) -> None:
        """Verilen PID kümesine ait bayat FLOW kayıtlarını `_cache_lock` altındayken temizler."""
        if not pids or not self._flow_ports:
            return
        stale_keys = [k for k, (info, _) in self._flow_ports.items() if info.pid in pids]
        for k in stale_keys:
            self._flow_ports.pop(k, None)
            self._flow_refcounts.pop(k, None)

    def _flow_loop(self, handle: Any, stop_ev: threading.Event) -> None:
        """WinDivert FLOW olaylarını dinler: ESTABLISHED kaydeder, DELETED siler."""
        while not stop_ev.is_set():
            try:
                pkt = handle.recv()
            except Exception:
                if stop_ev.is_set():
                    break
                time.sleep(0.05)
                continue

            flow = getattr(pkt, "flow", None)
            if flow is None:
                continue
            proto = _IP_PROTO_NUM_TO_NAME.get(int(flow.Protocol))
            local_port = int(flow.LocalPort)
            pid = int(flow.ProcessId)
            if not proto or local_port <= 0:
                continue

            # WinDivert Layer.FLOW olay kodu: 1 = FLOW_ESTABLISHED, 2 = FLOW_DELETED
            ev = getattr(pkt, "event", None)
            ev_int = int(ev) if ev is not None else 1
            try:
                if ev_int == 2:
                    self.unregister_flow_port(proto, local_port, pid)
                else:
                    self.register_flow_port(proto, local_port, pid)
            except Exception:
                pass

    def set_ui_visible(self, visible: bool) -> None:
        """
        UI penceresi açık/kapalı durumunu bildirir.
        Kapalıyken Disk I/O örnekleme aralığı uzatılarak CPU kullanımı düşürülür.
        """
        self._ui_visible = bool(visible)

    def set_port_scan_enabled(self, enabled: bool) -> None:
        """
        Gerçek uyku modunda port, disk ve servis taramasını durdurmak/açmak için
        kullanılır (Faz 3 uyku modu optimizasyonu).
        """
        self._port_scan_enabled = bool(enabled)

    # ------------------------------------------------------------------
    # Sıcak Yol (O(1)) ve Snapshot Okuma API'si
    # ------------------------------------------------------------------
    def lookup(self, proto: str, local_port: int) -> ProcessInfo | None:
        """
        Paket motorunun sıcak yolunda çağrılır.
        Önce 0 ms canlı FLOW önbelleğine (port yeniden kullanımda eski psutil
        kaydını ezmesi için!), yoksa 1.5 s'lik psutil haritasına O(1) bakar.
        Bulunamazsa None döner (güvenlik filtresi bunu fail-open geçirir).
        """
        key = (proto, local_port)
        flow_entry = self._flow_ports.get(key)
        if flow_entry is not None:
            return flow_entry[0]
        return self._port_map.get(key)

    def port_map_size(self) -> int:
        """Aktif port haritasındaki giriş sayısını döndürür."""
        return len(self._port_map)

    def disk_snapshot(self) -> dict[str, dict[str, float | int]]:
        """
        Exe bazlı canlı Disk I/O özetini döndürür:
            { "chrome.exe": {"write_bps": 12345.0, "session_write_bytes": 987654} }
        """
        with self._lock:
            result: dict[str, dict[str, float | int]] = {}
            all_exes = set(self._disk_write_bps.keys()) | set(self._disk_session_bytes.keys())
            for exe in all_exes:
                result[exe] = {
                    "write_bps": self._disk_write_bps.get(exe, 0.0),
                    "session_write_bytes": self._disk_session_bytes.get(exe, 0),
                }
            return result

    def process_snapshot(self) -> dict[str, dict[str, Any]]:
        """
        UI ve CLI tabloları için tüm aktif uygulamaların birleşik anlık
        görüntüsünü döndürür.

        Her exe girişi şu alanları içerir:
        - `pids`: aktif PID listesi
        - `port_count`: açık TCP/UDP yerel port sayısı
        - `exe_path`: çalıştırılabilir dosya yolu (varsa)
        - `write_bps`: anlık disk yazma hızı (bayt/sn)
        - `session_write_bytes`: oturum boyunca yazılan toplam bayt
        """
        with self._lock:
            all_exes = (
                set(self._exe_pids.keys())
                | set(self._exe_ports.keys())
                | set(self._disk_write_bps.keys())
            )
            snapshot: dict[str, dict[str, Any]] = {}
            for exe in all_exes:
                snapshot[exe] = {
                    "pids": list(self._exe_pids.get(exe, [])),
                    "port_count": self._exe_ports.get(exe, 0),
                    "exe_path": self._exe_paths.get(exe),
                    "write_bps": self._disk_write_bps.get(exe, 0.0),
                    "session_write_bytes": self._disk_session_bytes.get(exe, 0),
                }
            return snapshot

    def self_stats(self) -> dict[str, float]:
        """FlowCap'in kendi anlık CPU (%) ve RAM (MB) kullanımını döndürür."""
        with self._lock:
            return {
                "cpu_percent": self._self_cpu_percent,
                "ram_mb": self._self_ram_mb,
            }

    # ------------------------------------------------------------------
    # Arka Plan Döngüsü ve Yenileme İşlemleri
    # ------------------------------------------------------------------
    def _run_loop(self) -> None:
        """Port ve Disk I/O taramalarını kendi periyotlarında zamanlar."""
        while not self._stop_event.is_set():
            now = time.monotonic()
            disk_interval = (
                self._disk_interval_active_s if self._ui_visible else self._disk_interval_idle_s
            )
            # WinDivert FLOW 0 ms dinleyici aktifken psutil.net_connections() sıklığını yarıya indir
            port_interval = (
                max(self._port_interval_s, 3.0)
                if self.is_flow_watcher_active
                else self._port_interval_s
            )

            need_port = self._port_scan_enabled and (now - self._last_port_scan >= port_interval)
            need_disk = now - self._last_disk_scan >= disk_interval

            if need_port or need_disk:
                self.refresh_once(force_port=need_port, force_disk=need_disk)

            # Bir sonraki tetiklenmeye kadar bekle (meşgul döngü yok)
            now_after = time.monotonic()
            wait_candidates = [disk_interval - (now_after - self._last_disk_scan)]
            if self._port_scan_enabled:
                wait_candidates.append(port_interval - (now_after - self._last_port_scan))
            sleep_for = max(0.1, min(wait_candidates))
            self._stop_event.wait(timeout=sleep_for)

    def refresh_once(self, force_port: bool = True, force_disk: bool = True) -> None:
        """
        Tek bir örnekleme turu çalıştırır.
        Hem arka plan döngüsü hem de birim testleri / uyku sonrası hemen
        yenileme tarafından kullanılabilir.
        """
        now = time.monotonic()
        # Uyku modunda (`not self._port_scan_enabled`) disk ve SCM servis taramasını atla
        if not self._port_scan_enabled and not force_port:
            self._update_self_stats()
            return

        # İzole yüksek-veri Windows servislerini (DoSvc/wuauserv/BITS/DiagTrack) 10 sn'de bir yenile
        if (now - self._last_svchost_scan) >= self._svchost_scan_interval_s or self._last_svchost_scan == 0.0:
            self._refresh_svchost_services()
            self._last_svchost_scan = now

        if force_port:
            try:
                self._scan_ports()
            except Exception as exc:
                logger.warning("Port taraması sırasında hata (yoksayıldı): %s", exc)
            self._last_port_scan = now

        if force_disk:
            elapsed = now - self._last_disk_scan if self._last_disk_scan > 0 else 0.0
            try:
                self._scan_processes_and_disk(elapsed)
            except Exception as exc:
                logger.warning("Disk I/O taraması sırasında hata (yoksayıldı): %s", exc)
            self._last_disk_scan = now

        self._update_self_stats()

    def _refresh_svchost_services(self, services_iter: Iterable[Any] | None = None) -> None:
        """İzole `svchost.exe` servis haritasını günceller ve etkilenen PID önbelleğini temizler."""
        new_map = resolve_isolated_svchost_services(services_iter=services_iter)
        with self._cache_lock:
            old_map = self._svchost_service_map
            if new_map != old_map:
                self._svchost_service_map = new_map
                changed_pids = set(old_map.keys()) | set(new_map.keys())
                for pid in changed_pids:
                    self._pid_meta.pop(pid, None)
                self._evict_flow_ports_for_pids_locked(changed_pids)

    def _resolve_pid(self, pid: int) -> ProcessInfo:
        """
        Verilen PID'yi önbellekten çözümler; önbellekte yoksa `psutil.Process`
        ile adını, yolunu ve oluşturma zamanını okuyup önbelleğe alır.
        Erişim reddedilirse `exe_name=None` döner (fail-open güvenliği).
        """
        if pid == 0:
            return ProcessInfo(0, "system idle process", None)
        if pid == 4:
            return ProcessInfo(4, "system", None)

        with self._cache_lock:
            cached = self._pid_meta.get(pid)
            if cached is not None:
                return cached
            proc = self._proc_cache.get(pid)

        if proc is None:
            try:
                proc = psutil.Process(pid)
            except (psutil.Error, OSError, ValueError):
                return ProcessInfo(pid, None, None)

        exe_name: str | None = None
        exe_path: str | None = None
        ctime: float | None = None
        try:
            raw_name = proc.name()
            if raw_name:
                exe_name = raw_name.lower()
                if exe_name == "svchost.exe":
                    exe_name = self._svchost_service_map.get(pid, "svchost.exe")
        except (psutil.Error, OSError, ValueError):
            exe_name = None

        if exe_name is not None:
            try:
                ctime = float(proc.create_time())
            except (psutil.Error, OSError, ValueError):
                ctime = None

            try:
                exe_path = proc.exe()
            except (psutil.Error, OSError, ValueError):
                exe_path = None

        info = ProcessInfo(pid, exe_name, exe_path)
        if exe_name is not None:
            with self._cache_lock:
                self._proc_cache[pid] = proc
                self._pid_meta[pid] = info
                if ctime is not None:
                    self._pid_create_time[pid] = ctime
        return info

    def _scan_ports(self) -> None:
        """
        Aktif IPv4/IPv6 TCP ve UDP soketlerini tarayıp `(proto, local_port)`
        haritasını yeniler.
        """
        conns = psutil.net_connections(kind="inet")
        new_port_map: dict[tuple[str, int], ProcessInfo] = {}
        new_exe_ports: dict[str, set[tuple[str, int]]] = {}

        for conn in conns:
            if not conn.laddr:
                continue
            proto = _SOCK_TYPE_TO_PROTO.get(conn.type)
            if proto is None:
                continue
            # TIME_WAIT TCP soketleri (genellikle pid=0) aktif bağlantıyı gölgelemesin
            if proto == "tcp" and getattr(conn, "status", None) == psutil.CONN_TIME_WAIT:
                continue

            local_port = conn.laddr.port
            if not local_port:
                continue

            pid = conn.pid
            if pid is None:
                # PID bilinmiyorsa haritaya yazmıyoruz -> paket motorunda fail-open
                continue

            info = self._resolve_pid(pid)
            key = (proto, local_port)
            # Aynı portta birden fazla giriş varsa gerçek PID'i (pid != 0) pid=0'a tercih et
            existing = new_port_map.get(key)
            if (
                existing is None
                or existing.exe_name is None
                or (existing.pid == 0 and pid != 0 and info.exe_name is not None)
            ):
                new_port_map[key] = info

            if info.exe_name:
                new_exe_ports.setdefault(info.exe_name, set()).add(key)

        # Son 6 saniyede FLOW katmanından gelip psutil'e henüz yansımamış taze
        # portları yeni haritaya koru; farklı bir aktif PID portu devraldıysa bayat FLOW'u sil
        now = time.monotonic()
        with self._cache_lock:
            stale_flow_keys = []
            for key, (info, ts) in list(self._flow_ports.items()):
                cur_os = new_port_map.get(key)
                if cur_os is not None and cur_os.pid != 0 and cur_os.pid != info.pid and (now - ts) > 0.5:
                    stale_flow_keys.append((key, ts))
                elif now - ts <= 6.0:
                    if key not in new_port_map:
                        new_port_map[key] = info
                        if info.exe_name:
                            new_exe_ports.setdefault(info.exe_name, set()).add(key)
                else:
                    stale_flow_keys.append((key, ts))
            for key, old_ts in stale_flow_keys:
                cur = self._flow_ports.get(key)
                if cur is not None and cur[1] == old_ts:
                    self._flow_ports.pop(key, None)
                    self._flow_refcounts.pop(key, None)

        # Sıcak yol referansını tek atomik atamayla değiştir
        self._port_map = new_port_map

        with self._lock:
            self._exe_ports = {exe: len(ports) for exe, ports in new_exe_ports.items()}

    def _scan_processes_and_disk(self, elapsed_s: float) -> None:
        """
        Çalışan süreçleri tarar, ölen PID önbelleklerini temizler ve her
        uygulamanın anlık Disk I/O yazma hızı ile oturum toplamını günceller.
        `_cache_lock` yalnızca başlangıç/bitişte tek seferde alınır (GIL yükü minimum).
        """
        alive_pids: set[int] = set()
        new_exe_pids: dict[str, list[int]] = {}
        new_exe_paths: dict[str, str | None] = {}
        exe_delta_bytes: dict[str, int] = {}

        with self._cache_lock:
            ct_snap = dict(self._pid_create_time)
            meta_snap = dict(self._pid_meta)

        reused_pids: list[tuple[int, psutil.Process, float]] = []
        reused_pid_set: set[int] = set()
        seen_procs: list[tuple[int, psutil.Process, float | None]] = []

        for proc in psutil.process_iter(attrs=["pid", "name", "create_time"]):
            pid = proc.pid
            alive_pids.add(pid)
            raw_ct = proc.info.get("create_time")
            prev_ct = ct_snap.get(pid)

            # Windows PID yeniden kullanımı tespiti: create_time değiştiyse eski önbelleği sıfırla!
            if raw_ct is not None and prev_ct is not None and abs(float(raw_ct) - prev_ct) > 0.5:
                reused_pids.append((pid, proc, float(raw_ct)))
                reused_pid_set.add(pid)
                self._prev_pid_write_bytes.pop(pid, None)
                meta_snap.pop(pid, None)
            else:
                seen_procs.append((pid, proc, float(raw_ct) if (raw_ct is not None and prev_ct is None) else None))

            # Süreç adını al
            if pid == 0:
                exe_name = "system idle process"
            elif pid == 4:
                exe_name = "system"
            else:
                raw_name = proc.info.get("name")
                exe_name = raw_name.lower() if raw_name else None
                if exe_name == "svchost.exe":
                    # PID yeniden kullanıldıysa eski svchost servis eşlemesini ASLA kullanma (fail-safe)
                    exe_name = (
                        "svchost.exe"
                        if pid in reused_pid_set
                        else self._svchost_service_map.get(pid, "svchost.exe")
                    )

            if not exe_name:
                continue

            new_exe_pids.setdefault(exe_name, []).append(pid)
            if not new_exe_paths.get(exe_name):
                meta = meta_snap.get(pid)
                if meta and meta.exe_path:
                    new_exe_paths[exe_name] = meta.exe_path
                elif exe_name not in new_exe_paths:
                    new_exe_paths[exe_name] = None

            # Disk I/O yazma sayacını PID bazında oku (alt süreç kapanınca toplam
            # geriye düşmesin diye delta her PID için ayrı hesaplanır)
            try:
                io = proc.io_counters()
                write_bytes = int(io.write_bytes)
            except (psutil.Error, AttributeError, OSError, ValueError):
                continue

            prev = self._prev_pid_write_bytes.get(pid)
            self._prev_pid_write_bytes[pid] = write_bytes
            if self._disk_baseline_ready and prev is not None and write_bytes >= prev:
                delta = write_bytes - prev
                if delta > 0:
                    exe_delta_bytes[exe_name] = exe_delta_bytes.get(exe_name, 0) + delta

        # PID güncellemelerini ve ölen/yeniden kullanılan PID temizliğini tek kilit altında uygula
        with self._cache_lock:
            for pid, proc, ct_val in reused_pids:
                self._pid_meta.pop(pid, None)
                self._svchost_service_map.pop(pid, None)
                self._proc_cache[pid] = proc
                self._pid_create_time[pid] = ct_val
            for pid, proc, new_ct in seen_procs:
                self._proc_cache.setdefault(pid, proc)
                if new_ct is not None and pid not in self._pid_create_time:
                    self._pid_create_time[pid] = new_ct

            dead_pids = [p for p in list(self._proc_cache.keys()) if p not in alive_pids]
            dead_svchost_pids = [p for p in list(self._svchost_service_map.keys()) if p not in alive_pids]
            for p in dead_pids:
                self._proc_cache.pop(p, None)
                self._pid_meta.pop(p, None)
                self._pid_create_time.pop(p, None)
                self._prev_pid_write_bytes.pop(p, None)
            for p in dead_svchost_pids:
                self._svchost_service_map.pop(p, None)
                self._pid_meta.pop(p, None)

            invalidated_pids = reused_pid_set | set(dead_pids) | set(dead_svchost_pids)
            if invalidated_pids:
                self._evict_flow_ports_for_pids_locked(invalidated_pids)

        with self._lock:
            self._exe_pids = new_exe_pids
            self._exe_paths = new_exe_paths

            # Anlık yazma hızını (bayt/sn) ve oturum toplamını güncelle
            new_bps: dict[str, float] = {}
            if self._disk_baseline_ready and elapsed_s > 0:
                for exe, delta in exe_delta_bytes.items():
                    new_bps[exe] = delta / elapsed_s
                    self._disk_session_bytes[exe] = self._disk_session_bytes.get(exe, 0) + delta
            if len(self._disk_session_bytes) > 512:
                for k in list(self._disk_session_bytes.keys())[:-256]:
                    if k not in new_exe_pids:
                        self._disk_session_bytes.pop(k, None)
            self._disk_write_bps = new_bps

        self._disk_baseline_ready = True

    def _update_self_stats(self) -> None:
        """FlowCap'in kendi CPU ve RAM kullanımını günceller."""
        try:
            # cpu_percent mantıksal çekirdek sayısına bölünerek Görev Yöneticisi
            # ile aynı (%0–100 toplam sistem) ölçeğe getirilir
            cores = psutil.cpu_count(logical=True) or 1
            cpu = self._self_proc.cpu_percent(interval=None) / cores
            ram_mb = self._self_proc.memory_info().rss / (1024 * 1024)
            with self._lock:
                self._self_cpu_percent = round(cpu, 2)
                self._self_ram_mb = round(ram_mb, 1)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Faz 1 Terminal Test Arayüzü (`python -m core.monitor`)
# ---------------------------------------------------------------------------
def _format_rate(bps: float) -> str:
    """Bayt/saniye değerini okunaklı KB/s veya MB/s metnine çevirir."""
    if bps >= 1024 * 1024:
        return f"{bps / (1024 * 1024):6.2f} MB/s"
    return f"{bps / 1024:6.1f} KB/s"


def _format_bytes(total: int) -> str:
    """Toplam bayt değerini KB / MB / GB biçiminde okunaklı metne çevirir."""
    if total >= 1024 * 1024 * 1024:
        return f"{total / (1024 ** 3):6.2f} GB"
    if total >= 1024 * 1024:
        return f"{total / (1024 ** 2):6.2f} MB"
    return f"{total / 1024:6.1f} KB"


def run_cli_monitor(interval_s: float = 2.0, show_all: bool = False) -> None:
    """
    Terminalde canlı uygulama, açık port ve Disk I/O tablosunu periyodik olarak
    yazdırır. `Ctrl+C` ile temiz kapanır.
    """
    monitor = SystemMonitor()
    monitor.start()
    print("FlowCap Faz 1 İzleyici başlatıldı. Çıkmak için Ctrl+C basın...\n")
    try:
        while True:
            time.sleep(interval_s)
            snap = monitor.process_snapshot()
            stats = monitor.self_stats()

            # Varsayılan: sadece açık portu veya disk yazma etkinliği olanları göster
            rows = []
            for exe, info in snap.items():
                if not show_all and info["port_count"] == 0 and info["write_bps"] <= 0 and info["session_write_bytes"] == 0:
                    continue
                rows.append((exe, info))

            # Önce anlık disk yazma hızına, sonra açık port sayısına göre sırala
            rows.sort(key=lambda r: (r[1]["write_bps"], r[1]["port_count"], r[1]["session_write_bytes"]), reverse=True)

            # Terminal ekranını temizle ve yeni tabloyu yazdır
            os.system("cls" if os.name == "nt" else "clear")
            print("=" * 84)
            print(" FlowCap — Canlı Sistem, Port ve Disk I/O İzleyici (Faz 1)   [Çıkış: Ctrl+C]")
            print("=" * 84)
            print(f"{'Uygulama (.exe)':<28} {'PID':>5} {'Port':>6} {'Disk Yazma':>14} {'Oturum Disk':>14}")
            print("-" * 84)
            for exe, info in rows[:25]:
                print(
                    f"{exe[:27]:<28} "
                    f"{len(info['pids']):>5} "
                    f"{info['port_count']:>6} "
                    f"{_format_rate(info['write_bps']):>14} "
                    f"{_format_bytes(info['session_write_bytes']):>14}"
                )
            print("-" * 84)
            print(
                f"Toplam eşlenen soket: {monitor.port_map_size()} | "
                f"Gösterilen: {min(len(rows), 25)}/{len(rows)} | "
                f"FlowCap CPU: {stats['cpu_percent']:.2f}% | "
                f"RAM: {stats['ram_mb']:.1f} MB"
            )
    except KeyboardInterrupt:
        print("\nİzleyici kullanıcı tarafından durduruldu.")
    finally:
        monitor.stop()


if __name__ == "__main__":
    run_cli_monitor()
