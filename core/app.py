"""
FlowCap — Merkezi Uygulama Kontrolcüsü (core/app.py)
====================================================
Tek Sorumluluk Prensibi (SRP) gereği `main.py` yalnızca giriş noktası ve CLI/UI
başlatıcısı olarak bırakılmış, tüm çekirdek motorların yaşam döngüsü ve durum
koordinasyonu `FlowCapApp` sınıfına ayrılmıştır.

Hem etkileşimli konsol (`--console`) hem de Faz E arayüzü (`ui/tray.py` ve
`ui/dashboard.py`) yalnızca bu sınıfın thread-güvenli API'si üzerinden konuşur.

Not: Kullanıcı arayüzünde görünen tüm durum/olay metinleri İngilizce, kod içi
açıklama ve yorum satırları mimarın kolay denetimi için Türkçe tutulmuştur.
"""

from __future__ import annotations

from collections import deque
import logging
import math
from pathlib import Path
import threading
import time
from typing import Any, Callable

import psutil

from config import (
    ALLOWED_RATES_KBPS,
    ConfigStore,
    DEFAULT_CONFIG_PATH,
    DOMAIN_ACTION_BLOCK,
    MODE_AUTO,
    MODE_MOBILE_QUOTA,
    MODE_PING_SHIELD,
    STATE_MUTE,
    STATE_VIP,
    VALID_PROTECTION_MODES,
    VALID_STATES,
)
from core.app_info import AppInfoResolver
from core.classifier import CLASS_NORMAL, TrafficClassifier
from core.event_log import CAT_DISK, CAT_PING, EventLog
from core.presence import ActivePresenceTracker
from core.monitor import SystemMonitor
from core.packet_engine import DomainRuleTable, PacketEngine
from core.ping_shield import PingShield
from core.safety_filter import SafetyFilter, is_protected_process
from core.sni_inspector import SniInspector
from core.throttler import PolicyEngine, QuotaTracker, SessionCounters, TimerManager
from core.trigger import ConnectionModeDetector, TriggerWatcher, get_current_wifi_ssid, get_running_exe_names
from core.winsys import (
    icmp_ping,
    install_autostart,
    reconcile_autostart,
    remove_autostart,
    udp_dns_ping,
)

logger = logging.getLogger("flowcap.app")

# Arka plan yüksek disk yazma olayı eşiği (5 MB/s) ve çekirdek gürültü muafiyeti
_DISK_LOG_THRESHOLD_BPS: float = 5.0 * 1024.0 * 1024.0
_DISK_LOG_IGNORE_EXES: frozenset[str] = frozenset({"registry", "memcompression"})

# Uyku modu kota sayımında çift sayım yaratacak sanal/VPN adaptör belirteçleri
_VIRTUAL_NIC_MARKERS: tuple[str, ...] = (
    "loopback",
    "vethernet",
    "wsl",
    "wireguard",
    "tailscale",
    "wintun",
    "tap-",
    "zerotier",
    "hyper-v",
    "vmware",
    "virtualbox",
    "isatap",
    "teredo",
)


def _snapshot_physical_net_bytes() -> dict[str, int]:
    """
    Uyku modunda kotanın kör kalmaması için fiziksel (sanal/VPN/loopback dışı)
    ağ adaptörlerinin anlık `bytes_sent + bytes_recv` haritasını döndürür.
    """
    snap: dict[str, int] = {}
    try:
        for name, io in psutil.net_io_counters(pernic=True).items():
            low = name.lower()
            if any(m in low for m in _VIRTUAL_NIC_MARKERS):
                continue
            snap[name] = int(io.bytes_sent) + int(io.bytes_recv)
    except Exception:
        pass
    return snap


def _compute_nic_delta_bytes(before: dict[str, int], after: dict[str, int]) -> int:
    """
    İki uyku anlık görüntüsü arasındaki fiziksel adaptör artışını adaptör bazında
    toplayarak (bir adaptör kopsa bile negatif/çarpık sonuç üretmeden) döndürür.
    """
    delta = 0
    for name, prev_val in before.items():
        curr_val = after.get(name)
        if curr_val is not None and curr_val > prev_val:
            delta += curr_val - prev_val
    return delta


class FlowCapApp:
    """
    FlowCap'in tüm çekirdek bileşenlerini (monitor, classifier, sni_inspector,
    ping_shield, throttler, packet_engine, timers, trigger, event_log) tek bir
    thread-güvenli arayüzde birleştiren merkezi kontrolcü.
    """

    def __init__(
        self,
        store: ConfigStore,
        *,
        script_path: Path | None = None,
        manage_autostart: bool | None = None,
        on_event: Callable[[str, str], None] | None = None,
        on_critical_alert: Callable[[str, str], None] | None = None,
    ) -> None:
        self.store = store
        self.script_path = (script_path or (Path(__file__).resolve().parent.parent / "main.py")).resolve()
        # Yalnızca varsayılan üretim config.json için Windows Task Scheduler görevi uzlaştırılır
        # (Proof Demo veya özel --config testleri kullanıcının gerçek autostart görevini silmez!)
        if manage_autostart is None:
            try:
                self._manage_autostart = self.store.path.resolve() == DEFAULT_CONFIG_PATH.resolve()
            except Exception:
                self._manage_autostart = False
        else:
            self._manage_autostart = bool(manage_autostart)
        self._on_event = on_event
        # PROJECT_SPEC §7: Bildirimler YALNIZCA kota (%80/%100) ve >8 susturma için!
        self._on_critical_alert = on_critical_alert

        self._state_lock = threading.RLock()
        self._sleeping: bool = False
        self._sleep_start_nic_bytes: dict[str, int] | None = None
        self._started: bool = False
        self._ui_visible: bool = False
        self._pending_mode_reason: str | None = None

        # Mobile Cap'te sıfır ping maliyetiyle canlı hız grafiği için son 60 örnek (2 sn adımlı = 2 dk)
        self._bw_lock = threading.Lock()
        self._bw_history: deque[tuple[float, float]] = deque(maxlen=60)
        self._bw_prev_bytes: tuple[int, int] = (0, 0)
        self._bw_prev_ts: float = time.monotonic()

        # Pencere kapalı/tepsideyken de kota, yüksek disk yazma ve DNS TTL yenileme izleyici
        self._health_stop = threading.Event()
        self._health_thread: threading.Thread | None = None
        self._last_domain_refresh_ts: float = time.monotonic()

        # --- Çekirdek Bileşenler (bağımlılık sırasıyla) ---
        self.event_log = EventLog()
        self.app_info = AppInfoResolver()
        self.safety = SafetyFilter()
        self.monitor = SystemMonitor()
        self.classifier = TrafficClassifier(config=self.store)
        self.policy = PolicyEngine(config=self.store, classifier=self.classifier)
        self.counters = SessionCounters()
        self.domain_table = DomainRuleTable(config=self.store)

        # 3 Katmanlı Aktif Uygulama & Yardımcı Aile Motoru:
        # - PolicyEngine (Mobile Cap): odak ailesi + 90 sn etkileşim koruması (boşta kalan Epic/Steam kısılır)
        # - SniInspector (UploadShield): tüm görünür görev çubuğu pencereleri + 3 katmanlı aileleri muaf
        # - PingShield (Wi-Fi): yalnızca o anki tek aktif odak ailesi muaf
        self.foreground = ActivePresenceTracker(
            on_focus_changed=self.policy.set_focus_exes,
            grace_s=90.0,
        )

        # DNS / TLS SNI önbelleği öğrenilen IP'leri anında 0 ms kara listeye aktarır
        self.sni_inspector = SniInspector(
            policy=self.policy,
            classifier=self.classifier,
            event_log=self.event_log,
            config=self.store,
            on_domain_ip=self.domain_table.register_resolved_ip,
            focus_provider=self.foreground.upload_exempt_exes,
        )

        quota_cfg = self.store.get("quota", {})
        self.quota = QuotaTracker(
            enabled=bool(quota_cfg.get("enabled", False)),
            limit_mb=int(quota_cfg.get("limit_mb", 1024)),
            warn_percents=quota_cfg.get("warn_percents", [80, 100]),
        )
        self.timers = TimerManager()
        self.ping_shield = PingShield(
            policy=self.policy,
            classifier=self.classifier,
            event_log=self.event_log,
            config=self.store,
            focus_provider=self.foreground.immediate_focus_exes,
        )
        self.engine = PacketEngine(
            monitor=self.monitor,
            safety_filter=self.safety,
            policy=self.policy,
            counters=self.counters,
            classifier=self.classifier,
            sni_inspector=self.sni_inspector,
            domain_table=self.domain_table,
            event_log=self.event_log,
            auto_block_telemetry=bool(self.store.get("telemetry_shield.enabled", True)),
            send_remote_rst=True,
            rtt_provider=lambda: self.ping_shield.estimated_rtt_ms,
        )

        trig_cfg = self.store.get("trigger", {})
        self.trigger = TriggerWatcher(
            on_trigger=self._handle_trigger_wake,
            adapter_keywords=trig_cfg.get("adapter_keywords", ["RNDIS", "Mobile", "USB"]),
            wifi_ssids=trig_cfg.get("wifi_ssids", []),
            target_exes=trig_cfg.get("target_exes", []),
        )

        hs_cfg = self.store.get("hotspot", {})
        self.conn_detector = ConnectionModeDetector(
            on_mode_detected=self._on_auto_mode_detected,
            on_network_changed=self._on_network_changed,
            adapter_keywords=hs_cfg.get("adapter_keywords", ["RNDIS", "Mobile", "USB"]),
            hotspot_ssids=hs_cfg.get("ssids", []),
            gateway_heuristic=bool(hs_cfg.get("gateway_heuristic", True)),
        )

        self.store.subscribe(self._on_config_changed)

    def _emit(self, kind: str, message: str, *, critical: bool = False) -> None:
        logger.info("[%s] %s", kind, message)
        if self._on_event is not None:
            try:
                self._on_event(kind, message)
            except Exception:
                pass
        if critical and self._on_critical_alert is not None:
            try:
                self._on_critical_alert(kind, message)
            except Exception:
                pass

    def _on_config_changed(self, snap: dict[str, Any]) -> None:
        q = snap.get("quota", {})
        self.quota.configure(
            enabled=bool(q.get("enabled", False)),
            limit_mb=int(q.get("limit_mb", 1024)),
            warn_percents=q.get("warn_percents", [80, 100]),
        )
        t = snap.get("trigger", {})
        self.trigger.configure(
            adapter_keywords=t.get("adapter_keywords", []),
            wifi_ssids=t.get("wifi_ssids", []),
            target_exes=t.get("target_exes", []),
        )
        hs = snap.get("hotspot", {})
        self.conn_detector.configure(
            adapter_keywords=hs.get("adapter_keywords", ["RNDIS", "Mobile", "USB"]),
            hotspot_ssids=hs.get("ssids", []),
            gateway_heuristic=bool(hs.get("gateway_heuristic", True)),
        )
        ts = snap.get("telemetry_shield", {})
        self.engine.set_auto_block_telemetry(bool(ts.get("enabled", True)))
        if self._started:
            with self._state_lock:
                reason = self._pending_mode_reason or "config update"
                self._pending_mode_reason = None
            self._sync_protection_mode(reason)

    # ------------------------------------------------------------------
    # Bağlantı Koruma Modu Eşitleme (Wi-Fi Ping Shield <-> Mobile Quota)
    # ------------------------------------------------------------------
    def _resolve_active_protection_mode(self) -> str:
        setting = str(self.store.get("protection_mode", MODE_AUTO))
        if setting in (MODE_PING_SHIELD, MODE_MOBILE_QUOTA):
            return setting
        return str(self.conn_detector.info().get("detected_mode", MODE_PING_SHIELD))

    def _sync_protection_mode(self, reason: str = "") -> None:
        with self._state_lock:
            target_mode = self._resolve_active_protection_mode()
            prev_mode = self.policy.protection_mode
            self.policy.set_protection_mode(target_mode)

            if self._sleeping or not self._started:
                self.ping_shield.stop()
                return

            if target_mode == MODE_PING_SHIELD:
                self.ping_shield.start(monitor_only=False)
            else:
                # Mobile Cap: sıfır ping paketi (0 bayt mobil veri yükü)
                self.ping_shield.stop()

        if target_mode != prev_mode:
            with self._bw_lock:
                self._bw_history.clear()
            if reason:
                mode_en = "Ping Shield" if target_mode == MODE_PING_SHIELD else "Mobile Cap"
                self._emit("mode", f"Protection mode switched to {mode_en} — {reason}")
                self.event_log.add(
                    CAT_PING,
                    f"Mode switched to {mode_en} — {reason}",
                    dedup_key=f"mode_switch:{target_mode}",
                    cooldown_s=3.0,
                )

    def _on_auto_mode_detected(self, detected_mode: str, reason: str) -> None:
        if self._started:
            self._sync_protection_mode(reason)

    def _on_network_changed(self, net_info: dict[str, Any]) -> None:
        adapter = net_info.get("adapter") or "unknown"
        self.ping_shield.reset_for_network_change(f"network changed: {adapter}")

    # ------------------------------------------------------------------
    # Yaşam Döngüsü: Başlatma, Gerçek Uyku Modu, Uyanma ve Temiz Kapanış
    # ------------------------------------------------------------------
    @property
    def is_sleeping(self) -> bool:
        with self._state_lock:
            return self._sleeping

    def start(self, start_sleeping: bool = False) -> None:
        """Tüm çekirdek bileşenleri başlatır ve (varsayılan config ise) autostart kaydını uzlaştırır."""
        with self._state_lock:
            if self._started:
                return
            self._started = True
            # conn_detector.start() geri çağırımı uyku başlangıcında PingShield açmasın diye ÖNCE ayarla!
            self._sleeping = bool(start_sleeping)

            try:
                if self._manage_autostart:
                    reconcile_autostart(bool(self.store.get("autostart.enabled", False)), self.script_path)

                self.timers.start()
                self.monitor.start()
                self.conn_detector.start()

                if start_sleeping:
                    self.ping_shield.stop()
                    self.monitor.set_port_scan_enabled(False)
                    self._sleep_start_nic_bytes = _snapshot_physical_net_bytes()
                    if self.store.get("trigger.enabled", False):
                        self.trigger.start()
                    self._start_health_loop_locked()
                    self._emit("sleep", "Started in Sleep Mode (WinDivert closed).")
                else:
                    self.foreground.start()
                    self.classifier.start()
                    self.sni_inspector.start(enable_dns_sniff=True)
                    self.engine.open()
                    self._sync_protection_mode("startup")
                    self._start_health_loop_locked()
                    self._emit("active", "Protection active (WinDivert open).")
            except Exception:
                # Kısmi başlatma sızıntısını (PingShield/Trigger/Engine dahil) eksiksiz geri al
                for stop_fn in (
                    self._stop_health_loop,
                    self.trigger.stop,
                    self.ping_shield.stop,
                    self.engine.close,
                    self.sni_inspector.stop,
                    self.classifier.stop,
                    self.foreground.stop,
                    self.conn_detector.stop,
                    self.monitor.stop,
                    self.timers.stop,
                ):
                    try:
                        stop_fn()
                    except Exception:
                        pass
                self._sleeping = False
                self._started = False
                raise

    def _start_health_loop_locked(self) -> None:
        """Tepside kapalıyken bile kota, yüksek disk yazma ve DNS TTL yenilemeyi yürüten 2 sn döngü."""
        if self._health_thread is not None and self._health_thread.is_alive():
            return
        self._health_stop.clear()
        self._bw_prev_bytes = self.counters.total_directional_bytes()
        self._bw_prev_ts = time.monotonic()
        self._last_domain_refresh_ts = time.monotonic()
        self._health_thread = threading.Thread(
            target=self._health_loop,
            name="FlowCap-Health",
            daemon=True,
        )
        self._health_thread.start()

    def _stop_health_loop(self, timeout: float = 2.0) -> None:
        self._health_stop.set()
        thread = self._health_thread
        self._health_thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    def _health_loop(self) -> None:
        while not self._health_stop.is_set():
            if self._health_stop.wait(timeout=2.0):
                break
            try:
                self._health_tick()
            except Exception as exc:
                logger.debug("Arka plan sağlık kontrolü hatası: %s", exc)

    def _health_tick(self) -> None:
        """
        UI penceresi kapalı olsa bile oturum kotası uyarılarını, bant genişliği
        grafiğini (sabit 2 sn adımlı), yüksek disk yazma loglarını ve süresi
        yaklaşan alan adı kurallarının DNS tazelemesini yürütür.
        """
        # Uyku modundayken de fiziksel NIC deltasını kotaya ekle ki kota uyarıları canlı çalışsın
        with self._state_lock:
            if self._sleeping and self._sleep_start_nic_bytes is not None:
                cur_nic = _snapshot_physical_net_bytes()
                delta = _compute_nic_delta_bytes(self._sleep_start_nic_bytes, cur_nic)
                self._sleep_start_nic_bytes = cur_nic
                if delta > 0:
                    self.counters.add_external_allowed_bytes(delta)

        totals = self.counters.totals()
        newly_hit = self.quota.check(totals["allowed_bytes"])
        for pct in newly_hit:
            self._emit("quota", f"Session data quota reached {pct}%!", critical=True)

        now = time.monotonic()
        down_b, up_b = self.counters.total_directional_bytes()
        with self._bw_lock:
            dt = max(0.25, now - self._bw_prev_ts)
            down_kbps = max(0, down_b - self._bw_prev_bytes[0]) / dt / 1024.0
            up_kbps = max(0, up_b - self._bw_prev_bytes[1]) / dt / 1024.0
            self._bw_prev_bytes = (down_b, up_b)
            self._bw_prev_ts = now
            self._bw_history.append((round(down_kbps, 2), round(up_kbps, 2)))

        if self.is_sleeping:
            return

        # Arka planda yüksek disk yazma loglama (>5 MB/s, 60 sn cooldown)
        proc_snap = self.monitor.process_snapshot()
        for exe, p_info in proc_snap.items():
            disk_bps = float(p_info.get("write_bps", 0.0))
            if disk_bps < _DISK_LOG_THRESHOLD_BPS or exe in _DISK_LOG_IGNORE_EXES:
                continue
            pids = p_info.get("pids", [])
            if any(is_protected_process(pid, exe) for pid in pids) or is_protected_process(None, exe):
                continue
            mb_s = disk_bps / (1024.0 * 1024.0)
            self.event_log.add(
                CAT_DISK,
                f"High disk write ({mb_s:.1f} MB/s): {exe}",
                exe=exe,
                details={"write_bps": round(disk_bps, 1)},
                dedup_key=f"disk_high:{exe}",
                cooldown_s=60.0,
            )

        # Her 5 dakikada bir kural alan adlarının CDN/DNS IP'lerini tazele
        if (now - self._last_domain_refresh_ts) >= 300.0:
            self._last_domain_refresh_ts = now
            self.domain_table.refresh_expiring_domains()

    def shutdown(self) -> None:
        """Tüm arka plan thread'lerini ve WinDivert tutamaçlarını temizce kapatır."""
        with self._state_lock:
            if not self._started:
                return
            self._started = False
            self._sleeping = False
            self._sleep_start_nic_bytes = None

        try:
            self.store.unsubscribe(self._on_config_changed)
        except Exception:
            pass

        self._stop_health_loop()
        self.trigger.stop()
        self.conn_detector.stop()
        self.ping_shield.stop()
        self.foreground.stop()
        self.timers.stop()
        self.engine.close()
        self.sni_inspector.stop()
        self.classifier.stop()
        self.monitor.stop()
        self.store.flush()
        logger.info("FlowCapApp temiz şekilde kapatıldı.")

    def sleep(self, minutes: float | None = None) -> None:
        """Gerçek Uyku Modu: WinDivert (NETWORK + FLOW + DNS), PingShield ve SNI kapatılır."""
        with self._state_lock:
            if not self._started:
                return
            self.ping_shield.stop()
            self.foreground.stop()
            self.engine.close()
            self.sni_inspector.stop()
            self.classifier.stop()
            self.monitor.set_port_scan_enabled(False)
            if not self._sleeping:
                self._sleep_start_nic_bytes = _snapshot_physical_net_bytes()
            self._sleeping = True

            if minutes is not None and minutes > 0:
                self.timers.start_sleep_timer(
                    minutes * 60.0,
                    lambda: self.wake(reason="sleep timer expired"),
                )
            else:
                self.timers.cancel_sleep_timer()

            if self.store.get("trigger.enabled", False):
                self.trigger.start()

        msg = (
            f"Sleep Mode active for {minutes:g} min (WinDivert closed)."
            if minutes
            else "Sleep Mode active (WinDivert closed)."
        )
        self._emit("sleep", msg)

    def wake(self, reason: str = "manual") -> None:
        """Uyku modundan çıkıp korumayı yeniden etkinleştirir (Trigger deadlock'suz)."""
        # TriggerWatcher durdurmasını _state_lock DIŞINDA yap ki Trigger thread'i ile
        # karşılıklı kilitlenme (2 sn deadlock) asla oluşmasın!
        self.trigger.stop()

        with self._state_lock:
            if not self._started:
                return
            if not self._sleeping and self.engine.is_open:
                return
            self.timers.cancel_sleep_timer()

            if self._sleep_start_nic_bytes is not None:
                delta = _compute_nic_delta_bytes(
                    self._sleep_start_nic_bytes,
                    _snapshot_physical_net_bytes(),
                )
                if delta > 0:
                    self.counters.add_external_allowed_bytes(delta)
                self._sleep_start_nic_bytes = None

            self.monitor.set_port_scan_enabled(True)
            self.monitor.refresh_once(force_port=True, force_disk=False)
            self.foreground.start()
            self.classifier.start()
            self.sni_inspector.start(enable_dns_sniff=True)
            try:
                self.engine.open()
            except Exception:
                self.sni_inspector.stop()
                self.classifier.stop()
                self.foreground.stop()
                self.monitor.set_port_scan_enabled(False)
                self._sleep_start_nic_bytes = _snapshot_physical_net_bytes()
                self._sleeping = True
                if self.store.get("trigger.enabled", False):
                    self.trigger.start()
                raise
            self._sleeping = False
            self._sync_protection_mode("wake")

        self._emit("active", f"Protection resumed ({reason}) — WinDivert open.")

    def _handle_trigger_wake(self, reason: str) -> None:
        if self.is_sleeping:
            self.wake(reason=reason)

    # ------------------------------------------------------------------
    # Kullanıcı Aksiyon API'si (Console + UI + Tray Ortak Katmanı)
    # ------------------------------------------------------------------
    def set_app_state(self, exe_name: str, state: str) -> bool:
        """Uygulamanın durumunu (`auto` / `vip` / `throttle` / `mute`) kalıcı değiştirir."""
        exe = exe_name.strip().lower()
        st = state.strip().lower() if isinstance(state, str) else ""
        if not exe or st not in VALID_STATES or is_protected_process(None, exe):
            return False
        self.timers.cancel_app_timer(exe)
        self.policy.clear_timer_override(exe)
        self.policy.clear_upload_brake(exe)
        self.sni_inspector.upload_shield.clear_track_brake(exe)
        ok = self.policy.set_rule(exe, st)
        if ok:
            self._emit("rule", f"{exe} -> {st.upper()}")
            if st == STATE_MUTE and self.policy.is_mute_warning_active():
                self._emit(
                    "warning",
                    "Muting too many apps at once may increase CPU usage.",
                    critical=True,
                )
        return ok

    def add_domain_rule(
        self,
        domain: str,
        action: str = DOMAIN_ACTION_BLOCK,
        exe: str = "*",
        *,
        wait_resolve: bool = False,
    ) -> bool:
        """Alan adı veya IP için kalıcı `block` veya `throttle` kuralı ekler."""
        ok = self.store.add_domain_rule(domain=domain, action=action, exe=exe)
        if ok:
            # Daha önce DNS/SNI önbelleğinde öğrenilmiş alt alan IP'lerini anında eşle
            try:
                self.domain_table.backfill_from_cache(
                    self.sni_inspector.cache.recent_entries(limit=1000)
                )
            except Exception:
                pass
            if wait_resolve:
                self.domain_table.wait_pending_resolution(timeout=2.0)
        return ok

    def remove_domain_rule(self, domain: str, exe: str | None = None) -> int:
        return self.store.remove_domain_rule(domain=domain, exe=exe)

    def get_domain_rules(self) -> list[dict[str, str]]:
        return self.store.get_domain_rules()

    def observed_domains(self, limit: int = 100) -> list[dict[str, Any]]:
        """Canlı DNS / TLS SNI üzerinden gözlenen `Uygulama -> Alan Adı` çiftlerini döndürür."""
        return self.sni_inspector.observed_domains(limit=limit)

    def observed_domain_groups(
        self,
        limit: int = 80,
        *,
        include_system: bool = False,
    ) -> list[dict[str, Any]]:
        """Rules sekmesi için kök alan adına göre gruplanmış temiz keşif listesi döndürür."""
        return self.sni_inspector.observed_domain_groups(limit=limit, include_system=include_system)

    def get_manual_app_rules(self) -> list[dict[str, str]]:
        """`config.json` içindeki kalıcı manuel uygulama kurallarını (`vip`/`throttle`/`mute`) döndürür."""
        raw = self.store.get("app_rules", {})
        if not isinstance(raw, dict):
            return []
        return [
            {"exe": str(exe), "state": str(st)}
            for exe, st in sorted(raw.items(), key=lambda kv: str(kv[0]))
        ]

    def reset_session_counters(self) -> None:
        """Oturum harcanan/düşürülen veri sayaçlarını, kota eşiklerini ve RST/telemetri/ping sayaçlarını sıfırlar."""
        self.counters.reset()
        self.quota.reset()
        self.engine.reset_counters()
        self.ping_shield.reset_counters()
        with self._state_lock:
            if self._sleeping:
                self._sleep_start_nic_bytes = _snapshot_physical_net_bytes()
        with self._bw_lock:
            self._bw_history.clear()
            self._bw_prev_bytes = (0, 0)
            self._bw_prev_ts = time.monotonic()
        self._emit("reset", "Session telemetry counters reset.")

    def set_mobile_strict_mute(self, enabled: bool) -> None:
        """Mobil Kota modunda sıkı susturma (`0 KB/s`) seçeneğini günceller."""
        self.policy.set_mobile_strict_mute(bool(enabled))

    def set_foreground_auto_vip(self, enabled: bool) -> None:
        """Ön planda aktif kullanılan uygulamanın otomatik `Focus · VIP` olmasını ayarlar."""
        self.policy.set_foreground_auto_vip(bool(enabled))

    def current_wifi_ssid(self) -> str | None:
        """Şu an bağlı olunan Wi-Fi ağının adını döndürür (Settings `+ Add Current Wi-Fi` için)."""
        info = self.conn_detector.info()
        ssid = info.get("ssid")
        if ssid:
            return str(ssid)
        return get_current_wifi_ssid()

    def running_user_exes(self) -> list[str]:
        """Şu an çalışan korumalı olmayan kullanıcı `.exe` adlarını sıralı döndürür."""
        from config import SYSTEM_NOISE_PROCESS_NAMES

        names = get_running_exe_names()
        return sorted(n for n in names if n and n not in SYSTEM_NOISE_PROCESS_NAMES)

    def start_app_timer(self, exe_name: str, minutes: float) -> bool:
        """Uygulamaya geçici VIP izni verir; süre dolunca önceki duruma döner."""
        exe = exe_name.strip().lower()
        if not exe or not isinstance(minutes, (int, float)) or not math.isfinite(minutes) or minutes <= 0 or is_protected_process(None, exe):
            return False

        self.policy.set_timer_override(exe, STATE_VIP)

        def _restore() -> None:
            self.policy.clear_timer_override(exe)
            prev = self.policy.effective_state(exe)
            self._emit("timer", f"{exe} timer expired -> restored to {prev.upper()}.")

        self.timers.start_app_timer(exe, minutes * 60.0, _restore)
        self._emit("timer", f"{exe} granted temporary VIP for {minutes:g} min.")
        return True

    def cancel_app_timer(self, exe_name: str) -> bool:
        exe = exe_name.strip().lower()
        had = self.timers.cancel_app_timer(exe)
        self.policy.clear_timer_override(exe)
        return had

    def set_rate_kbps(self, rate_kbps: int) -> bool:
        if rate_kbps not in ALLOWED_RATES_KBPS:
            return False
        self.policy.set_throttle_rate_kbps(rate_kbps)
        self._emit("rate", f"Throttle rate set to {rate_kbps} KB/s (per direction).")
        return True

    def set_protection_mode(self, mode: str) -> bool:
        m = mode.strip().lower()
        if m not in VALID_PROTECTION_MODES:
            return False
        with self._state_lock:
            self._pending_mode_reason = f"manual ({m})"
        try:
            self.store.set("protection_mode", m)
        finally:
            with self._state_lock:
                self._pending_mode_reason = None
        if not self._started:
            self._sync_protection_mode(f"manual ({m})")
        return True

    def set_quota(self, enabled: bool, limit_mb: int | None = None) -> None:
        self.store.set("quota.enabled", bool(enabled))
        if limit_mb is not None and limit_mb >= 1:
            self.store.set("quota.limit_mb", int(limit_mb))

    def set_autostart(self, enabled: bool) -> tuple[bool, str]:
        if enabled:
            ok, msg = install_autostart(self.script_path)
            if ok:
                self.store.set("autostart.enabled", True)
            return ok, msg
        ok, msg = remove_autostart()
        if ok:
            self.store.set("autostart.enabled", False)
        return ok, msg

    def set_trigger_enabled(self, enabled: bool) -> None:
        self.store.set("trigger.enabled", bool(enabled))
        with self._state_lock:
            should_start = bool(enabled) and self._started and self._sleeping
        if should_start:
            self.trigger.start()
        elif not enabled:
            self.trigger.stop()

    def set_ui_visible(self, visible: bool) -> None:
        with self._state_lock:
            self._ui_visible = bool(visible)
        self.monitor.set_ui_visible(visible)
        if self._started:
            self._sync_protection_mode("")

    def measure_ping(self) -> float | None:
        host = str(self.store.get("ping_host", "1.1.1.1"))
        rtt = icmp_ping(host, timeout_ms=1000)
        if rtt is not None:
            return rtt
        return udp_dns_ping(host, timeout_ms=900)

    def snapshot(self) -> dict[str, Any]:
        """UI ve CLI için tüm canlı metriklerin tek seferde okunan tutarlı özeti."""
        proc_snap = self.monitor.process_snapshot()
        net_rates = self.counters.sample_rates()
        cls_snap = self.classifier.snapshot()
        totals = self.counters.totals()
        self_stats = self.monitor.self_stats()
        app_timers = self.timers.remaining_app_timers()
        sleep_rem = self.timers.remaining_sleep_seconds()

        # Kota eşik kontrolü (PROJECT_SPEC §7 — kritik bildirim)
        newly_hit = self.quota.check(totals["allowed_bytes"])
        for pct in newly_hit:
            self._emit("quota", f"Session data quota reached {pct}%!", critical=True)
        quota_st = self.quota.status(totals["allowed_bytes"])

        all_exes = set(proc_snap.keys()) | set(net_rates.keys())
        apps: list[dict[str, Any]] = []
        for exe in all_exes:
            p_info = proc_snap.get(exe, {})
            n_info = net_rates.get(exe, {})
            c_info = cls_snap.get(exe, {})
            pids = p_info.get("pids", [])
            protected = any(is_protected_process(pid, exe) for pid in pids) or is_protected_process(None, exe)
            eff_state = "protected" if protected else self.policy.effective_state(exe)
            action_label = "Protected" if protected else self.policy.effective_action_label(exe)
            disk_bps = float(p_info.get("write_bps", 0.0))

            # Yüksek arka plan disk yazma (>5 MB/s) olayını Disk sekmesine düş (60 sn cooldown)
            if not protected and exe not in _DISK_LOG_IGNORE_EXES and disk_bps >= _DISK_LOG_THRESHOLD_BPS:
                mb_s = disk_bps / (1024.0 * 1024.0)
                self.event_log.add(
                    CAT_DISK,
                    f"High disk write ({mb_s:.1f} MB/s): {exe}",
                    exe=exe,
                    details={"write_bps": round(disk_bps, 1)},
                    dedup_key=f"disk_high:{exe}",
                    cooldown_s=60.0,
                )

            exe_path = p_info.get("exe_path")
            meta_info = self.app_info.resolve(exe, exe_path)
            recent_doms = self.sni_inspector.upload_shield.recent_domains_for_exe(exe, limit=3)

            apps.append(
                {
                    "exe": exe,
                    "display_name": meta_info["display_name"],
                    "publisher": meta_info["publisher"],
                    "hint": meta_info["hint"],
                    "recent_domains": recent_doms,
                    "pids": pids,
                    "port_count": int(p_info.get("port_count", 0)),
                    "exe_path": exe_path,
                    "state": eff_state,
                    "action_label": action_label,
                    "protected": protected,
                    "traffic_class": str(c_info.get("class", CLASS_NORMAL)),
                    "traffic_label": "-" if protected else str(c_info.get("label", "Normal")),
                    "pps": float(c_info.get("pps", 0.0)),
                    "avg_bytes": float(c_info.get("avg_bytes", 0.0)),
                    "udp_ratio": float(c_info.get("udp_ratio", 0.0)),
                    "down_bps": float(n_info.get("down_bps", 0.0)),
                    "up_bps": float(n_info.get("up_bps", 0.0)),
                    "used_bytes": int(n_info.get("down_bytes", 0)) + int(n_info.get("up_bytes", 0)),
                    "blocked_bytes": int(n_info.get("blocked_bytes", 0)),
                    "disk_write_bps": disk_bps,
                    "disk_session_bytes": int(p_info.get("session_write_bytes", 0)),
                    "timer_remaining_s": app_timers.get(exe),
                }
            )

        counts = self.policy.status_counts([a["exe"] for a in apps if not a["protected"]])

        # Oturum veri dağılımı: kullanıcı "bu 22 MB'ı kim harcadı?" sorusunu anında görebilsin
        vip_bytes = 0
        system_bytes = 0
        capped_bytes = 0
        other_bytes = 0
        capped_app_count = 0
        for a in apps:
            ub = int(a["used_bytes"])
            if a["protected"]:
                system_bytes += ub
            elif a["state"] == STATE_VIP or "VIP" in a["action_label"] or "Focus" in a["action_label"]:
                vip_bytes += ub
            elif (
                a["state"] in ("throttle", "mute")
                or "Brake" in a["action_label"]
                or "UpCap" in a["action_label"]
                or "Mute" in a["action_label"]
                or "K" in a["action_label"]
            ):
                capped_bytes += ub
                if a["port_count"] > 0 or a["down_bps"] > 0 or a["up_bps"] > 0 or ub > 0:
                    capped_app_count += 1
            else:
                other_bytes += ub

        total_down_bps = sum(float(a["down_bps"]) for a in apps)
        total_up_bps = sum(float(a["up_bps"]) for a in apps)
        with self._bw_lock:
            if not self._bw_history:
                self._bw_history.append((round(total_down_bps / 1024.0, 2), round(total_up_bps / 1024.0, 2)))
            bw_hist_snapshot = list(self._bw_history)

        return {
            "sleeping": self.is_sleeping,
            "windivert_open": self.engine.is_open,
            "sleep_remaining_s": sleep_rem,
            "protection_mode_setting": str(self.store.get("protection_mode", MODE_AUTO)),
            "active_protection_mode": self.policy.protection_mode,
            "mobile_strict_mute": self.policy.mobile_strict_mute,
            "foreground_auto_vip": self.policy.foreground_auto_vip,
            "focus_exes": sorted(self.policy.focus_exes),
            "network_info": self.conn_detector.info(),
            "ping_shield": self.ping_shield.snapshot(),
            "bandwidth_history_kbps": bw_hist_snapshot,
            "total_down_bps": total_down_bps,
            "total_up_bps": total_up_bps,
            "sni_inspector": self.sni_inspector.snapshot(),
            "rate_kbps": int(self.store.get("throttle_rate_kbps", 10)),
            "totals": totals,
            "usage_breakdown": {
                "vip_bytes": vip_bytes,
                "system_bytes": system_bytes,
                "capped_bytes": capped_bytes,
                "other_bytes": other_bytes,
            },
            "capped_app_count": capped_app_count,
            "quota": quota_st,
            "counts": counts,
            "mute_warning": self.policy.is_mute_warning_active(),
            "self_stats": self_stats,
            "port_map_size": self.monitor.port_map_size(),
            "rst_sent_count": self.engine.rst_sent_count,
            "telemetry_blocked_count": self.engine.telemetry_blocked_count,
            "ping_saves_count": self.ping_shield.brake_count,
            "rwnd_clamped_count": self.engine.rwnd_clamped_count,
            "mapped_blacklist_ips": self.domain_table.mapped_ip_count(),
            "event_counts": self.event_log.counts(),
            "apps": apps,
        }
