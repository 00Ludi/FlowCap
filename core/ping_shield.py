"""
FlowCap — Dinamik Oransal Sweet-Spot Ping Kalkanı (core/ping_shield.py)
=======================================================================
Bu modül, sınırsız internet (ev Wi-Fi / Ethernet) bağlantılarında tampon
şişmesini (Bufferbloat) önleyerek pingi taban seviyesinde sabit tutar ve
arka plandaki `Yığın (Bulk)` indirmelerini öldürmeden hattın "tatlı noktasına"
(örn. 50 Mbps hatta ~40–45 Mbps) oturtur (PROJECT_SPEC §4C).

Mühendislik Kuralları ve 4 Temel Şart:
1. **Fren Bekleme Süresi (Cooldown >= 1.2 sn):**
   Bir oransal kırpma (`× 0.85` / `× 0.75` / `× 0.60`) uygulandıktan sonra
   modem kuyruğunun boşalmasını beklemek için en az `1.2 sn` yeni kırpma
   yapılmaz; art arda çarpan yığılması önlenir.
2. **Sınırsızdan İlk Frene Geçiş:**
   Aktif limit yokken (`None`) ilk kez tıkanıklık algılandığında, `classifier`
   üzerinden **son 1 saniyelik gerçek toplam `AUTO` Yığın trafiği** ölçülür ve
   kırpma bunun üzerinden hesaplanır (Yığın trafik yoksa sahte fren yapılmaz).
3. **Tatlı Nokta (`safe_ceiling`) Yumuşatma & Sıfırlama:**
   - Mevcut limit `safe_ceiling` değerinin `%90`'ına ulaştığında ping testeresini
     önlemek için artış temposu `2 sn / +%5` yerine **`5 sn / +%2`** olur.
   - Aktif ağ arayüzü değiştiğinde (`reset_for_network_change`) veya 15 dakika
     boyunca Yığın trafik olmadığında `safe_ceiling` (ve arayüz değişiminde
     Taban RTT geçmişi) sıfırlanır.
4. **Ortak Yığın Kovası (Shared Bulk Bucket):**
   Hesaplanan dinamik hız limiti her uygulamaya ayrı ayrı değil, tüm `AUTO`
   Yığın uygulamalarının toplamına uygulanan ortak kovaya (`PolicyEngine.set_bulk_limits`)
   aktarılır. Manuel `VIP` ve otomatik `Oyun/Toplantı` uygulamaları her zaman
   muaf ve 0 ms önceliklidir.

ICMP + TCP RTT Yedeği:
- Önce hafif `icmp_ping("1.1.1.1")` kullanılır.
- Kampüs/kurumsal ağlarda ICMP engelliyse art arda 3 yanıtsızlıkta otomatik
  `tcp_ping("1.1.1.1", 443)` el sıkışma ölçümüne geçilir; her 60 saniyede bir
  ICMP yeniden yoklanır.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import logging
import statistics
import threading
import time
from typing import Any, Callable

from config import (
    ConfigStore,
    PING_SHIELD_PRESETS,
    SENSITIVITY_BALANCED,
    SENSITIVITY_STRICT,
    STATE_AUTO,
    STATE_MUTE,
)
from core.classifier import CLASS_BULK, CLASS_REALTIME, TrafficClassifier
from core.event_log import CAT_PING, EventLog
from core.throttler import PolicyEngine
from core.winsys import get_foreground_exe_name, icmp_ping, tcp_ping, udp_dns_ping

# Çoklu yansıtıcı (Multi-Reflector) varsayılan sunucu havuzu
DEFAULT_REFLECTORS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")

logger = logging.getLogger("flowcap.ping_shield")


def _fmt_bps(bps: float | None) -> str:
    """Bayt/saniye hızını okunaklı MB/s veya KB/s metnine çevirir."""
    if bps is None:
        return "Unlimited"
    if bps >= 1024 * 1024:
        return f"{bps / (1024 * 1024):.2f} MB/s"
    return f"{bps / 1024:.0f} KB/s"


@dataclass
class _DirectionControlState:
    """İndirme veya yükleme ortak Yığın kovasının Oransal Sweet-Spot durumu."""

    name: str  # "down" veya "up"
    limit_bps: float | None = None
    safe_ceiling_bps: float | None = None
    last_brake_time: float = -1e9
    calm_since: float | None = None
    last_increase_time: float = -1e9
    last_bulk_active_time: float = 0.0

    def reset_all(self, now: float) -> None:
        self.limit_bps = None
        self.safe_ceiling_bps = None
        self.last_brake_time = -1e9
        self.calm_since = None
        self.last_increase_time = -1e9
        self.last_bulk_active_time = now


@dataclass
class _PendingAttribution:
    """Frenleme sonrası 2 sn bekleyip stabilize pingi günlüğe yazma kaydı."""

    due_at: float
    exe: str
    direction_tr: str
    pre_brake_bps: float
    new_limit_bps: float
    spike_rtt_ms: float


class PingShield:
    """
    Oransal Sweet-Spot Ping Kalkanı ve Nedensel Suçlu Tespiti motoru.

    Yalnızca Sınırsız İnternet (`ping_shield`) modunda çalışır; Mobil Kota
    modunda ve Gerçek Uyku modunda tamamen durdurulur (`stop()`).
    """

    def __init__(
        self,
        policy: PolicyEngine,
        classifier: TrafficClassifier,
        event_log: EventLog | None = None,
        config: ConfigStore | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        icmp_probe: Callable[[str, int], float | None] = icmp_ping,
        udp_probe: Callable[[str, int, int], float | None] = udp_dns_ping,
        tcp_probe: Callable[[str, int, int], float | None] = tcp_ping,
        foreground_provider: Callable[[], str | None] = get_foreground_exe_name,
        focus_provider: Callable[[], frozenset[str]] | None = None,
    ) -> None:
        self._policy = policy
        self._classifier = classifier
        self._event_log = event_log
        self._clock = clock
        self._icmp_probe = icmp_probe
        self._udp_probe = udp_probe
        self._tcp_probe = tcp_probe
        self._foreground_provider = foreground_provider
        self._focus_provider = focus_provider
        self._cached_fg_exes: frozenset[str] = frozenset()
        self._last_fg_check: float = -1e9
        self._active_fg_exempt_exes: frozenset[str] = frozenset()

        self._lock = threading.RLock()

        # Yapılandırma parametreleri (varsayılanlar config.py ile birebir aynı)
        self._target: str = "1.1.1.1"
        self._reflectors: tuple[str, ...] = DEFAULT_REFLECTORS
        self._reflector_idx: int = 0
        self._reflector_rtts: dict[str, tuple[float, float]] = {}
        self._reflector_baselines: dict[str, float] = {}
        self._net_gen: int = 0
        self._run_gen: int = 0
        self._offline_backoff_until: float = 0.0
        self._tcp_port: int = 443
        self._interval_s: float = 0.4
        self._idle_interval_s: float = 1.0
        self._sensitivity: str = SENSITIVITY_BALANCED
        self._applied_sensitivity: str | None = None
        self._config_initialized: bool = False
        self._threshold_ms: float = 15.0
        self._medium_threshold_ms: float = 35.0
        self._severe_threshold_ms: float = 75.0
        self._calm_ms: float = 5.0
        self._mild_factor: float = 0.85
        self._medium_factor: float = 0.75
        self._severe_factor: float = 0.60
        self._brake_cooldown_s: float = 1.2
        self._ai_step_bps: float = 64.0 * 1024.0
        self._ai_percent: float = 0.05
        self._calm_seconds: float = 2.0
        self._ceiling_near_ratio: float = 0.85
        self._ceiling_slow_percent: float = 0.02
        self._ceiling_slow_seconds: float = 5.0
        self._ceiling_reset_idle_s: float = 900.0  # 15 dk
        self._floor_bps: float = 100.0 * 1024.0    # 100 KB/s

        # RTT ölçüm geçmişi (~60 saniye, sabit boyutlu deque)
        self._rtt_history: deque[tuple[float, float]] = deque(maxlen=200)
        self._latest_rtt_ms: float | None = None
        self._cached_baseline_ms: float | None = None
        self._loss_count: int = 0
        self._brake_count: int = 0
        self._probe_method: str = "icmp"  # "icmp" -> "udp" (DNS:53) -> "tcp" (son çare)
        self._consec_icmp_fails: int = 0
        self._consec_udp_fails: int = 0
        self._consec_tcp_fails: int = 0
        self._last_icmp_retry: float = 0.0
        self._last_udp_retry: float = 0.0
        self._last_bulk_seen: bool = False

        # İndirme ve yükleme için ayrı ama tüm AUTO Yığınlara ortak kontrol durumları
        now = self._clock()
        self._down_ctrl = _DirectionControlState(name="down", last_bulk_active_time=now)
        self._up_ctrl = _DirectionControlState(name="up", last_bulk_active_time=now)

        # Nedensel suçlu tespiti için 2 saniyelik gecikmeli onay kaydı
        self._pending_attr: _PendingAttribution | None = None
        self._baseline_logged: bool = False
        self._logged_baseline_ms: float | None = None
        # Salt-izleme modu (Mobile Cap'te yalnızca UI açıkken 1.5 sn'de bir hafif ölçüm)
        self._monitor_only: bool = False
        self._interval_override_s: float | None = None

        # Arka plan ölçüm thread'i
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        if config is not None:
            self._apply_config(config.snapshot())
            config.subscribe(self._apply_config)

    def _apply_config(self, snap: dict[str, Any]) -> None:
        ps = snap.get("ping_shield", {})
        with self._lock:
            old_target = self._target
            old_reflectors = self._reflectors
            new_target = str(ps.get("target", "1.1.1.1")).strip() or "1.1.1.1"
            raw_refs = ps.get("reflectors")
            if isinstance(raw_refs, list) and raw_refs:
                ordered: list[str] = []
                # Yalnızca target ayrıca değiştirildiyse başa ekle; reflectors açıkça
                # düzenlendiyse kullanıcının çıkardığı eski target'ı zorla geri sokma!
                if (not self._config_initialized or new_target != old_target) and new_target:
                    ordered.append(new_target)
                for r in raw_refs:
                    rs = str(r).strip()
                    if rs and rs not in ordered:
                        ordered.append(rs)
                new_reflectors = tuple(ordered) if ordered else DEFAULT_REFLECTORS
            else:
                new_reflectors = (new_target,) + tuple(r for r in DEFAULT_REFLECTORS if r != new_target)
            self._target = new_target if new_target in new_reflectors else new_reflectors[0]
            self._reflectors = new_reflectors
            # Yansıtıcı listesi çalışma anında değiştiyse eski sunucuların taban/geçmişini temizle
            if self._config_initialized and new_reflectors != old_reflectors:
                self._net_gen += 1
                self._rtt_history.clear()
                self._reflector_rtts.clear()
                self._reflector_baselines.clear()
                self._cached_baseline_ms = None
                self._baseline_logged = False
                self._logged_baseline_ms = None
            self._config_initialized = True

            self._tcp_port = int(ps.get("tcp_fallback_port", 443))
            self._interval_s = max(0.2, float(ps.get("interval_ms", 400)) / 1000.0)
            self._idle_interval_s = max(self._interval_s, float(ps.get("idle_interval_ms", 1000)) / 1000.0)

            sens = str(ps.get("sensitivity", "")).strip().lower()
            if sens not in PING_SHIELD_PRESETS:
                sens = SENSITIVITY_STRICT
            preset = PING_SHIELD_PRESETS[sens]
            # Yalnızca sensitivity profili yeni değiştiyse ve eski profilin threshold_ms'i
            # aynen duruyorsa profil değerlerini uygula; aksi halde kullanıcının config.json
            # içindeki özel threshold_ms / factor düzenlemelerine saygı duy!
            old_preset = PING_SHIELD_PRESETS.get(self._applied_sensitivity or "")
            use_preset_defaults = (
                self._applied_sensitivity is not None
                and sens != self._applied_sensitivity
                and old_preset is not None
                and float(ps.get("threshold_ms", old_preset["threshold_ms"])) == float(old_preset["threshold_ms"])
            )
            self._sensitivity = sens
            self._applied_sensitivity = sens
            if use_preset_defaults:
                self._threshold_ms = float(preset["threshold_ms"])
                self._medium_threshold_ms = float(preset["medium_threshold_ms"])
                self._severe_threshold_ms = float(preset["severe_threshold_ms"])
                self._calm_ms = float(preset["calm_ms"])
                self._mild_factor = float(preset["mild_factor"])
                self._medium_factor = float(preset["medium_factor"])
                self._severe_factor = float(preset["severe_factor"])
            else:
                self._threshold_ms = float(ps.get("threshold_ms", preset["threshold_ms"]))
                self._medium_threshold_ms = float(ps.get("medium_threshold_ms", preset["medium_threshold_ms"]))
                self._severe_threshold_ms = float(ps.get("severe_threshold_ms", preset["severe_threshold_ms"]))
                self._calm_ms = float(ps.get("calm_ms", preset["calm_ms"]))
                self._mild_factor = float(ps.get("mild_factor", preset["mild_factor"]))
                self._medium_factor = float(ps.get("medium_factor", preset["medium_factor"]))
                self._severe_factor = float(ps.get("severe_factor", preset["severe_factor"]))
            self._brake_cooldown_s = float(ps.get("brake_cooldown_s", 1.2))
            self._ai_step_bps = float(ps.get("ai_step_kbps", 64)) * 1024.0
            self._ai_percent = float(ps.get("ai_percent", 0.05))
            self._calm_seconds = float(ps.get("calm_seconds", 2.0))
            self._ceiling_near_ratio = float(ps.get("ceiling_near_ratio", 0.85))
            self._ceiling_slow_percent = float(ps.get("ceiling_slow_percent", 0.02))
            self._ceiling_slow_seconds = float(ps.get("ceiling_slow_seconds", 5.0))
            self._ceiling_reset_idle_s = float(ps.get("ceiling_reset_idle_s", 900.0))
            self._floor_bps = float(ps.get("floor_kbps", 100)) * 1024.0

    # ------------------------------------------------------------------
    # Yaşam Döngüsü (Start / Stop / Ağ Değişimi Sıfırlaması)
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def brake_count(self) -> int:
        """Oturum boyunca Ping Kalkanı tarafından uygulanan toplam AIMD fren müdahalesi sayısı."""
        return self._brake_count

    @property
    def estimated_rtt_ms(self) -> float | None:
        """TCP RWND şekillendirici için kilitsiz tahmini taban/anlık RTT (ms)."""
        base = self._cached_baseline_ms
        return base if base is not None else self._latest_rtt_ms

    def reset_counters(self) -> None:
        """Oturum sıfırlamada Ping Kalkanı müdahale sayacını temizler."""
        with self._lock:
            self._brake_count = 0

    def start(
        self,
        *,
        monitor_only: bool = False,
        interval_override_s: float | None = None,
    ) -> None:
        """
        Ping Kalkanı arka plan ölçüm thread'ini başlatır veya modunu günceller.
        `monitor_only=True` iken (Mobile Cap'te UI açıkken) yalnızca RTT/Jitter
        ölçer, AIMD Yığın freni uygulamaz ve düşük frekansla (`1.5 sn`) çalışır.
        """
        with self._lock:
            self._monitor_only = bool(monitor_only)
            self._interval_override_s = (
                max(0.2, float(interval_override_s)) if interval_override_s is not None else None
            )
            if self._monitor_only:
                self._down_ctrl.limit_bps = None
                self._up_ctrl.limit_bps = None
                self._pending_attr = None
                self._active_fg_exempt_exes = frozenset()

        if self._monitor_only:
            self._policy.set_bulk_foreground_exempt(None)
            self._policy.set_bulk_limits(None, None)

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            # Uyku/duraklatma dönüşünde eski yansıtıcı ölçümleri yeni başlangıcı körletmesin
            self._reflector_rtts.clear()
            self._run_gen += 1
            run_gen = self._run_gen
            stop_ev = threading.Event()
            self._stop_event = stop_ev
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(stop_ev, run_gen),
                name="FlowCap-PingShield",
                daemon=True,
            )
            self._thread.start()
        eff_ms = (self._interval_override_s or self._interval_s) * 1000.0
        logger.info(
            "PingShield başlatıldı (hedef=%s, aralık=%.0fms, monitor_only=%s).",
            self._target,
            eff_ms,
            self._monitor_only,
        )

    def stop(self, timeout: float = 2.0) -> None:
        """
        Ping Kalkanını durdurur ve ortak Yığın limitini serbest bırakır.
        Yavaş bir probe timeout'u devam etse bile `_run_gen` artışı sayesinde
        duran kalkan üstüne sonradan fren yazılması %100 imkânsızdır.
        """
        with self._lock:
            thread = self._thread
            was_running = thread is not None and thread.is_alive()
            self._run_gen += 1
            self._stop_event.set()
            self._thread = None
        if was_running and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        with self._lock:
            had_state = (
                self._down_ctrl.limit_bps is not None
                or self._up_ctrl.limit_bps is not None
                or self._pending_attr is not None
                or bool(self._active_fg_exempt_exes)
            )
            self._down_ctrl.limit_bps = None
            self._up_ctrl.limit_bps = None
            self._pending_attr = None
            self._active_fg_exempt_exes = frozenset()
        if was_running or had_state:
            self._policy.set_bulk_foreground_exempt(None)
            self._policy.set_bulk_limits(None, None)
        if was_running:
            logger.info("PingShield durduruldu.")

    def reset_for_network_change(self, reason: str = "ağ değişikliği") -> None:
        """
        Şart #3 + Taban Ping Koruması: Aktif ağ arayüzü değiştiğinde hem
        öğrenilen `safe_ceiling` hem de eski ağa ait Taban RTT geçmişini
        sıfırlar (eski hızlı fiberin 12 ms tabanı yeni kafedeki 45 ms Wi-Fi'ı
        sürekli tıkalı sanmasın diye).
        """
        now = self._clock()
        with self._lock:
            self._net_gen += 1
            self._rtt_history.clear()
            self._reflector_rtts.clear()
            self._reflector_baselines.clear()
            self._reflector_idx = 0
            self._latest_rtt_ms = None
            self._cached_baseline_ms = None
            self._loss_count = 0
            self._down_ctrl.reset_all(now)
            self._up_ctrl.reset_all(now)
            self._pending_attr = None
            self._baseline_logged = False
            self._logged_baseline_ms = None
            self._probe_method = "icmp"
            self._consec_icmp_fails = 0
            self._consec_udp_fails = 0
            self._consec_tcp_fails = 0
            self._last_icmp_retry = 0.0
            self._last_udp_retry = 0.0
            self._offline_backoff_until = 0.0
            self._last_bulk_seen = False
            self._active_fg_exempt_exes = frozenset()
        self._policy.set_bulk_foreground_exempt(None)
        self._policy.set_bulk_limits(None, None)
        logger.info("PingShield yeni ağ için sıfırlandı (%s).", reason)

    def _clear_history_for_protocol_switch_locked(self) -> None:
        """Protokol geçişinde (ICMP <-> UDP <-> TCP) eski taban RTT uyumsuzluğunu temizler."""
        self._rtt_history.clear()
        self._reflector_rtts.clear()
        self._reflector_baselines.clear()
        self._cached_baseline_ms = None
        self._baseline_logged = False
        self._logged_baseline_ms = None

    # ------------------------------------------------------------------
    # Çoklu Yansıtıcı RTT Ölçümü (ICMP -> Durumsuz UDP:53 -> TCP Son Çare)
    # ------------------------------------------------------------------
    def _next_reflector(self) -> str:
        """Yansıtıcı sunucuları (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) sırayla döndürür."""
        refs = self._reflectors or DEFAULT_REFLECTORS
        host = refs[self._reflector_idx % len(refs)]
        self._reflector_idx = (self._reflector_idx + 1) % len(refs)
        return host

    def _effective_probe_interval_s(self) -> float:
        """
        Uyarlanabilir ölçüm sıklığı (firewall dostu):
        - `Standby` (Yığın trafik yokken): `1.0 sn` (3 sunucuya bölününce IP başı 3 sn'de 1 paket)
        - Aktif Yığın trafik varken: `0.4 sn` (IP başı ~1.2 sn'de 1 paket)
        - TCP son çare modundayken: en az `1.0 sn` (SYN tarpitini tamamen önler!)
        """
        with self._lock:
            if self._interval_override_s is not None:
                return self._interval_override_s
            base = self._interval_s if (self._last_bulk_seen or self._down_ctrl.limit_bps is not None or self._up_ctrl.limit_bps is not None) else self._idle_interval_s
            if self._probe_method == "tcp":
                return max(1.0, base)
            return base

    def _probe_reflector_once(self) -> tuple[str, float | None, int]:
        """
        Tek bir yansıtıcı sunucudan RTT ölçer (ağ değişimi nesli `gen` ile korumalı):
        1. `ICMP Echo` (en saf Layer 3 ölçüm),
        2. ICMP 3 kez engellenirse **`UDP:53` DNS RTT** (durumsuz UDP),
        3. Hem ICMP hem UDP:53 engelliyse son çare çoklu-hedef `TCP:443`.
        """
        now = self._clock()
        with self._lock:
            gen = self._net_gen
            host = self._next_reflector()
            tcp_port = self._tcp_port
            method = self._probe_method
            # Tıkanıklık/fren anında üst protokole dönüş denemesi yapma (taban zehirlenmesini önler)
            is_calm = (
                not self._last_bulk_seen
                and self._down_ctrl.limit_bps is None
                and self._up_ctrl.limit_bps is None
            )
            should_try_icmp = is_calm and method != "icmp" and (now - self._last_icmp_retry) >= 60.0
            should_try_udp = (
                is_calm
                and (not should_try_icmp)
                and method == "tcp"
                and (now - self._last_udp_retry) >= 60.0
            )
            if should_try_icmp:
                self._last_icmp_retry = now
            elif should_try_udp:
                self._last_udp_retry = now

        # 60 sn'de bir üst protokole dönüş (tek turda en fazla 1 ekstra deneme -> 2.5s bloklama yok!)
        if should_try_icmp:
            test_icmp = self._icmp_probe(host, 800)
            if test_icmp is not None:
                with self._lock:
                    if gen == self._net_gen:
                        self._probe_method = "icmp"
                        self._consec_icmp_fails = 0
                        self._consec_udp_fails = 0
                        self._clear_history_for_protocol_switch_locked()
                logger.info("PingShield ICMP ölçümüne geri döndü (%s: %.1f ms).", host, test_icmp)
                return host, test_icmp, gen

        if should_try_udp:
            test_udp = self._udp_probe(host, 53, 800)
            if test_udp is not None:
                with self._lock:
                    if gen == self._net_gen:
                        self._probe_method = "udp"
                        self._consec_udp_fails = 0
                        self._clear_history_for_protocol_switch_locked()
                logger.info("PingShield durumsuz UDP:53 ölçümüne yükseltildi (%s: %.1f ms).", host, test_udp)
                return host, test_udp, gen

        # 1. Öncelik: ICMP Echo
        if method == "icmp":
            rtt = self._icmp_probe(host, 850)
            if rtt is not None:
                with self._lock:
                    if gen == self._net_gen:
                        self._consec_icmp_fails = 0
                return host, rtt, gen

            with self._lock:
                if gen != self._net_gen:
                    return host, None, gen
                self._consec_icmp_fails += 1
                try_fallback = self._consec_icmp_fails >= 3 and now >= self._offline_backoff_until

            if try_fallback:
                udp_rtt = self._udp_probe(host, 53, 850)
                if udp_rtt is not None:
                    with self._lock:
                        if gen == self._net_gen:
                            self._probe_method = "udp"
                            self._consec_udp_fails = 0
                            self._last_icmp_retry = now
                            self._clear_history_for_protocol_switch_locked()
                    logger.info("ICMP engelli; durumsuz UDP:53 yedeğine geçildi (%s: %.1f ms).", host, udp_rtt)
                    return host, udp_rtt, gen

                tcp_rtt = self._tcp_probe(host, tcp_port, 900)
                if tcp_rtt is not None:
                    with self._lock:
                        if gen == self._net_gen:
                            self._probe_method = "tcp"
                            self._last_icmp_retry = now
                            self._last_udp_retry = now
                            self._clear_history_for_protocol_switch_locked()
                    logger.info("ICMP/UDP engelli; TCP:%d yedeğine geçildi (%s: %.1f ms).", tcp_port, host, tcp_rtt)
                    return host, tcp_rtt, gen

                # İnternet tamamen kopuksa her turda 2.6 sn bloklamak yerine 10 sn geri çekil
                with self._lock:
                    if gen == self._net_gen:
                        self._offline_backoff_until = now + 10.0
            return host, None, gen

        # 2. Öncelik: Durumsuz UDP:53 DNS RTT
        if method == "udp":
            rtt = self._udp_probe(host, 53, 850)
            if rtt is not None:
                with self._lock:
                    if gen == self._net_gen:
                        self._consec_udp_fails = 0
                return host, rtt, gen

            with self._lock:
                if gen != self._net_gen:
                    return host, None, gen
                self._consec_udp_fails += 1
                try_tcp = self._consec_udp_fails >= 3 and now >= self._offline_backoff_until

            if try_tcp:
                tcp_rtt = self._tcp_probe(host, tcp_port, 900)
                if tcp_rtt is not None:
                    with self._lock:
                        if gen == self._net_gen:
                            self._probe_method = "tcp"
                            self._last_udp_retry = now
                            self._clear_history_for_protocol_switch_locked()
                    logger.info("UDP:53 engelli; TCP:%d yedeğine geçildi (%s: %.1f ms).", tcp_port, host, tcp_rtt)
                    return host, tcp_rtt, gen
                with self._lock:
                    if gen == self._net_gen:
                        self._offline_backoff_until = now + 10.0
            return host, None, gen

        # 3. Öncelik (son çare): Çoklu-hedef TCP:443 (çevrimdışı geri çekilme korumalı)
        with self._lock:
            if now < self._offline_backoff_until:
                return host, None, gen
        tcp_rtt = self._tcp_probe(host, tcp_port, 900)
        with self._lock:
            if gen == self._net_gen:
                if tcp_rtt is not None:
                    self._consec_tcp_fails = 0
                else:
                    self._consec_tcp_fails += 1
                    if self._consec_tcp_fails >= 3:
                        self._offline_backoff_until = now + 10.0
        return host, tcp_rtt, gen

    def _probe_once(self) -> float | None:
        """Geriye dönük uyumluluk: tek bir RTT ölçümü yapar ve sadece ms değerini döndürür."""
        _host, rtt, _gen = self._probe_reflector_once()
        return rtt

    def _run_loop(self, stop_ev: threading.Event, run_gen: int) -> None:
        while not stop_ev.is_set():
            tick_start = self._clock()
            try:
                host, rtt, gen = self._probe_reflector_once()
                if stop_ev.is_set():
                    break
                self.process_rtt_sample(
                    rtt,
                    reflector=host,
                    expected_gen=gen,
                    expected_run_gen=run_gen,
                )
            except Exception as exc:
                logger.warning("PingShield döngü hatası: %s", exc)

            elapsed = self._clock() - tick_start
            eff_interval = self._effective_probe_interval_s()
            wait_s = max(0.05, eff_interval - elapsed)
            # Bekleme (Standby 1.0s) modunda ani >= 10 Mbps yığın patlaması başlarsa
            # 1.0s'nin tamamını uyumadan ~250 ms içinde uyanıp hemen RTT yoklaması yap!
            if (
                not self._monitor_only
                and self._interval_override_s is None
                and wait_s > 0.35
                and hasattr(self._classifier, "fast_track_burst_exes")
            ):
                deadline = self._clock() + wait_s
                while not stop_ev.is_set():
                    rem = deadline - self._clock()
                    if rem <= 0.0:
                        break
                    if stop_ev.wait(timeout=min(0.25, rem)):
                        break
                    try:
                        if self._classifier.fast_track_burst_exes():
                            with self._lock:
                                self._last_bulk_seen = True
                            break
                    except Exception:
                        pass
            else:
                stop_ev.wait(timeout=wait_s)

    # ------------------------------------------------------------------
    # Çekirdek Oransal Sweet-Spot Kontrol Adımı (Birim Testlere Açık)
    # ------------------------------------------------------------------
    def _refresh_foreground_exemption(self, now: float) -> frozenset[str]:
        """
        Ön Plan Önceliği Kuralı:
        - Eğer şu an aktif bir `Game/Call` (`CLASS_REALTIME`) uygulaması YOKSA,
          kullanıcının bizzat baktığı ön plan süreç ailesi (ör. YouTube izlenen
          `zen.exe` veya `antigravity.exe` + `language_server.exe`) Yığın
          freninden muaf tutulur.
        - Aktif bir `Game/Call` (oyun / sesli-görüntülü toplantı) VARSA, oyun
          pingini korumak için ön plandaki indirme de dahil tüm `AUTO + Bulk`
          trafiği ortak kovaya girer.
        """
        if self._focus_provider is not None:
            try:
                self._cached_fg_exes = frozenset(self._focus_provider())
            except Exception:
                self._cached_fg_exes = frozenset()
        elif (now - self._last_fg_check) >= 1.0:
            self._last_fg_check = now
            try:
                raw_fg = self._foreground_provider()
                clean = raw_fg.strip().lower() if raw_fg else None
                self._cached_fg_exes = frozenset({clean}) if clean else frozenset()
            except Exception:
                self._cached_fg_exes = frozenset()

        # Susturulmuş (MUTE) uygulamalar aktif oyun/toplantı sayılarak ön plan muafiyetini bozmasın;
        # kilitsiz has_realtime_active() ile 512 sözlük kopyalamadan O(N) kontrol yap!
        has_realtime = self._classifier.has_realtime_active(
            predicate=lambda exe: self._policy.effective_state(exe) != STATE_MUTE
        )
        exempt = frozenset() if (has_realtime or not self._policy.foreground_auto_vip) else self._cached_fg_exes
        if exempt != self._active_fg_exempt_exes:
            self._active_fg_exempt_exes = exempt
            self._policy.set_bulk_foreground_exempt(exempt)
        return exempt

    def _is_auto_bulk_eligible(self, exe: str) -> bool:
        """
        Yalnızca `AUTO` durumundaki, ön plan muafiyeti olmayan arka plan `Yığın`
        uygulamaları Ping Kalkanı'na girer. Manuel `VIP` uygulamalar daima muaftır.
        """
        if exe in self._active_fg_exempt_exes:
            return False
        return (
            self._policy.effective_state(exe) == STATE_AUTO
            and self._classifier.get_class(exe) == CLASS_BULK
        )

    def _compute_stats_locked(self, now: float) -> tuple[float | None, float | None, float, float]:
        """
        Son 60 saniyelik geçerli RTT örneklerinden:
        `(taban_rtt_ms, son_3_medyan_ms, ortalama_jitter_ms, medyan_sakin_jitter_ms)` hesaplar.
        """
        cutoff = now - 60.0
        while self._rtt_history and self._rtt_history[0][0] < cutoff:
            self._rtt_history.popleft()

        if not self._rtt_history:
            self._cached_baseline_ms = None
            return None, None, 0.0, 0.0

        values = [val for _, val in self._rtt_history]
        # Wi-Fi'da tek bir şanslı düşük paket (ör. 27 ms) tüm 60 sn boyunca tabanı
        # gerçek sakin ortalamanın 7-9 ms altına çekmesin diye >=8 örnekte 15. yüzdelik kullanılır.
        if len(values) >= 8:
            sorted_vals = sorted(values)
            p15_idx = max(1, int(len(sorted_vals) * 0.15))
            baseline = sorted_vals[p15_idx]
        else:
            baseline = min(values)
        self._cached_baseline_ms = baseline
        recent_slice = values[-3:]
        median_rtt = float(statistics.median(recent_slice))

        tail = values[-20:]
        if len(tail) >= 2:
            diffs = [abs(tail[i] - tail[i - 1]) for i in range(1, len(tail))]
            jitter = sum(diffs) / len(diffs)
            calm_jitter = float(statistics.median(diffs))
        else:
            jitter = 0.0
            calm_jitter = 0.0

        return baseline, median_rtt, jitter, calm_jitter

    def _proportional_factor(self, excess_ms: float) -> float:
        """Ping artış şiddetine göre oransal kırpma çarpanını döndürür."""
        if excess_ms >= self._severe_threshold_ms:
            return self._severe_factor
        if excess_ms >= self._medium_threshold_ms:
            return self._medium_factor
        return self._mild_factor

    def _check_idle_expiry_locked(self, ctrl: _DirectionControlState, now: float, measured_bps: float) -> None:
        """
        Yığın trafik etkinliğini izler; 10 sn boşta kalınca aktif freni serbest
        bırakır, 15 dk (900 sn) boşta kalınca `safe_ceiling` hafızasını sıfırlar.
        (RTT penceresinde <3 örnek olsa bile daima çalışır.)
        """
        if measured_bps >= self._floor_bps * 0.5:
            ctrl.last_bulk_active_time = now
            return
        idle_for = now - ctrl.last_bulk_active_time
        if ctrl.safe_ceiling_bps is not None and idle_for >= self._ceiling_reset_idle_s:
            ctrl.safe_ceiling_bps = None
        if ctrl.limit_bps is not None and idle_for >= 10.0:
            ctrl.limit_bps = None
            ctrl.calm_since = None

    def _update_direction_locked(
        self,
        ctrl: _DirectionControlState,
        *,
        now: float,
        measured_bps: float,
        excess_ms: float,
        effective_threshold_ms: float,
    ) -> tuple[bool, float, float | None]:
        """
        Tek bir yön (`down` veya `up`) için Oransal Sweet-Spot kuralını işletir.
        Dönüş: `(yeni_fren_uygulandı_mı, ölçüm_bps, yeni_limit_bps)`.
        """
        braked_now = False

        # --- Aktif Yığın izleme & 15 dk safe_ceiling sıfırlama (Şart #3) ---
        self._check_idle_expiry_locked(ctrl, now, measured_bps)

        # --- DURUM 1: Tıkanıklık (Ping >= Taban + Etkin Eşik) ---
        if excess_ms >= effective_threshold_ms:
            ctrl.calm_since = None

            # Şart #1: Modem kuyruğunun boşalması için >= 1.2 sn bekleme süresi
            if (now - ctrl.last_brake_time) < self._brake_cooldown_s:
                return False, measured_bps, ctrl.limit_bps

            # Yığın trafik bu yönde yoksa sahte fren yapma
            if measured_bps < self._floor_bps:
                return False, measured_bps, ctrl.limit_bps

            factor = self._proportional_factor(excess_ms)

            if ctrl.limit_bps is None:
                # Şart #2: Sınırsızdan ilk frene geçiş -> son 1 sn gerçek Yığın hızı baz alınır
                candidate = max(self._floor_bps, measured_bps * factor)
                # Daha önce öğrenilmiş daha düşük güvenli tavan varsa doğrudan oraya otur
                if ctrl.safe_ceiling_bps is not None and ctrl.safe_ceiling_bps < candidate:
                    candidate = max(self._floor_bps, ctrl.safe_ceiling_bps)
                ctrl.limit_bps = candidate
                # İlk frende güvenli tavanı kaydet
                if ctrl.safe_ceiling_bps is None or candidate < ctrl.safe_ceiling_bps:
                    ctrl.safe_ceiling_bps = candidate
            else:
                # Gerçek dünya düzeltmesi: ölçülen hız mevcut limitten düşükse
                # yeni limit asla ölçülen hızın üstüne çıkmasın (min(limit, measured) * factor).
                # ÖNEMLİ: `safe_ceiling_bps` yeni küçük `limit_bps`'ye çekilmez, tıkanıklığa
                # yol açan üst sınır (`base_rate`) tavan olarak korunur ki limit %90 altına
                # indiğinde `2 sn / +%5` hızlı toparlanma yolu gerçekten çalışsın!
                base_rate = min(ctrl.limit_bps, measured_bps)
                ctrl.limit_bps = max(self._floor_bps, base_rate * factor)
                if ctrl.safe_ceiling_bps is None:
                    ctrl.safe_ceiling_bps = base_rate
                elif base_rate < ctrl.safe_ceiling_bps:
                    ctrl.safe_ceiling_bps = max(ctrl.limit_bps, base_rate)

            ctrl.last_brake_time = now
            braked_now = True
            return braked_now, measured_bps, ctrl.limit_bps

        # --- DURUM 2: Sakin Bant (Ping <= Taban + calm_ms) ---
        if excess_ms <= self._calm_ms:
            if ctrl.limit_bps is None:
                return False, measured_bps, None

            # Yalnızca Yığın trafik gerçekten mevcut limite dayanıyorsa limiti artır
            # (boşta beklerken limitin veya safe_ceiling'in şişmesini engeller)
            if measured_bps < (0.65 * ctrl.limit_bps):
                ctrl.calm_since = None
                return False, measured_bps, ctrl.limit_bps

            if ctrl.calm_since is None:
                ctrl.calm_since = now

            # Şart #3: limit >= %90 safe_ceiling ise ping testeresini önlemek için
            # artış temposunu düşür (5 saniyede +%2); altındayken 2 saniyede +%5.
            near_ceiling = (
                ctrl.safe_ceiling_bps is not None
                and ctrl.limit_bps >= (ctrl.safe_ceiling_bps * self._ceiling_near_ratio)
            )
            needed_wait = self._ceiling_slow_seconds if near_ceiling else self._calm_seconds
            ref_time = max(ctrl.calm_since, ctrl.last_increase_time)

            if (now - ref_time) >= needed_wait:
                if near_ceiling:
                    step = max(self._ai_step_bps * 0.5, ctrl.limit_bps * self._ceiling_slow_percent)
                else:
                    step = max(self._ai_step_bps, ctrl.limit_bps * self._ai_percent)
                ctrl.limit_bps += step
                ctrl.last_increase_time = now

                # Eğer yeni yüksek limitte trafik fiilen kullanılıyor ve ping sakinse
                # güvenli tavanı yukarı güncelle
                if (
                    ctrl.safe_ceiling_bps is not None
                    and measured_bps >= (0.85 * ctrl.safe_ceiling_bps)
                    and ctrl.limit_bps > ctrl.safe_ceiling_bps
                ):
                    ctrl.safe_ceiling_bps = ctrl.limit_bps

            return False, measured_bps, ctrl.limit_bps

        # --- DURUM 3: Ara Bant (calm_ms < excess < threshold_ms) -> Sabit Tut ---
        ctrl.calm_since = None
        return False, measured_bps, ctrl.limit_bps

    def process_rtt_sample(
        self,
        rtt_ms: float | None,
        *,
        reflector: str | None = None,
        expected_gen: int | None = None,
        expected_run_gen: int | None = None,
    ) -> dict[str, Any]:
        """
        Tek bir RTT örneğini işler, sunucu-başına taban farkı (`rtt - baseline[host]`)
        konsensüsüyle tek sunucu sıçramalarını ve farklı mesafeli sunucu sapmalarını
        eler, ortak Yığın kovasını günceller ve 2 sn sonra nedensel suçlu kaydını yazar.
        """
        now = self._clock()

        with self._lock:
            # Eski ağdan veya durdurulmuş oturumdan gelen gecikmiş ölçümü ASLA uygulama!
            if expected_gen is not None and expected_gen != self._net_gen:
                return self.snapshot()
            if expected_run_gen is not None and expected_run_gen != self._run_gen:
                return self.snapshot()

            if rtt_ms is None:
                self._loss_count += 1
                self._latest_rtt_ms = None
                # Paket kaybeden yansıtıcının bayat düşük kaydını anında temizle!
                if reflector:
                    self._reflector_rtts.pop(reflector, None)
                # Çevrimdışıyken de boşta kalma sürelerini işlet (aktif fren takılı kalmasın)
                if not self._monitor_only:
                    bulk_down_bps, bulk_up_bps = self._classifier.bulk_throughput_last_second(
                        eligible_filter=self._is_auto_bulk_eligible
                    )
                    self._check_idle_expiry_locked(self._down_ctrl, now, bulk_down_bps)
                    self._check_idle_expiry_locked(self._up_ctrl, now, bulk_up_bps)
                    self._policy.set_bulk_limits(self._down_ctrl.limit_bps, self._up_ctrl.limit_bps)
                return self.snapshot()

            raw_val = max(0.5, float(rtt_ms))
            effective_rtt = raw_val
            if reflector:
                # Gerçek cake-autorate yaklaşımı (Sunucu-başına artış konsensüsü):
                # 1. Her sunucunun kendi taban RTT'sini izle (`1.1.1.1=10ms`, `8.8.8.8=35ms`
                #    olsa bile `1.1.1.1` tek başına sıçradığında `8.8.8.8`'in artışı 0 ms kalır!)
                # 2. Taze sunucular arasındaki EN DÜŞÜK artış farkını (`min_excess`) seç
                # 3. Küresel en düşük taban + `min_excess` olarak grafiğe ve AIMD'ye aktar.
                self._reflector_rtts[reflector] = (now, raw_val)
                prev_base = self._reflector_baselines.get(reflector)
                if prev_base is None or raw_val < prev_base:
                    self._reflector_baselines[reflector] = raw_val
                else:
                    # Rota değişimine çok yavaş uyum (sürekli indirmede taban sürünmesini önler)
                    self._reflector_baselines[reflector] = prev_base + (raw_val - prev_base) * 0.002

                stale_cut = now - max(3.5, len(self._reflectors) * self._idle_interval_s * 1.5)
                excess_vals: list[float] = []
                for r_host in list(self._reflector_rtts.keys()):
                    r_ts, r_val = self._reflector_rtts[r_host]
                    if r_ts < stale_cut:
                        self._reflector_rtts.pop(r_host, None)
                    else:
                        b_h = self._reflector_baselines.get(r_host, r_val)
                        excess_vals.append(max(0.0, r_val - b_h))

                if excess_vals and self._reflector_baselines:
                    # 3+ yansıtıcıda medyan konsensüsü:
                    # - Tek sunucu takılması ([+200, 0, 0] -> 0) hâlâ %100 elenir!
                    # - En yakın sunucu (ör. 1.1.1.1=5ms) 1 paket düşürdüğünde küresel
                    #   sabit taban (`min(_reflector_baselines)`) korunduğu için sahte
                    #   `5 -> 35 ms` (+30 ms) bufferbloat sıçraması ASLA oluşmaz!
                    if len(excess_vals) >= 3:
                        consensus_excess = float(statistics.median(excess_vals))
                    else:
                        consensus_excess = min(excess_vals)
                    anchor_base = min(self._reflector_baselines.values())
                    effective_rtt = round(anchor_base + consensus_excess, 2)

            self._latest_rtt_ms = effective_rtt
            self._rtt_history.append((now, effective_rtt))
            baseline, median_rtt, jitter_ms, calm_jitter_ms = self._compute_stats_locked(now)

            # Salt-izleme modu (Mobile Cap UI açıkken): yalnızca canlı RTT/Jitter
            # grafiğini besle; AIMD Yığın freni veya ön plan muafiyetine dokunma.
            if self._monitor_only:
                return self.snapshot()

            # Ön plan önceliğini güncelle (aktif oyun/toplantı yoksa ön plan muaf!)
            self._refresh_foreground_exemption(now)

            # 500 ms hızlı yığın terfisi: ani büyük arka plan indirmeleri 2 sn penceresini beklemeden yakala
            if hasattr(self._classifier, "fast_track_burst_exes"):
                self._classifier.fast_track_burst_exes()

            # Son 1 sn'lik gerçek arka plan AUTO + Yığın toplam hızını (yön ayrı) ölç
            bulk_down_bps, bulk_up_bps = self._classifier.bulk_throughput_last_second(
                eligible_filter=self._is_auto_bulk_eligible
            )
            self._last_bulk_seen = max(bulk_down_bps, bulk_up_bps) >= (self._floor_bps * 0.5)

            # 15 dk safe_ceiling sıfırlaması ve 10 sn boşta limit kaldırması
            # RTT geçmişi 60 sn sonra tazelenirken bile her zaman çalışmalıdır!
            if baseline is None or median_rtt is None or len(self._rtt_history) < 3:
                self._check_idle_expiry_locked(self._down_ctrl, now, bulk_down_bps)
                self._check_idle_expiry_locked(self._up_ctrl, now, bulk_up_bps)
                self._policy.set_bulk_limits(self._down_ctrl.limit_bps, self._up_ctrl.limit_bps)
                return self.snapshot()

            # İlk taban RTT ölçümü oturduğunda EventLog'a bilgi düş; uygulama yoğun lag
            # altındayken açılıp sonradan hat sakinleşince taban >= 12 ms aşağı inerse
            # EventLog'da güncel sakin tabanı da şeffaf biçimde bildir.
            baseline_event_msg: str | None = None
            baseline_event_key: str = "ping_baseline_cal"
            if not self._baseline_logged:
                self._baseline_logged = True
                self._logged_baseline_ms = baseline
                baseline_event_msg = (
                    f"Baseline RTT calibrated: {baseline:.0f} ms "
                    f"via {self._probe_method.upper()} ({self._target})"
                )
            elif (
                self._logged_baseline_ms is not None
                and len(self._rtt_history) >= 8
                and baseline <= (self._logged_baseline_ms - 12.0)
            ):
                self._logged_baseline_ms = baseline
                baseline_event_key = "ping_baseline_refined"
                baseline_event_msg = f"Baseline RTT refined: {baseline:.0f} ms (calm line)"

            # Bekleyen suçlu kaydının 2 sn sonraki stabilize ping sonucunu kontrol et
            attr_to_log: tuple[_PendingAttribution, float] | None = None
            if self._pending_attr is not None and now >= self._pending_attr.due_at:
                fresh_vals = [v for ts, v in self._rtt_history if ts >= (now - 1.0)]
                stable_val = float(statistics.median(fresh_vals)) if fresh_vals else median_rtt
                attr_to_log = (self._pending_attr, stable_val)
                self._pending_attr = None

            excess_ms = median_rtt - baseline
            # Bufferbloat sıçramaları kendi kendini körletmesin diye ortalama yerine
            # medyan sakin jitter kullanılır ve üst artış %40 (15 -> maks 21 ms) ile sınırlanır.
            eff_threshold = min(self._threshold_ms * 1.4, max(self._threshold_ms, calm_jitter_ms * 1.5))

            down_braked, down_meas, down_lim = self._update_direction_locked(
                self._down_ctrl,
                now=now,
                measured_bps=bulk_down_bps,
                excess_ms=excess_ms,
                effective_threshold_ms=eff_threshold,
            )
            up_braked, up_meas, up_lim = self._update_direction_locked(
                self._up_ctrl,
                now=now,
                measured_bps=bulk_up_bps,
                excess_ms=excess_ms,
                effective_threshold_ms=eff_threshold,
            )

            # Şart #4: Ortak Yığın kovasını PolicyEngine'e tek seferde uygula
            self._policy.set_bulk_limits(down_lim, up_lim)

            # Yeni fren uygulandıysa müdahale sayacını artır ve nedensel suçlu adayını yakala
            if down_braked or up_braked:
                self._brake_count += 1
            if (down_braked or up_braked) and self._pending_attr is None:
                candidates = self._classifier.burst_attribution_candidates(
                    eligible_filter=self._is_auto_bulk_eligible
                )
                culprit_exe = candidates[0][0] if candidates else "bulk-traffic"
                if down_braked and (not up_braked or down_meas >= up_meas):
                    dir_en, pre_bps, applied_lim = "download", down_meas, down_lim or self._floor_bps
                else:
                    dir_en, pre_bps, applied_lim = "upload", up_meas, up_lim or self._floor_bps

                self._pending_attr = _PendingAttribution(
                    due_at=now + 2.0,
                    exe=culprit_exe,
                    direction_tr=dir_en,
                    pre_brake_bps=pre_bps,
                    new_limit_bps=applied_lim,
                    spike_rtt_ms=median_rtt,
                )

        # Kilit dışında EventLog yazımı (UI İngilizce kuralı)
        if baseline_event_msg is not None and self._event_log is not None:
            self._event_log.add(
                CAT_PING,
                baseline_event_msg,
                dedup_key=baseline_event_key,
                cooldown_s=15.0 if baseline_event_key == "ping_baseline_refined" else 30.0,
            )

        if attr_to_log is not None and self._event_log is not None:
            pa, stable_rtt = attr_to_log
            msg = (
                f"{pa.exe} {pa.direction_tr} burst ({_fmt_bps(pa.pre_brake_bps)}) "
                f"-> braked to {_fmt_bps(pa.new_limit_bps)}, "
                f"ping {pa.spike_rtt_ms:.0f} ms -> {stable_rtt:.0f} ms"
            )
            self._event_log.add(
                CAT_PING,
                msg,
                exe=pa.exe if pa.exe != "bulk-traffic" else None,
                details={
                    "direction": pa.direction_tr,
                    "pre_brake_bps": round(pa.pre_brake_bps, 1),
                    "limit_bps": round(pa.new_limit_bps, 1),
                    "spike_rtt_ms": round(pa.spike_rtt_ms, 1),
                    "stable_rtt_ms": round(stable_rtt, 1),
                },
                dedup_key=f"ping_brake:{pa.exe}",
                cooldown_s=8.0,
            )

        return self.snapshot()

    # ------------------------------------------------------------------
    # UI ve Konsol İçin Anlık Durum Özeti (Grafik + Özet Paneli)
    # ------------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        """UI grafiği ve konsol `status` için Ping Kalkanı anlık özetini döndürür."""
        now = self._clock()
        with self._lock:
            baseline, median_rtt, jitter, calm_jitter = self._compute_stats_locked(now)
            eff_threshold = min(self._threshold_ms * 1.4, max(self._threshold_ms, calm_jitter * 1.5))
            # Grafik için son 60 sn (saniye_offset, rtt_ms) listesi
            series = [round(v, 1) for _, v in self._rtt_history]
            return {
                "running": self.is_running,
                "monitor_only": self._monitor_only,
                "interval_ms": int(round((self._interval_override_s or self._interval_s) * 1000.0)),
                "effective_interval_ms": int(round(self._effective_probe_interval_s() * 1000.0)),
                "target": self._target,
                "reflectors": list(self._reflectors),
                "probe_method": self._probe_method,
                "latest_rtt_ms": round(self._latest_rtt_ms, 1) if self._latest_rtt_ms is not None else None,
                "median_rtt_ms": round(median_rtt, 1) if median_rtt is not None else None,
                "baseline_rtt_ms": round(baseline, 1) if baseline is not None else None,
                "jitter_ms": round(jitter, 1),
                "loss_count": self._loss_count,
                "brake_count": self._brake_count,
                "sensitivity": self._sensitivity,
                "threshold_ms": self._threshold_ms,
                "effective_threshold_ms": round(eff_threshold, 1),
                "bulk_limit_down_bps": self._down_ctrl.limit_bps,
                "bulk_limit_up_bps": self._up_ctrl.limit_bps,
                "safe_ceiling_down_bps": self._down_ctrl.safe_ceiling_bps,
                "safe_ceiling_up_bps": self._up_ctrl.safe_ceiling_bps,
                "braking": (self._down_ctrl.limit_bps is not None) or (self._up_ctrl.limit_bps is not None),
                "history_ms": series,
            }
