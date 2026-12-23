"""
FlowCap — Hız Sınırlayıcı, Politika Motoru ve Sayaçlar (core/throttler.py)
==========================================================================
Bu modül FlowCap'in trafik kontrol beynini içerir:

1. **TokenBucket:**
   Her uygulama (`.exe`) ve her yön (`down` / `up` ayrı ayrı) için sabit
   bayt/saniye hızında dolan kova algoritması. Paketlerin hemen mi geçeceğini,
   ne kadar bekletileceğini (`DELAY`) yoksa düşürüleceğini (`DROP`) hesaplar.
   Gelen TCP paketlerini doğrudan düşürmek yerine kısa süre bekletmek, TCP'nin
   yeniden gönderim (retransmission) yaparak mobil veriyi iki kez harcamasını
   ve bağlantı kopmalarını önler.

2. **PolicyEngine:**
   Bir uygulamanın etkin durumunu şu öncelik sırasıyla belirler:
       Geçici Zamanlayıcı Üst Katmanı > Kalıcı Kural (`config.json`) > Varsayılan (`throttle`)
   Aynı anda çok fazla uygulama susturulursa (`> mute_warning_threshold`,
   varsayılan 8) CPU uyarı bayrağını aktif eder.

3. **SessionCounters:**
   Toplam ve uygulama bazlı harcanan (izin verilen) ve engellenen (düşürülen)
   veri sayaçları ile anlık indirme/yükleme hızlarını (bayt/sn) takip eder.
   Geçmiş paketleri bellekte biriktirmez; yalnızca sabit boyutlu sayaçlar tutar.

4. **QuotaTracker:**
   Kullanıcı oturum kotası belirlediyse %80 ve %100 eşikleri aşıldığında birer
   kez uyarı olayı üretir.
"""

from __future__ import annotations

from collections import OrderedDict
from enum import Enum
import heapq
import logging
import math
import threading
import time
from typing import Any, Callable, NamedTuple

logger = logging.getLogger("flowcap.throttler")

from config import (
    ConfigStore,
    MODE_MOBILE_QUOTA,
    MODE_PING_SHIELD,
    PROTECTED_PROCESS_NAMES,
    STATE_AUTO,
    STATE_MUTE,
    STATE_THROTTLE,
    STATE_VIP,
    VALID_STATES,
)
from core.classifier import (
    CLASS_BULK,
    CLASS_NORMAL,
    CLASS_REALTIME,
    TrafficClassifier,
)

# Yön sabitleri
DIR_DOWN: str = "down"  # İndirme (inbound)
DIR_UP: str = "up"      # Yükleme (outbound)


class ActionType(str, Enum):
    """Paket motoruna iletilen nihai eylem kararı."""

    PASS = "pass"      # Paketi hemen sisteme geri bırak (re-inject)
    DELAY = "delay"    # Paketi belirtilen süre kadar gecikme kuyruğunda beklet
    DROP = "drop"      # Paketi sessizce düşür (UDP / gelen paket / kuyruk taşması)
    REJECT = "reject"  # Giden TCP paketini düşür ve yerel uygulamaya TCP RST enjekte et


class Decision(NamedTuple):
    """PolicyEngine'in tek bir paket için verdiği karar."""

    action: ActionType
    delay_seconds: float = 0.0


# Sıcak yolda paket başına nesne tahsisini sıfırlayan tekil karar sabitleri
_DECISION_PASS = Decision(ActionType.PASS, 0.0)
_DECISION_DROP = Decision(ActionType.DROP, 0.0)
_DECISION_REJECT = Decision(ActionType.REJECT, 0.0)


class TokenBucket:
    """
    Sabit hızlı Token Bucket (Jeton Kovası).

    - `rate_bytes_per_s`: saniyede kovaya eklenen jeton (bayt) miktarı.
    - `capacity`: kovada birikebilecek en fazla jeton (yaklaşık 1 saniyelik
      burst; en az 3000 bayt ki standart 1500 B Ethernet paketi tek seferde
      geçebilsin).
    - `clock`: zaman kaynağı (varsayılan `time.monotonic`; birim testlerinde
      sahte saat enjekte edilebilir).
    """

    def __init__(
        self,
        rate_bytes_per_s: float,
        capacity: float | None = None,
        clock: Callable[[], float] = time.monotonic,
        max_burst_s: float = 1.0,
        max_capacity_bytes: float | None = None,
    ) -> None:
        self._clock = clock
        self._rate = max(1.0, float(rate_bytes_per_s))
        self._max_burst_s = max(0.01, float(max_burst_s))
        self._max_capacity_bytes = float(max_capacity_bytes) if max_capacity_bytes is not None else None
        self._capacity = float(capacity) if capacity is not None else self._compute_capacity(self._rate)
        self._tokens: float = self._capacity
        self._last_refill: float = self._clock()

    def _compute_capacity(self, rate: float) -> float:
        """
        Kova patlama (burst) kapasitesini hesaplar.
        Yüksek hızlı ortak Yığın kovasında (`max_burst_s=0.05`) modeme tek
        seferde megabaytlarca yığılma olmaması için kısa patlama penceresi
        kullanılır (en az 4 MTU = 6000 B, tavan `max_capacity_bytes`).
        """
        cap = max(rate * self._max_burst_s, 3000.0)
        if self._max_capacity_bytes is not None:
            cap = min(cap, max(3000.0, self._max_capacity_bytes))
        return cap

    @property
    def rate_bytes_per_s(self) -> float:
        return self._rate

    def set_rate(self, rate_bytes_per_s: float) -> None:
        """
        Hız limiti değiştiğinde kovayı ve patlama kapasitesini günceller.
        Hız düşürüldüğünde mevcut eksi borcu yeni hıza orantılar ki 4+ sn'lik
        ani paket kararması yaşanmasın.
        """
        self._refill()
        old_rate = self._rate
        new_rate = max(1.0, float(rate_bytes_per_s))
        self._rate = new_rate
        self._capacity = self._compute_capacity(new_rate)
        if self._tokens > self._capacity:
            self._tokens = self._capacity
        elif self._tokens < 0.0 and new_rate < old_rate:
            self._tokens *= (new_rate / old_rate)

    def _refill(self) -> None:
        """Son çağrıdan bu yana geçen süreye göre kovaya yeni jeton ekler."""
        now = self._clock()
        elapsed = now - self._last_refill
        if elapsed > 0:
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            self._last_refill = now
        elif elapsed < 0:
            self._last_refill = now

    def refund(self, num_bytes: int) -> None:
        """Gecikme kuyruğu taşması yüzünden düşürülen paketin harcadığı jetonu iade eder."""
        if num_bytes <= 0:
            return
        self._refill()
        self._tokens = min(self._capacity, self._tokens + float(num_bytes))

    def consume(self, num_bytes: int, max_wait_s: float = 2.0) -> float | None:
        """
        `num_bytes` boyutunda bir paket için jeton tüketmeye çalışır.

        Dönüş değeri:
        - `0.0`: yeterli jeton var, paket hemen geçebilir (`PASS`).
        - `> 0.0`: paketin beklemesi gereken saniye (`DELAY`); jeton geleceğe
          borçlanarak ayrılır, böylece ardışık paketler üst üste binmez.
        - `None`: gereken bekleme `max_wait_s` sınırını aşıyor -> kuyruğu
          şişirmemek için paket düşürülmelidir (`DROP`).

        Windows LSO/RSC koruması: Tek bir LSO segmenti (32–64 KB) kovanın
        tam dolu haldeki maksimum geçiş boyutundan bile büyükse ve kova borçta
        değilse (`_tokens >= 0`), %100 açlık/kilitlenmeyi önlemek için `max_wait_s`
        içinde geçmesine izin verilir ve sonraki paketler orantılı bekletilir.
        """
        self._refill()
        need = float(max(0, num_bytes))
        if self._tokens >= need:
            self._tokens -= need
            return 0.0

        deficit = need - self._tokens
        wait_s = deficit / self._rate
        if wait_s > max_wait_s:
            # Windows LSO/RSC dev segment koruması: kova borçsuzken tek paket
            # kovanın mutlak üst sınırını aşıyorsa sonsuza dek düşürmek yerine
            # `max_wait_s` gecikmeyle geçirip borç hanesine işle.
            max_single_pass = self._capacity + (self._rate * max_wait_s)
            if self._tokens >= 0.0 and need > max_single_pass:
                self._tokens -= need
                return max_wait_s
            return None

        # Geleceğe borçlan: sonraki paketler bu paketin arkasından sıralanır
        self._tokens -= need
        return wait_s

    def consume_without_delay(self, num_bytes: int) -> None:
        """
        Payload'suz TCP kontrol paketleri (SYN/ACK/FIN/RST) için kullanılır.
        KRİTİK DÜZELTME: Yalnızca kova pozitifken (`_tokens > 0`) düşüm yapar;
        kuyruklanmış paketlerin oluşturduğu eksi borcu ASLA `0.0`'a sıfırlamaz
        (aksi halde hız limiti 2x-10x aşılır ve TCP paket sırası bozulur!).
        """
        self._refill()
        if self._tokens > 0.0:
            self._tokens = max(0.0, self._tokens - float(max(0, num_bytes)))


class PolicyEngine:
    """
    Uygulama (`.exe`) bazlı trafik kurallarını ve yön başına Token Bucket
    havuzunu yöneten karar motoru.
    """

    def __init__(
        self,
        config: ConfigStore | None = None,
        *,
        classifier: TrafficClassifier | None = None,
        throttle_rate_kbps: int = 10,
        default_state: str = STATE_THROTTLE,
        protection_mode: str = MODE_PING_SHIELD,
        mute_warning_threshold: int = 8,
        max_delay_s: float = 2.0,
        only_target_exe: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._lock = threading.RLock()
        self._clock = clock
        self._max_delay_s = max(0.2, float(max_delay_s))
        self._classifier = classifier

        # Test modu desteği: yalnızca tek bir hedef exe'yi kurala sokmak için
        self._only_target_exe: str | None = (
            only_target_exe.strip().lower() if only_target_exe else None
        )

        # Kurallar ve ayarlar
        self._app_rules: dict[str, str] = {}
        self._timer_overrides: dict[str, str] = {}
        self._default_state: str = default_state
        self._protection_mode: str = protection_mode
        self._throttle_rate_kbps: int = throttle_rate_kbps
        self._mobile_strict_mute: bool = False
        self._foreground_auto_vip: bool = True
        self._mute_warning_threshold: int = mute_warning_threshold

        # exe_name -> {"down": TokenBucket, "up": TokenBucket} (sabit üst sınırlı LRU)
        self._buckets: OrderedDict[str, dict[str, TokenBucket]] = OrderedDict()
        self._max_buckets: int = 512
        self._last_bucket_prune: float = 0.0

        # Faz C Ping Kalkanı: Tüm AUTO Yığın (Bulk) uygulamaları için yön başına
        # tek ortak Token Bucket (None = o yön için hat sakin / sınırsız)
        self._bulk_limit_down_bps: float | None = None
        self._bulk_limit_up_bps: float | None = None
        self._bulk_bucket_down: TokenBucket | None = None
        self._bulk_bucket_up: TokenBucket | None = None
        # Kullanıcının şu an ön planda kullandığı süreç ailesi (Focus Auto-VIP)
        self._focus_exes: frozenset[str] = frozenset()
        self._bulk_foreground_exempt_exes: frozenset[str] = frozenset()

        # Faz D Sessiz Upload Kalkanı: exe -> yalnızca upload yönüne uygulanan geçici kova
        self._upload_brakes: dict[str, TokenBucket] = {}

        # Kilitsiz sıcak-yol geçiş önbelleği (atomik referans atamasıyla güncellenir):
        # (fast_vip_exes, fast_restricted_exes, fast_ping_calm_open, fast_focus_vip_exes)
        self._fast_cache: tuple[frozenset[str], frozenset[str], bool, frozenset[str]] = (
            frozenset(),
            frozenset(),
            False,
            frozenset(),
        )

        self._config = config
        if config is not None:
            self._apply_config_snapshot(config.snapshot())
            config.subscribe(self._apply_config_snapshot)
        else:
            with self._lock:
                self._rebuild_fast_cache_locked()

    def _rebuild_fast_cache_locked(self) -> None:
        """
        Sıcak paket yolunda kilit ve nesne tahsisi olmadan `PASS` kararı
        verilebilen durumlar için atomik, değişmez önbelleği yeniler.
        """
        if self._only_target_exe is not None:
            self._fast_cache = (frozenset(), frozenset(), False, frozenset())
            return

        vip_set: set[str] = set()
        restricted_set: set[str] = set(self._upload_brakes.keys())

        all_ruled = set(self._app_rules.keys()) | set(self._timer_overrides.keys())
        for exe in all_ruled:
            eff = self._timer_overrides.get(exe, self._app_rules.get(exe, self._default_state))
            if eff == STATE_VIP:
                vip_set.add(exe)
            elif eff in (STATE_THROTTLE, STATE_MUTE):
                restricted_set.add(exe)

        no_active_brakes = (
            self._bulk_bucket_down is None
            and self._bulk_bucket_up is None
            and not self._upload_brakes
        )
        calm_ping_open = (
            self._protection_mode == MODE_PING_SHIELD
            and self._default_state == STATE_AUTO
            and no_active_brakes
        )
        focus_pass: frozenset[str] = (
            frozenset(e for e in self._focus_exes if e not in restricted_set)
            if (
                self._protection_mode == MODE_MOBILE_QUOTA
                and self._default_state == STATE_AUTO
                and self._foreground_auto_vip
                and self._focus_exes
            )
            else frozenset()
        )
        self._fast_cache = (
            frozenset(vip_set),
            frozenset(restricted_set),
            calm_ping_open,
            focus_pass,
        )

    def _apply_config_snapshot(self, snap: dict[str, Any]) -> None:
        """`ConfigStore` her değiştiğinde iç kuralları ve kova hızlarını yeniler."""
        with self._lock:
            self._app_rules = dict(snap.get("app_rules", {}))
            self._default_state = snap.get("default_state", STATE_AUTO)
            new_rate_kbps = int(snap.get("throttle_rate_kbps", 10))
            self._mobile_strict_mute = bool(snap.get("mobile_strict_mute", False))
            self._foreground_auto_vip = bool(snap.get("foreground_auto_vip", True))
            self._mute_warning_threshold = int(snap.get("mute_warning_threshold", 8))

            if new_rate_kbps != self._throttle_rate_kbps:
                self._throttle_rate_kbps = new_rate_kbps
                rate_bps = self._throttle_rate_kbps * 1024.0
                for pair in self._buckets.values():
                    pair[DIR_DOWN].set_rate(rate_bps)
                    pair[DIR_UP].set_rate(rate_bps)
            self._rebuild_fast_cache_locked()

    def set_classifier(self, classifier: TrafficClassifier | None) -> None:
        """Sıfır ayarlı trafik sınıflandırıcısını bağlar."""
        with self._lock:
            self._classifier = classifier

    def set_protection_mode(self, mode: str) -> None:
        """
        Etkin bağlantı koruma stratejisini (`ping_shield` veya `mobile_quota`)
        günceller. Mobil moda geçildiğinde dinamik Yığın limitleri sıfırlanır.
        """
        if mode not in (MODE_PING_SHIELD, MODE_MOBILE_QUOTA):
            return
        with self._lock:
            self._protection_mode = mode
            if mode == MODE_MOBILE_QUOTA:
                self._bulk_limit_down_bps = None
                self._bulk_limit_up_bps = None
                self._bulk_bucket_down = None
                self._bulk_bucket_up = None
            self._rebuild_fast_cache_locked()

    @property
    def protection_mode(self) -> str:
        with self._lock:
            return self._protection_mode

    @property
    def mobile_strict_mute(self) -> bool:
        with self._lock:
            return self._mobile_strict_mute

    def set_mobile_strict_mute(self, enabled: bool) -> None:
        """Mobil Kota modunda VIP olmayan Auto uygulamaların 0 KB/s (Mute) olmasını ayarlar."""
        if self._config is not None:
            self._config.set("mobile_strict_mute", bool(enabled))
            return
        with self._lock:
            self._mobile_strict_mute = bool(enabled)
            self._rebuild_fast_cache_locked()

    @property
    def foreground_auto_vip(self) -> bool:
        with self._lock:
            return self._foreground_auto_vip

    def set_foreground_auto_vip(self, enabled: bool) -> None:
        """Ön planda aktif kullanılan uygulamanın (ve alt süreçlerinin) otomatik Focus VIP olmasını ayarlar."""
        if self._config is not None:
            self._config.set("foreground_auto_vip", bool(enabled))
            return
        with self._lock:
            self._foreground_auto_vip = bool(enabled)
            self._rebuild_fast_cache_locked()

    def set_focus_exes(self, exes: frozenset[str] | set[str] | list[str] | None) -> None:
        """`ForegroundTracker`'dan gelen güncel ön plan süreç ailesini günceller."""
        norm = frozenset(e.strip().lower() for e in (exes or ()) if e and e.strip())
        with self._lock:
            self._focus_exes = norm
            self._rebuild_fast_cache_locked()

    @property
    def focus_exes(self) -> frozenset[str]:
        with self._lock:
            return self._focus_exes

    def set_bulk_limits(
        self,
        down_bps: float | None,
        up_bps: float | None,
    ) -> None:
        """
        Faz C Oransal Sweet-Spot Ping Kalkanı tarafından tüm `AUTO` Yığın
        uygulamalarının toplamına uygulanan ortak kovaların hızını (bayt/sn)
        yön bazında ayarlar veya kaldırır (`None`).

        Pacing (50 ms patlama penceresi, maks. 128 KB): Wi-Fi A-MPDU / RSC
        mikro-patlamalarını sahte paket düşürmesi (ve TCP dalgalanması) yaratmadan
        yumuşakça sönümlerken modeme megabaytlarca yığılmayı önler.
        """
        with self._lock:
            # İndirme ortak Yığın kovası
            if down_bps is None:
                self._bulk_limit_down_bps = None
                self._bulk_bucket_down = None
            else:
                rate_d = max(1024.0, float(down_bps))
                self._bulk_limit_down_bps = rate_d
                if self._bulk_bucket_down is None:
                    self._bulk_bucket_down = TokenBucket(
                        rate_d,
                        clock=self._clock,
                        max_burst_s=0.05,
                        max_capacity_bytes=131_072.0,
                    )
                else:
                    self._bulk_bucket_down.set_rate(rate_d)

            # Yükleme ortak Yığın kovası
            if up_bps is None:
                self._bulk_limit_up_bps = None
                self._bulk_bucket_up = None
            else:
                rate_u = max(1024.0, float(up_bps))
                self._bulk_limit_up_bps = rate_u
                if self._bulk_bucket_up is None:
                    self._bulk_bucket_up = TokenBucket(
                        rate_u,
                        clock=self._clock,
                        max_burst_s=0.05,
                        max_capacity_bytes=131_072.0,
                    )
                else:
                    self._bulk_bucket_up.set_rate(rate_u)
            self._rebuild_fast_cache_locked()

    def set_bulk_limit_bps(self, limit_bps: float | None) -> None:
        """Her iki yönün ortak Yığın kovasını aynı limite ayarlar (kısayol)."""
        self.set_bulk_limits(limit_bps, limit_bps)

    def set_bulk_foreground_exempt(self, exe_or_exes: str | frozenset[str] | set[str] | None) -> None:
        """
        Aktif bir `Game/Call` (Gerçek Zamanlı) uygulaması yokken kullanıcının
        şu an baktığı ön plan süreç ailesini (ör. `zen.exe` veya `antigravity.exe`
        + `language_server.exe`) ortak Yığın freninden muaf tutar.
        """
        if exe_or_exes is None:
            norm: frozenset[str] = frozenset()
        elif isinstance(exe_or_exes, str):
            clean = exe_or_exes.strip().lower()
            norm = frozenset({clean}) if clean else frozenset()
        else:
            norm = frozenset(e.strip().lower() for e in exe_or_exes if e and e.strip())
        with self._lock:
            self._bulk_foreground_exempt_exes = norm

    @property
    def bulk_foreground_exempt(self) -> str | None:
        with self._lock:
            if not self._bulk_foreground_exempt_exes:
                return None
            return next(iter(sorted(self._bulk_foreground_exempt_exes)))

    @property
    def bulk_limits_bps(self) -> tuple[float | None, float | None]:
        """`(ortak_indirme_limiti_bps, ortak_yükleme_limiti_bps)` döndürür."""
        with self._lock:
            return self._bulk_limit_down_bps, self._bulk_limit_up_bps

    @property
    def bulk_limit_bps(self) -> float | None:
        with self._lock:
            return self._bulk_limit_down_bps

    def set_upload_brake(self, exe_name: str, rate_bps: float) -> None:
        """
        Faz D Sessiz Upload Kalkanı tarafından yalnızca belirtilen uygulamanın
        yükleme (`DIR_UP`) yönüne geçici hız freni (örn. 64 KB/s) uygular.
        İndirme yönüne dokunulmaz.
        """
        exe = exe_name.strip().lower()
        if not exe:
            return
        rate = max(1024.0, float(rate_bps))
        with self._lock:
            bucket = self._upload_brakes.get(exe)
            if bucket is None:
                self._upload_brakes[exe] = TokenBucket(
                    rate,
                    clock=self._clock,
                    max_burst_s=0.25,
                    max_capacity_bytes=32_768.0,
                )
            else:
                bucket.set_rate(rate)
            self._rebuild_fast_cache_locked()

    def clear_upload_brake(self, exe_name: str) -> None:
        """Uygulama üzerindeki geçici sessiz upload frenini kaldırır."""
        exe = exe_name.strip().lower()
        with self._lock:
            self._upload_brakes.pop(exe, None)
            self._rebuild_fast_cache_locked()

    def has_upload_brake(self, exe_name: str) -> bool:
        exe = exe_name.strip().lower()
        with self._lock:
            return exe in self._upload_brakes

    def effective_action_label(self, exe_name: str) -> str:
        """
        UI ve CLI'da kullanıcının her uygulama için o an gerçekte ne yapıldığını
        tek bakışta görmesini sağlayan İngilizce şeffaf durum etiketi üretir.
        """
        exe = exe_name.strip().lower()
        with self._lock:
            st = self.effective_state(exe)
            if st == STATE_VIP:
                return "VIP"
            if st == STATE_THROTTLE:
                return f"Limit({self._throttle_rate_kbps}K)"
            if st == STATE_MUTE:
                return "Mute"

            # STATE_AUTO
            t_cls = (
                self._classifier.get_class(exe)
                if self._classifier is not None
                else CLASS_NORMAL
            )
            if t_cls == CLASS_REALTIME:
                return "Auto·VIP"
            if self._protection_mode == MODE_MOBILE_QUOTA:
                if self._foreground_auto_vip and exe in self._focus_exes:
                    return "Auto·Focus"
                if self._mobile_strict_mute:
                    return "Auto·Mute"
                return f"Auto·{self._throttle_rate_kbps}K"
            # MODE_PING_SHIELD
            if exe in self._upload_brakes:
                return "Auto·UpCap"
            if t_cls == CLASS_BULK and exe in self._bulk_foreground_exempt_exes:
                return "Auto·Focus"
            if t_cls == CLASS_BULK and (
                self._bulk_limit_down_bps is not None or self._bulk_limit_up_bps is not None
            ):
                return "Auto·Brake"
            return "Auto·Open"

    # ------------------------------------------------------------------
    # Kural ve Durum Yönetimi
    # ------------------------------------------------------------------
    def set_rule(self, exe_name: str, state: str) -> bool:
        """
        Kalıcı veya çalışma anı kuralı ayarlar.
        `ConfigStore` bağlıysa değişikliği kalıcı olarak `config.json`'a da işler.
        """
        exe = exe_name.strip().lower()
        st = state.strip().lower()
        if not exe or st not in VALID_STATES or exe in PROTECTED_PROCESS_NAMES:
            return False

        if self._config is not None:
            return self._config.set_app_rule(exe, st)

        with self._lock:
            self._app_rules[exe] = st
            self._rebuild_fast_cache_locked()
        return True

    def set_throttle_rate_kbps(self, rate_kbps: int) -> None:
        """Tüm kısıtlı uygulamalar için yön başına hız limitini (KB/s) değiştirir."""
        if self._config is not None:
            self._config.set("throttle_rate_kbps", int(rate_kbps))
            return

        with self._lock:
            self._throttle_rate_kbps = max(1, int(rate_kbps))
            rate_bps = self._throttle_rate_kbps * 1024.0
            for pair in self._buckets.values():
                pair[DIR_DOWN].set_rate(rate_bps)
                pair[DIR_UP].set_rate(rate_bps)

    def set_timer_override(self, exe_name: str, state: str = STATE_VIP) -> None:
        """
        Uygulama bazlı geçici zamanlayıcı üst katmanı ekler (Faz 3).
        Temel kalıcı kurala dokunulmaz; süre bitince otomatik eski duruma döner.
        """
        exe = exe_name.strip().lower()
        if exe and state in VALID_STATES:
            with self._lock:
                self._timer_overrides[exe] = state
                self._rebuild_fast_cache_locked()

    def clear_timer_override(self, exe_name: str) -> None:
        """Uygulama bazlı zamanlayıcı üst katmanını kaldırır."""
        exe = exe_name.strip().lower()
        with self._lock:
            self._timer_overrides.pop(exe, None)
            self._rebuild_fast_cache_locked()

    def effective_state(self, exe_name: str) -> str:
        """
        Verilen `.exe` için şu an geçerli olan etkin durumu döndürür:
        1. `only_target_exe` aktifse ve eşleşmiyorsa -> `vip`
        2. Geçici zamanlayıcı üst katmanı varsa -> o durum
        3. Kalıcı `app_rules` içinde varsa -> o durum
        4. Yoksa -> `default_state` (`throttle`)
        """
        exe = exe_name.strip().lower()
        with self._lock:
            if self._only_target_exe is not None and exe != self._only_target_exe:
                return STATE_VIP
            if exe in self._timer_overrides:
                return self._timer_overrides[exe]
            return self._app_rules.get(exe, self._default_state)

    def muted_count(self) -> int:
        """Etkin olarak susturulmuş (mute) uygulama sayısını döndürür (zamanlayıcı üst katmanı dahil)."""
        with self._lock:
            all_exes = set(self._app_rules.keys()) | set(self._timer_overrides.keys())
            return sum(
                1
                for exe in all_exes
                if self._timer_overrides.get(exe, self._app_rules.get(exe, self._default_state)) == STATE_MUTE
            )

    def is_mute_warning_active(self) -> bool:
        """
        Aynı anda `mute_warning_threshold` (varsayılan 8) adetten fazla
        uygulama susturulduysa True döner (PROJECT_SPEC §4A-3).
        """
        return self.muted_count() > self._mute_warning_threshold

    def status_counts(self, active_exes: set[str] | list[str]) -> dict[str, int]:
        """
        Sağ özet paneli için verilen aktif uygulama kümesindeki Otomatik / VIP /
        Kısıtlı / Susturulmuş sayılarını döndürür (korumalı süreçler hariç).
        """
        counts = {
            STATE_AUTO: 0,
            STATE_VIP: 0,
            STATE_THROTTLE: 0,
            STATE_MUTE: 0,
        }
        for exe in active_exes:
            norm = exe.strip().lower()
            if not norm or norm in PROTECTED_PROCESS_NAMES:
                continue
            st = self.effective_state(norm)
            if st in counts:
                counts[st] += 1
        return counts

    # ------------------------------------------------------------------
    # Paket Karar Fonksiyonu (Sıcak Yol)
    # ------------------------------------------------------------------
    def _get_bucket_locked(self, exe: str, direction: str) -> TokenBucket:
        """Exe ve yön için TokenBucket'ı tembel (lazy) ve sabit üst sınırlı LRU olarak oluşturur/döndürür."""
        pair = self._buckets.get(exe)
        if pair is None:
            rate_bps = self._throttle_rate_kbps * 1024.0
            pair = {
                DIR_DOWN: TokenBucket(rate_bps, clock=self._clock),
                DIR_UP: TokenBucket(rate_bps, clock=self._clock),
            }
            self._buckets[exe] = pair
        else:
            self._buckets.move_to_end(exe)
        return pair[direction]

    def refund_tokens(
        self,
        exe_name: str,
        direction: str,
        num_bytes: int,
        *,
        normalized: bool = False,
    ) -> None:
        """
        Gecikme kuyruğu dolup paket düşürülünce tüketilen jeton borcunu ilgili
        kovaya geri iade eder (kuyruk taşması kovayı kalıcı borca sokmasın).
        """
        if num_bytes <= 0:
            return
        exe = exe_name if normalized else exe_name.strip().lower()
        with self._lock:
            pair = self._buckets.get(exe)
            if pair is not None and direction in pair:
                pair[direction].refund(num_bytes)
                return
            if direction == DIR_UP and exe in self._upload_brakes:
                self._upload_brakes[exe].refund(num_bytes)
                return
            bulk_b = self._bulk_bucket_down if direction == DIR_DOWN else self._bulk_bucket_up
            if bulk_b is not None:
                bulk_b.refund(num_bytes)

    def decide(
        self,
        exe_name: str,
        direction: str,
        packet_len: int,
        is_tcp_control: bool = False,
        *,
        is_tcp: bool = False,
        force_throttle: bool = False,
        normalized: bool = False,
    ) -> Decision:
        """
        Tek bir paket için `PASS`, `DELAY(t)`, `REJECT` (TCP RST) veya `DROP`
        kararı üretir.

        Sıcak Yol Optimizasyonu:
        VIP, Focus VIP ve sakin Wi-Fi (fren aktif değilken) paketleri kilit
        beklemeden ve nesne tahsis etmeden anında `_DECISION_PASS` döner.
        """
        exe = exe_name if normalized else exe_name.strip().lower()

        if not force_throttle:
            fast_vip, fast_restricted, fast_calm_open, fast_focus = self._fast_cache
            if exe in fast_vip:
                return _DECISION_PASS
            if fast_calm_open and exe not in fast_restricted:
                return _DECISION_PASS
            if exe in fast_focus:
                return _DECISION_PASS

        with self._lock:
            if self._only_target_exe is not None and exe != self._only_target_exe:
                state = STATE_VIP
            elif exe in self._timer_overrides:
                state = self._timer_overrides[exe]
            else:
                state = self._app_rules.get(exe, self._default_state)

            if state == STATE_VIP and not force_throttle:
                return _DECISION_PASS

            if state == STATE_MUTE:
                if is_tcp and direction == DIR_UP:
                    return _DECISION_REJECT
                return _DECISION_DROP

            # --- STATE_AUTO (Otomatik Mod: Sınıflandırıcı + Aktif Koruma Modu) ---
            if state == STATE_AUTO and not force_throttle:
                t_cls = (
                    self._classifier.get_class(exe)
                    if self._classifier is not None
                    else CLASS_NORMAL
                )

                # 1. Gerçek Zamanlı (Oyun / Toplantı): Her iki modda da Otomatik VIP!
                if t_cls == CLASS_REALTIME:
                    return _DECISION_PASS

                # 2. Sınırsız / Wi-Fi (Dinamik Ping Kalkanı Modu):
                if self._protection_mode == MODE_PING_SHIELD:
                    up_brake = self._upload_brakes.get(exe) if direction == DIR_UP else None
                    bulk_bucket: TokenBucket | None = None
                    if t_cls == CLASS_BULK and exe not in self._bulk_foreground_exempt_exes:
                        bulk_bucket = (
                            self._bulk_bucket_down
                            if direction == DIR_DOWN
                            else self._bulk_bucket_up
                        )

                    # Hem upload freni hem ortak Yığın kovası aktifse daha sıkı olanı seç.
                    # Ortak Yığın kovasında 180 ms (`0.18s`) kuyruk sınırı: erken agresif
                    # paket düşürmeyi ve 300 ms dev kuyruk yığılmasını birlikte önler.
                    chosen_bucket: TokenBucket | None = None
                    chosen_wait = 0.18
                    if up_brake is not None and bulk_bucket is not None:
                        if up_brake.rate_bytes_per_s <= bulk_bucket.rate_bytes_per_s:
                            chosen_bucket, chosen_wait = up_brake, 0.5
                        else:
                            chosen_bucket, chosen_wait = bulk_bucket, 0.18
                    elif up_brake is not None:
                        chosen_bucket, chosen_wait = up_brake, 0.5
                    elif bulk_bucket is not None:
                        chosen_bucket, chosen_wait = bulk_bucket, 0.18

                    if chosen_bucket is not None:
                        # IPv6 SYN + SACK kontrol paketleri 84–100 B olabilir (üst sınır 120 B)
                        if is_tcp_control and packet_len <= 120:
                            chosen_bucket.consume_without_delay(packet_len)
                            return _DECISION_PASS
                        wait_c = chosen_bucket.consume(packet_len, max_wait_s=chosen_wait)
                        if wait_c is None:
                            return _DECISION_DROP
                        if wait_c <= 0.0:
                            return _DECISION_PASS
                        return Decision(ActionType.DELAY, wait_c)
                    return _DECISION_PASS

                # 3. Mobil Kota Koruması (`MODE_MOBILE_QUOTA`):
                if self._foreground_auto_vip and exe in self._focus_exes:
                    return _DECISION_PASS
                if self._mobile_strict_mute:
                    if is_tcp and direction == DIR_UP:
                        return _DECISION_REJECT
                    return _DECISION_DROP

            # STATE_THROTTLE, Mobil Kota Koruması veya alan adı bazlı zorunlu kısıtlama
            bucket = self._get_bucket_locked(exe, direction)
            if len(self._buckets) > 256:
                self._prune_idle_buckets_locked()

            if is_tcp_control and packet_len <= 120:
                bucket.consume_without_delay(packet_len)
                return _DECISION_PASS

            # Mobile Cap arka plan akışlarında 0.70 sn gecikme üst sınırı:
            # Karşı sunucunun TCP tıkanıklık kontrolü 3x hızlı yavaşlar -> ping boşta
            # seviyesine yakın kalır, bağlantı kopmaz ve veri tasarrufu korunur!
            eff_max_delay = (
                min(self._max_delay_s, 0.70)
                if (self._protection_mode == MODE_MOBILE_QUOTA and state == STATE_AUTO)
                else self._max_delay_s
            )
            wait_s = bucket.consume(packet_len, max_wait_s=eff_max_delay)
            if wait_s is None:
                return _DECISION_DROP
            if wait_s <= 0.0:
                return _DECISION_PASS
            return Decision(ActionType.DELAY, wait_s)

    def effective_download_cap_info(
        self,
        exe_name: str,
        *,
        normalized: bool = False,
    ) -> tuple[float, str] | None:
        """
        Sıcak yolda TCP Alıcı Penceresi (RWND) şekillendiricisi için verilen
        uygulamanın SABİT indirme limiti (`Mobile Cap` veya manuel `Limit`)
        varsa `(cap_bps, scope)` döndürür; yoksa `None` döner.

        Tasarım kararı (RFC 793 §4.2.2.16):
        - Sabit kotalı modlarda (`Mobile Cap` / manuel `Limit 5-20 KB/s`) pencere
          bağlantı başından itibaren sabit olduğu için sıfır paket kaybıyla olağanüstü
          pürüzsüzlük sağlar (`~32 ms`, `~6.7 ms` jitter).
        - Dinamik `Ping Shield` (AIMD) modunda ise akış ortasında `RWND` daraltmak
          uzak TCP yığınında pencere daraltma duraksaması (`100-190 ms` sıçrama) ve
          AIMD hız sarmalı yarattığından `Ping Shield` yalnızca yumuşak ortak
          `TokenBucket` pacing kullanır (`None` döner).
        """
        exe = exe_name if normalized else exe_name.strip().lower()
        fast_vip, fast_restricted, fast_calm_open, fast_focus = self._fast_cache
        if exe in fast_vip or exe in fast_focus:
            return None
        if fast_calm_open and exe not in fast_restricted:
            return None

        with self._lock:
            if self._only_target_exe is not None and exe != self._only_target_exe:
                return None
            state = self._timer_overrides.get(exe, self._app_rules.get(exe, self._default_state))
            if state in (STATE_VIP, STATE_MUTE):
                return None
            if state == STATE_THROTTLE:
                return (self._throttle_rate_kbps * 1024.0, exe)
            # STATE_AUTO: yalnızca sabit hızlı Mobile Cap arka planında RWND uygula
            t_cls = self._classifier.get_class(exe) if self._classifier is not None else CLASS_NORMAL
            if t_cls == CLASS_REALTIME:
                return None
            if self._protection_mode == MODE_MOBILE_QUOTA:
                if self._foreground_auto_vip and exe in self._focus_exes:
                    return None
                if self._mobile_strict_mute:
                    return None
                return (self._throttle_rate_kbps * 1024.0, exe)
            return None

    def effective_download_cap_bps(self, exe_name: str, *, normalized: bool = False) -> float | None:
        """Uygulamanın aktif indirme limiti (bayt/sn) varsa döndürür; yoksa `None`."""
        info = self.effective_download_cap_info(exe_name, normalized=normalized)
        return info[0] if info is not None else None

    def _prune_idle_buckets_locked(self) -> None:
        """
        Kullanılmayan kovaları en fazla 5 sn'de bir (veya mutlak üst sınır aşılınca)
        budar; her pakette O(N) kilit taraması yapmaz ve belleği sabit sınırda tutar.
        """
        now = self._clock()
        over_hard_cap = len(self._buckets) > self._max_buckets
        if not over_hard_cap and (now - self._last_bucket_prune) < 5.0:
            return
        self._last_bucket_prune = now
        stale = [
            k
            for k, pair in self._buckets.items()
            if k not in self._app_rules
            and (now - pair[DIR_DOWN]._last_refill) > 300.0
            and (now - pair[DIR_UP]._last_refill) > 300.0
        ]
        for k in stale:
            self._buckets.pop(k, None)

        # Mutlak LRU üst sınırı (kısa ömürlü binlerce süreçte dahi RAM sabit kalır)
        while len(self._buckets) > self._max_buckets:
            evicted = False
            for k in list(self._buckets.keys()):
                if k not in self._app_rules:
                    self._buckets.pop(k, None)
                    evicted = True
                    break
            if not evicted:
                self._buckets.popitem(last=False)


class SessionCounters:
    """
    Oturum boyunca harcanan (izin verilen) ve engellenen (düşürülen) veri
    sayaçları ile uygulama bazlı anlık ağ hızlarını (bayt/sn) hesaplar.
    """

    MAX_PER_EXE_ENTRIES: int = 512

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._lock = threading.Lock()
        self._clock = clock

        # Global oturum sayaçları (monotonik; _per_exe budansa bile geriye düşmez)
        self._total_allowed_bytes: int = 0
        self._total_down_bytes: int = 0
        self._total_up_bytes: int = 0
        self._total_blocked_bytes: int = 0
        self._total_delayed_bytes: int = 0

        # Exe bazlı kümülatif sayaçlar: exe -> [down_allowed, up_allowed, blocked, last_seen]
        self._per_exe: dict[str, list[Any]] = {}

        # Anlık hız (KB/s) hesabı için önceki örnekleme durumu
        self._prev_sample_time: float = self._clock()
        self._prev_exe_bytes: dict[str, tuple[int, int]] = {}
        self._cached_rates: dict[str, tuple[float, float]] = {}

    def _enforce_per_exe_cap_locked(self) -> None:
        """UI kapalıyken (tepsi modunda) `_per_exe` tablosunun sınırsız büyümesini engeller."""
        if len(self._per_exe) <= self.MAX_PER_EXE_ENTRIES:
            return
        # En uzun süredir sessiz olan kayıtları sil (hedef: 384 kayıt)
        target_keep = int(self.MAX_PER_EXE_ENTRIES * 0.75)
        to_drop = len(self._per_exe) - target_keep
        oldest = sorted(self._per_exe.items(), key=lambda kv: kv[1][3])[:to_drop]
        for exe, _ in oldest:
            self._per_exe.pop(exe, None)
            self._prev_exe_bytes.pop(exe, None)
            self._cached_rates.pop(exe, None)

    def record_allowed(self, exe_name: str | None, direction: str, num_bytes: int) -> None:
        """İzin verilen (PASS veya DELAY sonrası gönderilen) paketi sayar."""
        if num_bytes <= 0:
            return
        now = self._clock()
        with self._lock:
            self._total_allowed_bytes += num_bytes
            if exe_name:
                if direction == DIR_DOWN:
                    self._total_down_bytes += num_bytes
                else:
                    self._total_up_bytes += num_bytes
                entry = self._per_exe.get(exe_name)
                if entry is None:
                    entry = [0, 0, 0, now]
                    self._per_exe[exe_name] = entry
                    if len(self._per_exe) > self.MAX_PER_EXE_ENTRIES:
                        self._enforce_per_exe_cap_locked()
                if direction == DIR_DOWN:
                    entry[0] += num_bytes
                else:
                    entry[1] += num_bytes
                entry[3] = now

    def record_allowed_batch(self, items: dict[tuple[str | None, str], int]) -> None:
        """
        Toplu (batch) paket motorundan gelen izinli bayt toplamlarını tek bir
        kilit ve tek `clock()` çağrısıyla işler (yüksek hızda kilit çekişmesini
        ~64x azaltır).
        """
        if not items:
            return
        now = self._clock()
        with self._lock:
            total_add = 0
            down_add = 0
            up_add = 0
            per_exe = self._per_exe
            for (exe_name, direction), num_bytes in items.items():
                if num_bytes <= 0:
                    continue
                total_add += num_bytes
                if exe_name:
                    if direction == DIR_DOWN:
                        down_add += num_bytes
                    else:
                        up_add += num_bytes
                    entry = per_exe.get(exe_name)
                    if entry is None:
                        entry = [0, 0, 0, now]
                        per_exe[exe_name] = entry
                    if direction == DIR_DOWN:
                        entry[0] += num_bytes
                    else:
                        entry[1] += num_bytes
                    entry[3] = now
            self._total_allowed_bytes += total_add
            self._total_down_bytes += down_add
            self._total_up_bytes += up_add
            if len(per_exe) > self.MAX_PER_EXE_ENTRIES:
                self._enforce_per_exe_cap_locked()

    def record_blocked(self, exe_name: str | None, num_bytes: int) -> None:
        """Düşürülen (DROP) paketi engellenen trafik sayacına ekler."""
        if num_bytes <= 0:
            return
        now = self._clock()
        with self._lock:
            self._total_blocked_bytes += num_bytes
            if exe_name:
                entry = self._per_exe.get(exe_name)
                if entry is None:
                    entry = [0, 0, 0, now]
                    self._per_exe[exe_name] = entry
                    if len(self._per_exe) > self.MAX_PER_EXE_ENTRIES:
                        self._enforce_per_exe_cap_locked()
                entry[2] += num_bytes
                entry[3] = now

    def add_external_allowed_bytes(self, num_bytes: int) -> None:
        """
        Uyku modunda WinDivert kapalıyken harcanan adaptör deltasını global
        harcanan veri sayacına ekler (oturum kotasının doğru kalması için).
        """
        if num_bytes > 0:
            with self._lock:
                self._total_allowed_bytes += int(num_bytes)

    def record_delayed(self, exe_name: str | None, num_bytes: int) -> None:
        """TokenBucket tarafından hızı kırpılıp geciktirilen (shaped) paketi sayar."""
        if num_bytes <= 0:
            return
        with self._lock:
            self._total_delayed_bytes += num_bytes

    def reset(self) -> None:
        """Oturum sayaçlarını temizce sıfırlar (anlık hız hesaplarını bozmaz)."""
        now = self._clock()
        with self._lock:
            self._total_allowed_bytes = 0
            self._total_down_bytes = 0
            self._total_up_bytes = 0
            self._total_blocked_bytes = 0
            self._total_delayed_bytes = 0
            self._per_exe.clear()
            self._prev_exe_bytes.clear()
            self._cached_rates.clear()
            self._prev_sample_time = now

    def totals(self) -> dict[str, int]:
        """Global harcanan, düşürülen ve hızı kırpılan toplam bayt değerlerini döndürür."""
        with self._lock:
            return {
                "allowed_bytes": self._total_allowed_bytes,
                "blocked_bytes": self._total_blocked_bytes,
                "delayed_bytes": self._total_delayed_bytes,
            }

    def total_directional_bytes(self) -> tuple[int, int]:
        """Yan etkisiz (`sample_rates` penceresini bozmadan) toplam `(down_bytes, up_bytes)` döndürür."""
        with self._lock:
            return self._total_down_bytes, self._total_up_bytes

    def sample_rates(self) -> dict[str, dict[str, float | int]]:
        """
        Bir önceki çağrıdan bu yana geçen süreye göre her uygulamanın anlık
        indirme/yükleme hızını (bayt/sn) ve oturum toplamlarını döndürür.

        UI/CLI bu metodu periyodik olarak (örn. 1–2 saniyede bir) çağırır.
        """
        now = self._clock()
        with self._lock:
            elapsed = now - self._prev_sample_time
            result: dict[str, dict[str, float | int]] = {}

            if elapsed >= 0.2:
                new_rates: dict[str, tuple[float, float]] = {}
                new_prev: dict[str, tuple[int, int]] = {}
                for exe, entry in self._per_exe.items():
                    down_total, up_total, blocked_total, _ = entry
                    # Yeni görülen sürecin ilk pencere hızı 0 yerine gerçek bayt/elapsed olsun
                    prev_down, prev_up = self._prev_exe_bytes.get(exe, (0, 0))
                    down_bps = max(0, down_total - prev_down) / elapsed
                    up_bps = max(0, up_total - prev_up) / elapsed
                    new_rates[exe] = (down_bps, up_bps)
                    new_prev[exe] = (down_total, up_total)
                    result[exe] = {
                        "down_bps": down_bps,
                        "up_bps": up_bps,
                        "down_bytes": down_total,
                        "up_bytes": up_total,
                        "blocked_bytes": blocked_total,
                    }
                self._cached_rates = new_rates
                self._prev_exe_bytes = new_prev
                self._prev_sample_time = now
                if len(self._per_exe) > 256:
                    cutoff = now - 600.0
                    for k in [e for e, ent in self._per_exe.items() if ent[3] < cutoff]:
                        self._per_exe.pop(k, None)
                        self._prev_exe_bytes.pop(k, None)
                        self._cached_rates.pop(k, None)
            else:
                for exe, entry in self._per_exe.items():
                    down_total, up_total, blocked_total, _ = entry
                    down_bps, up_bps = self._cached_rates.get(exe, (0.0, 0.0))
                    result[exe] = {
                        "down_bps": down_bps,
                        "up_bps": up_bps,
                        "down_bytes": down_total,
                        "up_bytes": up_total,
                        "blocked_bytes": blocked_total,
                    }

            return result

    def prune_stale(self, max_idle_s: float = 600.0) -> int:
        """Uzun süredir (varsayılan 10 dk) hiç trafiği olmayan kayıtları temizler."""
        cutoff = self._clock() - max_idle_s
        removed = 0
        with self._lock:
            stale = [exe for exe, entry in self._per_exe.items() if entry[3] < cutoff]
            for exe in stale:
                self._per_exe.pop(exe, None)
                self._prev_exe_bytes.pop(exe, None)
                self._cached_rates.pop(exe, None)
                removed += 1
        return removed


class QuotaTracker:
    """
    Opsiyonel oturum veri kotası yöneticisi.
    Belirlenen limitin %80 ve %100'üne ulaşıldığında her eşik için yalnızca
    bir kez uyarı olayı üretir.
    """

    def __init__(
        self,
        enabled: bool = False,
        limit_mb: int = 1024,
        warn_percents: list[int] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._enabled = bool(enabled)
        self._limit_bytes = max(1, int(limit_mb)) * 1024 * 1024
        self._warn_percents = sorted(warn_percents or [80, 100])
        self._triggered: set[int] = set()

    def reset(self) -> None:
        """Oturum sayaçları sıfırlandığında uyarı eşiklerinin yeniden tetiklenmesini sağlar."""
        with self._lock:
            self._triggered.clear()

    def configure(
        self,
        enabled: bool,
        limit_mb: int,
        warn_percents: list[int] | None = None,
    ) -> None:
        """Kota ayarları değiştiğinde eşikleri günceller."""
        with self._lock:
            new_limit_bytes = max(1, int(limit_mb)) * 1024 * 1024
            if new_limit_bytes != self._limit_bytes:
                # Limit değiştiyse eşik uyarılarını yeniden değerlendirmeye aç
                self._triggered.clear()
            self._enabled = bool(enabled)
            self._limit_bytes = new_limit_bytes
            if warn_percents is not None:
                self._warn_percents = sorted(warn_percents)

    def check(self, allowed_bytes: int) -> list[int]:
        """
        Harcanan veriye göre yeni aşılan eşik yüzdelerini döndürür.
        Aynı eşik bir daha dönmez (kullanıcıyı bildirim yağmuruna tutmaz).
        """
        with self._lock:
            if not self._enabled or self._limit_bytes <= 0:
                return []
            percent = (allowed_bytes / self._limit_bytes) * 100.0
            newly_hit: list[int] = []
            for threshold in self._warn_percents:
                if percent >= threshold and threshold not in self._triggered:
                    self._triggered.add(threshold)
                    newly_hit.append(threshold)
            return newly_hit

    def status(self, allowed_bytes: int) -> dict[str, Any]:
        """UI/CLI için kota özet durumunu döndürür."""
        with self._lock:
            used_mb = allowed_bytes / (1024 * 1024)
            limit_mb = self._limit_bytes / (1024 * 1024)
            percent = min(100.0, (allowed_bytes / self._limit_bytes) * 100.0) if self._limit_bytes > 0 else 0.0
            return {
                "enabled": self._enabled,
                "used_mb": round(used_mb, 2),
                "limit_mb": round(limit_mb, 2),
                "percent": round(percent, 1),
                "exceeded": self._enabled and allowed_bytes >= self._limit_bytes,
            }


class TimerManager:
    """
    Uygulama bazlı geçici izin zamanlayıcıları ve genel uyku modu zamanlayıcısı
    için tek bir arka plan thread'i kullanan hafif zamanlayıcı yöneticisi.

    Her timer için ayrı thread açmaz: tek bir min-heap + `Condition.wait(timeout)`
    yapısı kullanır; beklerken %0 CPU tüketir.
    """

    KIND_APP = "app"
    KIND_SLEEP = "sleep"

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._cond = threading.Condition()
        # (bitiş_zamanı, görev_id, tür, hedef, callback)
        self._heap: list[tuple[float, int, str, str, Callable[[], None]]] = []
        self._seq: int = 0

        # Aktif (iptal edilmemiş) görevlerin takibi ve TOCTOU karşıtı nesil sayaçları
        # exe_name -> (görev_id, bitiş_zamanı)
        self._active_app_timers: dict[str, tuple[int, float]] = {}
        self._app_gen: dict[str, int] = {}
        # (görev_id, bitiş_zamanı) veya None
        self._active_sleep_timer: tuple[int, float] | None = None
        self._sleep_gen: int = 0

        self._stop = False
        self._thread: threading.Thread | None = None

    def _maybe_compact_heap_locked(self) -> None:
        """İptal edilmiş bayat kayıtlar yığıldığında heap'i tek geçişte sıkıştırır."""
        active_count = len(self._active_app_timers) + (1 if self._active_sleep_timer else 0)
        if len(self._heap) <= max(64, active_count * 4):
            return
        kept: list[tuple[float, int, str, str, Callable[[], None]]] = []
        for item in self._heap:
            _, job_id, kind, target, _ = item
            if kind == self.KIND_APP:
                active = self._active_app_timers.get(target)
                if active is not None and active[0] == job_id:
                    kept.append(item)
            elif kind == self.KIND_SLEEP:
                active = self._active_sleep_timer
                if active is not None and active[0] == job_id:
                    kept.append(item)
        self._heap = kept
        heapq.heapify(self._heap)

    def start(self) -> None:
        """Zamanlayıcı arka plan thread'ini başlatır."""
        with self._cond:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop = False
            self._thread = threading.Thread(
                target=self._run_loop,
                name="FlowCap-TimerManager",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Tüm bekleyen zamanlayıcıları iptal edip thread'i temizce durdurur."""
        with self._cond:
            self._stop = True
            self._seq += 1
            self._sleep_gen = self._seq
            self._heap.clear()
            self._active_app_timers.clear()
            self._app_gen.clear()
            self._active_sleep_timer = None
            self._cond.notify_all()
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    # ------------------------------------------------------------------
    # Uygulama Bazlı Zamanlayıcı
    # ------------------------------------------------------------------
    def start_app_timer(
        self,
        exe_name: str,
        duration_seconds: float,
        on_expire: Callable[[], None],
    ) -> float:
        """
        Bir uygulama için geçici zamanlayıcı başlatır (varsa eskisini yeniler).
        Süre dolduğunda `on_expire()` çağrılır. Bitiş monotonic zamanını döndürür.
        """
        exe = exe_name.strip().lower()
        raw_dur = float(duration_seconds)
        if not math.isfinite(raw_dur):
            raise ValueError("Timer duration must be finite.")
        dur = max(0.01, raw_dur)
        with self._cond:
            if self._stop:
                return self._clock()
            self._seq += 1
            job_id = self._seq
            deadline = self._clock() + dur
            self._active_app_timers[exe] = (job_id, deadline)
            self._app_gen[exe] = job_id
            heapq.heappush(self._heap, (deadline, job_id, self.KIND_APP, exe, on_expire))
            self._maybe_compact_heap_locked()
            self._cond.notify_all()
            return deadline

    def cancel_app_timer(self, exe_name: str) -> bool:
        """Uygulama zamanlayıcısını iptal eder (kullanıcı durumu elle değiştirirse)."""
        exe = exe_name.strip().lower()
        with self._cond:
            self._seq += 1
            self._app_gen[exe] = self._seq
            removed = self._active_app_timers.pop(exe, None) is not None
            return removed

    def remaining_app_timers(self) -> dict[str, float]:
        """Aktif uygulama zamanlayıcılarının kalan sürelerini (saniye) döndürür."""
        now = self._clock()
        with self._cond:
            return {
                exe: max(0.0, deadline - now)
                for exe, (_, deadline) in self._active_app_timers.items()
            }

    # ------------------------------------------------------------------
    # Genel Uyku Modu Zamanlayıcısı
    # ------------------------------------------------------------------
    def start_sleep_timer(
        self,
        duration_seconds: float,
        on_expire: Callable[[], None],
    ) -> float:
        """Genel uyku modu zamanlayıcısı başlatır; süre bitince `on_expire` uyanır."""
        raw_dur = float(duration_seconds)
        if not math.isfinite(raw_dur):
            raise ValueError("Sleep timer duration must be finite.")
        dur = max(0.01, raw_dur)
        with self._cond:
            if self._stop:
                return self._clock()
            self._seq += 1
            job_id = self._seq
            deadline = self._clock() + dur
            self._active_sleep_timer = (job_id, deadline)
            self._sleep_gen = job_id
            heapq.heappush(self._heap, (deadline, job_id, self.KIND_SLEEP, "__sleep__", on_expire))
            self._maybe_compact_heap_locked()
            self._cond.notify_all()
            return deadline

    def cancel_sleep_timer(self) -> bool:
        """Aktif uyku zamanlayıcısını iptal eder (erken uyandırma)."""
        with self._cond:
            self._seq += 1
            self._sleep_gen = self._seq
            had = self._active_sleep_timer is not None
            self._active_sleep_timer = None
            return had

    def remaining_sleep_seconds(self) -> float | None:
        """Aktif uyku zamanlayıcısında kalan saniyeyi (yoksa None) döndürür."""
        with self._cond:
            if self._active_sleep_timer is None:
                return None
            return max(0.0, self._active_sleep_timer[1] - self._clock())

    # ------------------------------------------------------------------
    # Zamanlayıcı Döngüsü ve Test Yardımcı Adımı
    # ------------------------------------------------------------------
    def process_due(self) -> int:
        """
        Zamanı gelmiş tüm geçerli görevleri yürütür.
        Hem arka plan thread'i hem de sahte saatli birim testleri tarafından
        doğrudan çağrılabilir.
        """
        due_items: list[tuple[int, str, str, Callable[[], None]]] = []
        now = self._clock()

        with self._cond:
            if self._stop:
                return 0
            while self._heap and self._heap[0][0] <= now:
                _, job_id, kind, target, cb = heapq.heappop(self._heap)
                if kind == self.KIND_APP:
                    active = self._active_app_timers.get(target)
                    if active is not None and active[0] == job_id:
                        self._active_app_timers.pop(target, None)
                        due_items.append((job_id, kind, target, cb))
                elif kind == self.KIND_SLEEP:
                    active = self._active_sleep_timer
                    if active is not None and active[0] == job_id:
                        self._active_sleep_timer = None
                        due_items.append((job_id, kind, target, cb))

        executed = 0
        for job_id, kind, target, cb in due_items:
            # İptal/yenileme/durdurma anlık TOCTOU yarışı varsa eski geri çağırımı atla
            with self._cond:
                if self._stop:
                    break
                if kind == self.KIND_APP and self._app_gen.get(target) != job_id:
                    continue
                if kind == self.KIND_SLEEP and self._sleep_gen != job_id:
                    continue
            try:
                cb()
                executed += 1
            except Exception as exc:
                logger.warning("Zamanlayıcı geri çağırımı hata verdi: %s", exc)
        return executed

    def _run_loop(self) -> None:
        while True:
            with self._cond:
                if self._stop:
                    break
                if not self._heap:
                    self._cond.wait(timeout=1.0)
                    continue
                wait_s = self._heap[0][0] - self._clock()
                if wait_s > 0:
                    self._cond.wait(timeout=min(wait_s, 1.0))
                    continue

            self.process_due()

