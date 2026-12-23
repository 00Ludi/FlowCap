"""
FlowCap — Sabit Boyutlu Kategorize Olay Günlüğü (core/event_log.py)
===================================================================
Bu modül, FlowCap'in "Minimum Karar / Sıfır Pop-up" felsefesi doğrultusunda
arka planda yaptığı tüm otonom müdahaleleri kullanıcıyı rahatsız etmeden
3 ayrı kategoride bellekte tutar (PROJECT_SPEC §7 ve §8):

1. `CAT_PING` ("ping"):
   Dinamik AIMD Ping Kalkanı müdahaleleri ve nedensel suçlu tespiti kayıtları
   (örn. "steam.exe indirme patlaması -> 1.4 MB/s'ye frenlendi, ping 36 ms").
2. `CAT_UPLOAD` ("upload"):
   Arka plan sessiz upload frenleri, DNS/TLS SNI alan adı tespitleri ve
   kara liste (`TCP RST` / `Drop`) engelleme kayıtları.
3. `CAT_DISK` ("disk"):
   Arka planda yüksek hızda diske veri yazan süreçlerin kayıtları.

Bellek Güvenliği (Bounded Memory):
- Her kategori için `collections.deque(maxlen=200)` kullanılır.
- 201. kayıt geldiğinde en eski kayıt otomatik düşer; program günlerce açık
  kalsa bile RAM kullanımı asla sınırsız büyümez.
- Aynı olayın saniyede onlarca kez tekrarlanıp günlüğü kirletmesini önlemek
  için anahtar bazlı bekleme süresi (`dedup_key` + `cooldown_s`) desteklenir.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
import logging
import threading
import time
from typing import Any, Callable

logger = logging.getLogger("flowcap.event_log")

# ---------------------------------------------------------------------------
# Günlük Kategori Sabitleri (UI'daki 3 sekmeyle birebir eşleşir)
# ---------------------------------------------------------------------------
CAT_PING: str = "ping"      # Ping Kalkanı & AIMD suçlu tespiti
CAT_UPLOAD: str = "upload"  # Arka Plan Upload / SNI / Kara Liste
CAT_DISK: str = "disk"      # Yüksek Disk Yazma (Disk I/O)

VALID_CATEGORIES: frozenset[str] = frozenset({CAT_PING, CAT_UPLOAD, CAT_DISK})

# Kategori başına bellek içi maksimum kayıt sayısı (PROJECT_SPEC §8)
DEFAULT_MAX_EVENTS_PER_CATEGORY: int = 200


@dataclass(frozen=True, slots=True)
class LogEvent:
    """
    Tek bir olay kaydını temsil eden değişmez (immutable) hafif veri yapısı.
    UI tablosu ve CLI konsolu doğrudan bu alanları okur.
    """

    event_id: int
    timestamp: float
    time_str: str
    category: str
    message: str
    exe: str | None = None
    domain: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


class EventLog:
    """
    Thread-güvenli, sabit boyutlu, 3 kategorili merkezi olay günlüğü.

    Kullanım:
        ev_log = EventLog()
        ev_log.add(
            CAT_UPLOAD,
            "Kara liste engeli (TCP RST)",
            exe="curl.exe",
            domain="example.com",
            dedup_key="block:curl.exe:example.com",
            cooldown_s=10.0,
        )
    """

    def __init__(
        self,
        max_per_category: int = DEFAULT_MAX_EVENTS_PER_CATEGORY,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._max_len = max(10, int(max_per_category))
        self._clock = clock
        self._dedup_clock = time.monotonic if clock is time.time else clock
        self._lock = threading.Lock()
        self._seq: int = 0

        # Her kategori için ayrı sabit boyutlu halka kuyruk (bounded deque)
        self._buckets: dict[str, deque[LogEvent]] = {
            CAT_PING: deque(maxlen=self._max_len),
            CAT_UPLOAD: deque(maxlen=self._max_len),
            CAT_DISK: deque(maxlen=self._max_len),
        }

        # Tekrarlı olay bastırma tablosu (sabit üst sınırlı LRU): (cat, dedup_key) -> monotonic_ts
        self._last_dedup: OrderedDict[tuple[str, str], float] = OrderedDict()

        # UI güncellemeleri için dinleyici listesi
        self._listeners: list[Callable[[LogEvent], None]] = []

    def add(
        self,
        category: str,
        message: str,
        *,
        exe: str | None = None,
        domain: str | None = None,
        details: dict[str, Any] | None = None,
        dedup_key: str | None = None,
        cooldown_s: float = 0.0,
    ) -> LogEvent | None:
        """
        Belirtilen kategoriye yeni bir olay ekler.

        - `dedup_key` ve `cooldown_s > 0` verilmişse, aynı anahtarla bu süre
          dolmadan gelen tekrar kayıtları bastırılır ve `None` döner (örneğin
          saniyede 30 paket engellenirken günlüğe tek satır yazılması için).
        """
        cat = category.strip().lower()
        if cat not in VALID_CATEGORIES:
            raise ValueError(f"Geçersiz olay kategorisi: {category!r}")

        now = self._clock()
        dedup_now = self._dedup_clock()
        exe_norm = exe.strip().lower() if exe and exe.strip() else None
        dom_norm = domain.strip().lower() if domain and domain.strip() else None

        with self._lock:
            # Tekrarlı olay bastırma (NTP saat atlamasına bağışık monotonik saat + sabit 1000 LRU)
            if dedup_key and cooldown_s > 0:
                dk = (cat, dedup_key)
                last_ts = self._last_dedup.get(dk)
                if last_ts is not None and (dedup_now - last_ts) < cooldown_s:
                    return None
                self._last_dedup[dk] = dedup_now
                self._last_dedup.move_to_end(dk)
                while len(self._last_dedup) > 1000:
                    self._last_dedup.popitem(last=False)

            self._seq += 1
            time_str = datetime.fromtimestamp(now).strftime("%H:%M:%S")
            event = LogEvent(
                event_id=self._seq,
                timestamp=now,
                time_str=time_str,
                category=cat,
                message=str(message),
                exe=exe_norm,
                domain=dom_norm,
                details=dict(details) if details else {},
            )
            self._buckets[cat].append(event)
            listeners = list(self._listeners)

        # Dosya loguna da bilgi satırı düş (sınırlı RotatingFileHandler)
        logger.info(
            "[%s] exe=%s domain=%s | %s",
            cat.upper(),
            exe_norm or "-",
            dom_norm or "-",
            message,
        )

        # Kilit dışında UI / konsol dinleyicilerini bilgilendir
        for cb in listeners:
            try:
                cb(event)
            except Exception as exc:
                logger.debug("EventLog dinleyici hatası: %s", exc)

        return event

    def recent(
        self,
        category: str | None = None,
        limit: int = 50,
    ) -> list[LogEvent]:
        """
        Olayları **en yeniden en eskiye** doğru sıralı olarak döndürür.
        `category` None ise tüm kategorileri birleştirip zaman sırasıyla verir.
        """
        max_items = max(1, int(limit))
        with self._lock:
            if category is not None:
                cat = category.strip().lower()
                if cat not in VALID_CATEGORIES:
                    return []
                items = list(self._buckets[cat])
                items.reverse()
                return items[:max_items]

            # Tüm kategorileri birleştir ve event_id'ye göre yeniden eskiye sırala
            combined: list[LogEvent] = []
            for dq in self._buckets.values():
                combined.extend(dq)

        combined.sort(key=lambda e: e.event_id, reverse=True)
        return combined[:max_items]

    def counts(self) -> dict[str, int]:
        """Her kategorideki mevcut olay sayısını döndürür."""
        with self._lock:
            return {cat: len(dq) for cat, dq in self._buckets.items()}

    def clear(self, category: str | None = None) -> None:
        """Belirli bir kategoriyi veya tüm günlüğü temizler."""
        with self._lock:
            if category is not None:
                cat = category.strip().lower()
                if cat in self._buckets:
                    self._buckets[cat].clear()
                    for dk in [k for k in self._last_dedup if k[0] == cat]:
                        self._last_dedup.pop(dk, None)
            else:
                for dq in self._buckets.values():
                    dq.clear()
                self._last_dedup.clear()

    def subscribe(self, callback: Callable[[LogEvent], None]) -> None:
        """Yeni olay eklendiğinde çağrılacak dinleyiciyi kaydeder."""
        with self._lock:
            if callback not in self._listeners:
                self._listeners.append(callback)

    def unsubscribe(self, callback: Callable[[LogEvent], None]) -> None:
        """Kayıtlı dinleyiciyi kaldırır."""
        with self._lock:
            if callback in self._listeners:
                self._listeners.remove(callback)
