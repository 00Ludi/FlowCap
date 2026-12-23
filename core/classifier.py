"""
FlowCap — Sıfır Ayarlı Trafik Sınıflandırıcı (core/classifier.py)
=================================================================
Kullanıcıya tek tek VIP listesi yaptırmak yerine ("Minimum Karar" felsefesi),
her uygulamanın (`.exe`) son birkaç saniyedeki paket imzasına bakarak trafiği
otomatik olarak 3 sınıfa ayırır (PROJECT_SPEC §4B, §6 ve §8):

1. `CLASS_REALTIME` ("realtime" — **Oyun / Toplantı — Otomatik VIP**):
   - Küçük ortalama paket boyutu (`< 400 byte`), düzenli yüksek paket sıklığı
     (`>= 20 PPS`), ağırlıklı UDP (`>= %60`) ve çift yönlü akış (online oyunlar,
     Discord / Zoom / Meet sesli görüşmeleri).
   - Ayrıca yüksek kaliteli görüntülü toplantıları (orta boy UDP paketleri ama
     güçlü çift yönlü kamera/mikrofon akışı) tek yönlü QUIC video indirmelerinden
     ayırt etmek için çift yönlü bayt/PPS simetrisini kontrol eder.

2. `CLASS_BULK` ("bulk" — **Yığın Trafik — Frenlenebilir**):
   - İndirme veya yükleme yönünde MTU'ya yakın büyük ortalama paket boyutu
     (`>= 1000 byte`) ve yüksek bant genişliği (`>= 200 KB/s`).
   - TCP indirmelerinde karşı yönde giden küçük `ACK` paketlerinin ortalamayı
     yapay olarak düşürmemesi için paket boyutu **her yön için ayrı** hesaplanır.

3. `CLASS_NORMAL` ("normal" — **Normal / Belirsiz**):
   - Eşik altındaki günlük web gezintisi, mesajlaşma veya boşta bekleyen
     uygulamalar (Wi-Fi modunda dokunulmaz).

Performans ve Kararlılık İlkeleri:
- **O(1) Sıcak Yol:** `record()` her pakette yalnızca bellek içi tam sayı
  sayaçlarını ve 250 ms'lik sabit 8 dilimli halka tamponu günceller.
- **O(1) Kilitsiz Okuma:** `get_class(exe)` atomik sözlük referansı okur.
- **Histerezis & Yapışkanlık (Anti-Flicker):** Kısa sayfa yüklemelerinin yanlışlıkla
  "Yığın" sayılmaması için 2 ardışık pencere onayı (çok yüksek patlamalarda anında
  geçiş) ve trafik duraksamalarında etiketin titrememesi için tutma süresi
  (`bulk_hold_s = 10s`, `realtime_hold_s = 6s`) uygulanır.
- **Suçlu Tespiti Hazırlığı:** 8 × 250 ms = 2 saniyelik halka tampon sayesinde
  Faz C (`ping_shield.py`), ping sıçradığı anda son 500 ms'de en sert hız
  artışı yapan Yığın `.exe`'yi nedensel olarak tespit edebilir.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable

from config import ConfigStore

logger = logging.getLogger("flowcap.classifier")

# ---------------------------------------------------------------------------
# Trafik Sınıfı Sabitleri ve Kullanıcı Dostu Türkçe Etiketler
# ---------------------------------------------------------------------------
CLASS_REALTIME: str = "realtime"  # Otomatik VIP (Oyun / Sesli-Görüntülü Toplantı)
CLASS_BULK: str = "bulk"          # Frenlenebilir Yığın (İndirme / Bulut Yedekleme)
CLASS_NORMAL: str = "normal"      # Düşük hacimli standart trafik

CLASS_LABELS_EN: dict[str, str] = {
    CLASS_REALTIME: "Game/Call",
    CLASS_BULK: "Bulk",
    CLASS_NORMAL: "Normal",
}
# Geriye dönük uyumluluk takma adı
CLASS_LABELS_TR = CLASS_LABELS_EN

# Bellek sınırı sabitleri (PROJECT_SPEC §8)
RING_SLICE_SECONDS: float = 0.25
RING_SLICE_COUNT: int = 8  # 8 x 250 ms = 2.0 saniyelik kayan pencere
MAX_TRACKED_EXES: int = 512


class _ExeTrafficState:
    """
    Tek bir `.exe` için pencere sayaçlarını, histerezis durumunu ve 250 ms
    dilimli halka tamponunu tutan hafif iç yapı (`__slots__` ile düşük RAM).
    """

    __slots__ = (
        "down_pkts",
        "up_pkts",
        "down_bytes",
        "up_bytes",
        "udp_pkts",
        "last_seen",
        "current_class",
        "pending_class",
        "pending_streak",
        "hold_until",
        "ring_down_bytes",
        "ring_up_bytes",
        "ring_head_idx",
        "last_metrics",
    )

    def __init__(self, now: float, slice_idx: int) -> None:
        self.down_pkts: int = 0
        self.up_pkts: int = 0
        self.down_bytes: int = 0
        self.up_bytes: int = 0
        self.udp_pkts: int = 0
        self.last_seen: float = now

        # Etkin etiket ve titreme önleyici (hysteresis) durum alanları
        self.current_class: str = CLASS_NORMAL
        self.pending_class: str = CLASS_NORMAL
        self.pending_streak: int = 0
        self.hold_until: float = 0.0

        # 8 x 250 ms = 2.0 sn yön bazlı halka tampon (suçlu tespiti + son 1 sn Yığın hızı)
        self.ring_down_bytes: list[int] = [0] * RING_SLICE_COUNT
        self.ring_up_bytes: list[int] = [0] * RING_SLICE_COUNT
        self.ring_head_idx: int = slice_idx

        # Son değerlendirilen pencere metrikleri (UI / tanı için)
        self.last_metrics: dict[str, float] = {
            "pps": 0.0,
            "down_kbps": 0.0,
            "up_kbps": 0.0,
            "avg_bytes": 0.0,
            "udp_ratio": 0.0,
        }

    def advance_ring(self, target_slice_idx: int) -> None:
        """Zaman ilerledikçe halka tampondaki eski 250 ms dilimlerini sıfırlar."""
        delta = target_slice_idx - self.ring_head_idx
        if delta <= 0:
            return
        if delta >= RING_SLICE_COUNT:
            for i in range(RING_SLICE_COUNT):
                self.ring_down_bytes[i] = 0
                self.ring_up_bytes[i] = 0
        else:
            for step in range(1, delta + 1):
                slot = (self.ring_head_idx + step) % RING_SLICE_COUNT
                self.ring_down_bytes[slot] = 0
                self.ring_up_bytes[slot] = 0
        self.ring_head_idx = target_slice_idx


class TrafficClassifier:
    """
    Paket imzasına dayalı sıfır ayarlı trafik sınıflandırıcısı.

    - Paket motoru her pakette `record(...)` çağırır (O(1)).
    - Arka plan thread'i her 2 saniyede bir `evaluate_window()` çalıştırarak
      uygulamaların `realtime` / `bulk` / `normal` etiketlerini günceller.
    - `PolicyEngine` sıcak yolda `get_class(exe)` ile kilitsiz O(1) okuma yapar.
    """

    def __init__(
        self,
        config: ConfigStore | None = None,
        *,
        window_s: float = 2.0,
        realtime_max_avg_bytes: int = 400,
        realtime_min_pps: int = 20,
        bulk_min_avg_bytes: int = 1000,
        bulk_min_kbps: int = 200,
        bulk_hold_s: float = 10.0,
        realtime_hold_s: float = 6.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._clock = clock
        self._window_s = max(0.5, float(window_s))
        self._bulk_hold_s = max(0.0, float(bulk_hold_s))
        self._realtime_hold_s = max(0.0, float(realtime_hold_s))

        # Yapılandırılabilir eşikler
        self._realtime_max_avg_bytes = int(realtime_max_avg_bytes)
        self._realtime_min_pps = int(realtime_min_pps)
        self._bulk_min_avg_bytes = int(bulk_min_avg_bytes)
        self._bulk_min_kbps = int(bulk_min_kbps)

        self._lock = threading.Lock()
        self._states: dict[str, _ExeTrafficState] = {}
        self._last_eval_time: float = self._clock()

        # Sıcak yol için atomik salt-okunur sözlük: exe -> class_str
        self._labels_snapshot: dict[str, str] = {}

        # Arka plan değerlendirme thread'i
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        if config is not None:
            self._apply_config(config.snapshot())
            config.subscribe(self._apply_config)

    def _apply_config(self, snap: dict[str, Any]) -> None:
        cls_cfg = snap.get("classifier", {})
        with self._lock:
            self._realtime_max_avg_bytes = int(cls_cfg.get("realtime_max_avg_bytes", 400))
            self._realtime_min_pps = int(cls_cfg.get("realtime_min_pps", 20))
            self._bulk_min_avg_bytes = int(cls_cfg.get("bulk_min_avg_bytes", 1000))
            self._bulk_min_kbps = int(cls_cfg.get("bulk_min_kbps", 200))

    # ------------------------------------------------------------------
    # Yaşam Döngüsü (Start / Stop)
    # ------------------------------------------------------------------
    def start(self) -> None:
        """2 saniyelik periyodik sınıflandırma thread'ini başlatır."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._last_eval_time = self._clock()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="FlowCap-Classifier",
            daemon=True,
        )
        self._thread.start()
        logger.info("TrafficClassifier başlatıldı (pencere=%.1fs).", self._window_s)

    def stop(self, timeout: float = 2.0) -> None:
        """Arka plan sınıflandırma thread'ini temizce durdurur ve bayat durumları temizler."""
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        with self._lock:
            self._states.clear()
            self._labels_snapshot = {}
        logger.info("TrafficClassifier durduruldu.")

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=self._window_s)
            if self._stop_event.is_set():
                break
            try:
                self.evaluate_window()
            except Exception as exc:
                logger.warning("Sınıflandırma pencere hatası: %s", exc)

    # ------------------------------------------------------------------
    # Sıcak Yol: Paket Kaydı ve O(1) Sınıf Sorgusu
    # ------------------------------------------------------------------
    def record(
        self,
        exe_name: str,
        direction: str,
        packet_len: int,
        *,
        is_udp: bool = False,
    ) -> None:
        """
        Paket motoru tarafından her pakette çağrılır (O(1) bellek içi toplama).
        `direction`: `"down"` veya `"up"`.
        """
        if not exe_name or packet_len <= 0:
            return
        exe = exe_name.strip().lower()
        if not exe:
            return
        now = self._clock()
        slice_idx = int(now / RING_SLICE_SECONDS)

        with self._lock:
            st = self._states.get(exe)
            if st is None:
                if len(self._states) >= MAX_TRACKED_EXES:
                    self._prune_oldest_locked(now)
                st = _ExeTrafficState(now, slice_idx)
                self._states[exe] = st

            st.last_seen = now
            if direction == "down":
                st.down_pkts += 1
                st.down_bytes += packet_len
            else:
                st.up_pkts += 1
                st.up_bytes += packet_len

            if is_udp:
                st.udp_pkts += 1

            # 250 ms yön bazlı halka tampon güncellemesi
            st.advance_ring(slice_idx)
            slot = slice_idx % RING_SLICE_COUNT
            if direction == "down":
                st.ring_down_bytes[slot] += packet_len
            else:
                st.ring_up_bytes[slot] += packet_len

    def record_batch(self, items: dict[str, list[int]]) -> None:
        """
        Toplu (batch) paket motorundan gelen uygulama bazlı paket/bayt
        özetlerini (`exe -> [down_pkts, down_bytes, up_pkts, up_bytes, udp_pkts]`)
        tek kilit ve tek `clock()` çağrısıyla kaydeder.
        """
        if not items:
            return
        now = self._clock()
        slice_idx = int(now / RING_SLICE_SECONDS)
        slot = slice_idx % RING_SLICE_COUNT

        with self._lock:
            states = self._states
            for exe_raw, vals in items.items():
                if not exe_raw:
                    continue
                exe = exe_raw.strip().lower()
                if not exe:
                    continue
                d_pkts, d_bytes, u_pkts, u_bytes, udp_pkts = vals
                if d_pkts <= 0 and u_pkts <= 0:
                    continue

                st = states.get(exe)
                if st is None:
                    if len(states) >= MAX_TRACKED_EXES:
                        self._prune_oldest_locked(now)
                    st = _ExeTrafficState(now, slice_idx)
                    states[exe] = st

                st.last_seen = now
                st.down_pkts += d_pkts
                st.down_bytes += d_bytes
                st.up_pkts += u_pkts
                st.up_bytes += u_bytes
                st.udp_pkts += udp_pkts

                st.advance_ring(slice_idx)
                if d_bytes > 0:
                    st.ring_down_bytes[slot] += d_bytes
                if u_bytes > 0:
                    st.ring_up_bytes[slot] += u_bytes

    def get_class(self, exe_name: str) -> str:
        """
        Sıcak yolda çağrılır (O(1), kilitsiz).
        Uygulamanın güncel otomatik sınıfını (`realtime` | `bulk` | `normal`) döndürür.
        """
        if not exe_name:
            return CLASS_NORMAL
        return self._labels_snapshot.get(exe_name.lower(), CLASS_NORMAL)

    def has_realtime_active(self, predicate: Callable[[str], bool] | None = None) -> bool:
        """Kilitsiz O(N) taramayla aktif `Game/Call` uygulaması var mı kontrol eder (snapshot kopyalamaz)."""
        snap = self._labels_snapshot
        for exe, cls in snap.items():
            if cls == CLASS_REALTIME:
                if predicate is None or predicate(exe):
                    return True
        return False

    @staticmethod
    def label_en(traffic_class: str) -> str:
        """Sınıf kodunu UI/CLI gösterimi için İngilizce etikete çevirir."""
        return CLASS_LABELS_EN.get(traffic_class, "Normal")

    @staticmethod
    def label_tr(traffic_class: str) -> str:
        """Geriye dönük uyumluluk için `label_en` yönlendirmesi."""
        return TrafficClassifier.label_en(traffic_class)

    # ------------------------------------------------------------------
    # Pencere Değerlendirme ve Sınıflandırma Algoritması (Her 2 sn)
    # ------------------------------------------------------------------
    def _classify_raw_window(
        self,
        *,
        down_pkts: int,
        up_pkts: int,
        down_bytes: int,
        up_bytes: int,
        udp_pkts: int,
        elapsed_s: float,
        currently_bulk: bool = False,
    ) -> tuple[str, bool, dict[str, float]]:
        """
        Tek bir zaman penceresindeki sayaçlardan ham trafik sınıfını üretir.
        Dönüş: `(ham_sınıf, ani_büyük_patlama_mı, metrikler_özeti)`.
        """
        total_pkts = down_pkts + up_pkts
        total_bytes = down_bytes + up_bytes

        if total_pkts == 0 or elapsed_s <= 0:
            return CLASS_NORMAL, False, {
                "pps": 0.0,
                "down_kbps": 0.0,
                "up_kbps": 0.0,
                "avg_bytes": 0.0,
                "udp_ratio": 0.0,
            }

        pps = total_pkts / elapsed_s
        avg_bytes = total_bytes / total_pkts
        udp_ratio = udp_pkts / total_pkts
        down_kbps = (down_bytes / 1024.0) / elapsed_s
        up_kbps = (up_bytes / 1024.0) / elapsed_s
        total_kbps = down_kbps + up_kbps

        metrics = {
            "pps": round(pps, 1),
            "down_kbps": round(down_kbps, 1),
            "up_kbps": round(up_kbps, 1),
            "avg_bytes": round(avg_bytes, 1),
            "udp_ratio": round(udp_ratio, 2),
        }

        max_dir_pkts = max(down_pkts, up_pkts)
        min_dir_pkts = min(down_pkts, up_pkts)
        pkt_symmetry = (min_dir_pkts / max_dir_pkts) if max_dir_pkts > 0 else 0.0

        max_dir_bytes = max(down_bytes, up_bytes)
        min_dir_bytes = min(down_bytes, up_bytes)
        byte_symmetry = (min_dir_bytes / max_dir_bytes) if max_dir_bytes > 0 else 0.0

        # --- 1. Gerçek Zamanlı (Oyun / Sesli & Görüntülü Toplantı) ---
        # A) Klasik oyun ve sesli görüşme imzası: küçük paketler, yüksek PPS,
        #    ağırlıklı UDP, çift yönlü paket akışı, makul bant genişliği (<1.5 MB/s).
        is_voice_or_game = (
            avg_bytes <= self._realtime_max_avg_bytes
            and pps >= self._realtime_min_pps
            and udp_ratio >= 0.60
            and pkt_symmetry >= 0.15
            and total_kbps < 1536.0
        )

        # B) Görüntülü toplantı (Zoom / Meet / Discord kamera paylaşımı):
        #    Paketler video kareleri nedeniyle 400 B üstüne çıkabilir ancak
        #    BitTorrent uTP (~1350-1450 B tam MTU) ile karışmaması için
        #    `avg_bytes <= 1050` ve `total_kbps < 1536` üst sınırları korunur.
        down_pps = down_pkts / elapsed_s
        up_pps = up_pkts / elapsed_s
        is_video_call = (
            udp_ratio >= 0.60
            and avg_bytes <= 1050.0
            and down_pps >= self._realtime_min_pps
            and up_pps >= max(12.0, self._realtime_min_pps * 0.6)
            and byte_symmetry >= 0.12
            and total_kbps < 1536.0
        )

        if is_voice_or_game or is_video_call:
            return CLASS_REALTIME, False, metrics

        # --- 2. Yığın Trafik (İndirme / Güncelleme / Bulut Yedekleme) ---
        # Her yönün ortalama paket boyutu kendi içinde ölçülür (karşı yöndeki
        # küçük TCP ACK paketleri indirme paket ortalamasını düşürmesin diye).
        #
        # Schmitt-Trigger çıkış histerezisi:
        # - Giriş eşiği: >= 200 KB/s ve >= 1000 B (normal gezinme Yığın sayılmaz)
        # - Kalış eşiği (`currently_bulk=True`): >= 60 KB/s ve >= 800 B!
        #   Böylece PingShield bir indirmeyi 100 KB/s tabanına frenlediğinde
        #   uygulama Yığın etiketinden düşüp frenden kaçmaz (15 sn ping-pong biter!).
        down_avg = (down_bytes / down_pkts) if down_pkts > 0 else 0.0
        up_avg = (up_bytes / up_pkts) if up_pkts > 0 else 0.0

        min_kbps = min(self._bulk_min_kbps * 0.30, 60.0) if currently_bulk else float(self._bulk_min_kbps)
        min_avg = (self._bulk_min_avg_bytes * 0.80) if currently_bulk else float(self._bulk_min_avg_bytes)

        is_down_bulk = down_kbps >= min_kbps and down_avg >= min_avg
        is_up_bulk = up_kbps >= min_kbps and up_avg >= min_avg

        if is_down_bulk or is_up_bulk:
            # Çok sert patlamalarda (>= 3x giriş eşiği, örn. >= 600 KB/s) 2. pencereyi
            # beklemeden hemen Yığın etiketine geç ki Ping Kalkanı gecikmesin.
            heavy_burst = max(down_kbps, up_kbps) >= (self._bulk_min_kbps * 3.0)
            return CLASS_BULK, heavy_burst, metrics

        return CLASS_NORMAL, False, metrics

    def evaluate_window(self) -> dict[str, str]:
        """
        Son penceredeki tüm uygulama sayaçlarını değerlendirir, histerezis ve
        tutma süresi (hold) kurallarını uygulayıp yeni etiket sözlüğünü yayınlar.
        """
        now = self._clock()
        with self._lock:
            elapsed = now - self._last_eval_time
            # Windows S3 uyku dönüşünde çok uzun `elapsed` hızı sıfırlamasın
            if elapsed <= 0.05 or elapsed > (self._window_s * 5.0):
                elapsed = self._window_s
            self._last_eval_time = now

            # Uzun süredir (10 dk) hiç paketi görülmeyen süreçleri temizle
            idle_cutoff = now - 600.0
            stale_exes = [exe for exe, st in self._states.items() if st.last_seen < idle_cutoff]
            for exe in stale_exes:
                self._states.pop(exe, None)

            new_labels: dict[str, str] = {}

            for exe, st in self._states.items():
                raw_cls, heavy_burst, metrics = self._classify_raw_window(
                    down_pkts=st.down_pkts,
                    up_pkts=st.up_pkts,
                    down_bytes=st.down_bytes,
                    up_bytes=st.up_bytes,
                    udp_pkts=st.udp_pkts,
                    elapsed_s=elapsed,
                    currently_bulk=(st.current_class == CLASS_BULK),
                )
                st.last_metrics = metrics

                # Pencere sayaçlarını bir sonraki 2 sn için sıfırla
                st.down_pkts = 0
                st.up_pkts = 0
                st.down_bytes = 0
                st.up_bytes = 0
                st.udp_pkts = 0

                # --- Histerezis & Yapışkanlık (Anti-Flicker) ---
                if raw_cls == st.current_class:
                    st.pending_class = raw_cls
                    st.pending_streak = 0
                    if raw_cls == CLASS_BULK:
                        st.hold_until = now + self._bulk_hold_s
                    elif raw_cls == CLASS_REALTIME:
                        st.hold_until = now + self._realtime_hold_s
                elif raw_cls != CLASS_NORMAL:
                    # Aktif Oyun/Toplantı (`CLASS_REALTIME`) `hold_until` süresi dolmadan
                    # tek bir indirme patlamasıyla `CLASS_BULK`'a düşürülmez!
                    if st.current_class == CLASS_REALTIME and raw_cls == CLASS_BULK and now < st.hold_until:
                        st.pending_streak = 0
                    else:
                        if st.pending_class == raw_cls:
                            st.pending_streak += 1
                        else:
                            st.pending_class = raw_cls
                            st.pending_streak = 1

                        # Ani büyük yığın patlamasında 1 pencerede, normalde 2 pencerede onayla
                        needed = 1 if (raw_cls == CLASS_BULK and heavy_burst) else 2
                        if st.pending_streak >= needed:
                            st.current_class = raw_cls
                            st.pending_streak = 0
                            st.hold_until = now + (
                                self._bulk_hold_s if raw_cls == CLASS_BULK else self._realtime_hold_s
                            )
                else:
                    # raw_cls == CLASS_NORMAL: tutma süresi dolmadıysa mevcut etiketi koru
                    st.pending_class = CLASS_NORMAL
                    st.pending_streak = 0
                    if now >= st.hold_until:
                        st.current_class = CLASS_NORMAL

                new_labels[exe] = st.current_class

            self._labels_snapshot = new_labels
            return dict(new_labels)

    def fast_track_burst_exes(
        self,
        *,
        min_rate_bps: float = 1_200_000.0,
        min_avg_bytes: int = 1000,
    ) -> list[str]:
        """
        500 ms Halka Tampon Hızlı Yığın Terfisi (Ping Kalkanı Tepki Hızlandırma):
        Normal 2.0 saniyelik `evaluate_window()` döngüsünü beklemeden, son 500 ms'de
        `>= min_rate_bps` (varsayılan ~10 Mbps) hızında büyük MTU paketleriyle
        (`>= 1000 B`) ani indirme/yükleme başlatan `CLASS_NORMAL` süreçleri anında
        `CLASS_BULK` etiketine terfi ettirir.

        Güvenlik kuralları:
        - Aktif `CLASS_REALTIME` (oyun / sesli-görüntülü toplantı) süreçleri
          `hold_until` dolmadan ASLA `CLASS_BULK`'a düşürülmez.
        - Küçük paketli trafik (DNS/VoIP/oyun) `avg_bytes >= min_avg_bytes`
          şartı nedeniyle asla yanlış terfi almaz.
        """
        now = self._clock()
        cur_slice = int(now / RING_SLICE_SECONDS)
        eff_min_avg = float(max(min_avg_bytes, self._bulk_min_avg_bytes))
        eff_min_rate = max(float(min_rate_bps), self._bulk_min_kbps * 1024.0)
        promoted: list[str] = []

        with self._lock:
            for exe, st in self._states.items():
                if st.current_class == CLASS_BULK:
                    continue
                if st.current_class == CLASS_REALTIME and now < st.hold_until:
                    continue

                # Yeni başlayan yüksek bit hızlı UDP görüntülü arama (Zoom/Discord/Meet) veya
                # UDP oyun henüz REALTIME etiketi almadan 500 ms'de yanlışlıkla Bulk olmasın!
                total_pkts = st.down_pkts + st.up_pkts
                if total_pkts >= 8 and (st.udp_pkts / total_pkts) >= 0.60:
                    continue

                st.advance_ring(cur_slice)
                s0 = cur_slice % RING_SLICE_COUNT
                s1 = (cur_slice - 1) % RING_SLICE_COUNT
                s2 = (cur_slice - 2) % RING_SLICE_COUNT

                d_bytes = max(
                    st.ring_down_bytes[s0] + st.ring_down_bytes[s1],
                    st.ring_down_bytes[s1] + st.ring_down_bytes[s2],
                )
                u_bytes = max(
                    st.ring_up_bytes[s0] + st.ring_up_bytes[s1],
                    st.ring_up_bytes[s1] + st.ring_up_bytes[s2],
                )
                down_bps = d_bytes / (2 * RING_SLICE_SECONDS)
                up_bps = u_bytes / (2 * RING_SLICE_SECONDS)

                if down_bps < eff_min_rate and up_bps < eff_min_rate:
                    continue

                # Her yönün ortalama paket boyutunu güncel pencereden doğrula (bayat last_metrics
                # veya 4 paketlik anlık web yüklemesi sahte Yığın terfisi üretmesin)
                down_avg = (st.down_bytes / st.down_pkts) if st.down_pkts >= 12 else 0.0
                up_avg = (st.up_bytes / st.up_pkts) if st.up_pkts >= 12 else 0.0

                is_fast_down = down_bps >= eff_min_rate and down_avg >= eff_min_avg
                is_fast_up = up_bps >= eff_min_rate and up_avg >= eff_min_avg
                if not (is_fast_down or is_fast_up):
                    continue

                st.current_class = CLASS_BULK
                st.pending_class = CLASS_BULK
                st.pending_streak = 0
                st.hold_until = now + self._bulk_hold_s
                promoted.append(exe)

            if promoted:
                updated = dict(self._labels_snapshot)
                for exe in promoted:
                    updated[exe] = CLASS_BULK
                self._labels_snapshot = updated

        return promoted

    # ------------------------------------------------------------------
    # Suçlu Tespiti (Faz C Ping Shield) ve Tanı Snapshot API'si
    # ------------------------------------------------------------------
    def burst_attribution_candidates(
        self,
        eligible_filter: Callable[[str], bool] | None = None,
    ) -> list[tuple[str, float, float, float]]:
        """
        Son 2 saniyelik (8 x 250 ms) halka tamponu inceleyerek her uygulamanın:
        `(exe_name, son_500ms_bps, önceki_1500ms_bps, artış_deltası_bps)`
        listesini en keskin artıştan başlayarak sıralı döndürür (Faz C).

        `eligible_filter` verilirse yalnızca bu filtreden geçen uygulamalar
        (örn. manuel VIP olmayan `AUTO` + `Yığın` uygulamaları) değerlendirilir.
        """
        now = self._clock()
        cur_slice = int(now / RING_SLICE_SECONDS)
        results: list[tuple[str, float, float, float]] = []

        with self._lock:
            for exe, st in self._states.items():
                if eligible_filter is not None and not eligible_filter(exe):
                    continue
                st.advance_ring(cur_slice)
                # Son 500 ms (s0+s1 ile son tamamlanmış s1+s2 arasından büyük olan — dilim sınırında %50 düşüşü önler)
                s0 = cur_slice % RING_SLICE_COUNT
                s1 = (cur_slice - 1) % RING_SLICE_COUNT
                s2 = (cur_slice - 2) % RING_SLICE_COUNT
                b0 = st.ring_down_bytes[s0] + st.ring_up_bytes[s0]
                b1 = st.ring_down_bytes[s1] + st.ring_up_bytes[s1]
                b2 = st.ring_down_bytes[s2] + st.ring_up_bytes[s2]
                recent_bytes = max(b0 + b1, b1 + b2)
                prev_bytes = sum(
                    st.ring_down_bytes[(cur_slice - k) % RING_SLICE_COUNT]
                    + st.ring_up_bytes[(cur_slice - k) % RING_SLICE_COUNT]
                    for k in range(2, RING_SLICE_COUNT)
                )
                recent_bps = recent_bytes / (2 * RING_SLICE_SECONDS)
                prev_bps = prev_bytes / (6 * RING_SLICE_SECONDS)
                delta_bps = recent_bps - prev_bps
                if recent_bps > 0 or prev_bps > 0:
                    results.append((exe, recent_bps, prev_bps, delta_bps))

        results.sort(key=lambda item: (item[3], item[1]), reverse=True)
        return results

    def bulk_throughput_last_second(
        self,
        eligible_filter: Callable[[str], bool] | None = None,
    ) -> tuple[float, float]:
        """
        Son **1.0 saniyedeki** (4 x 250 ms dilim) toplam `Yığın (Bulk)` trafiği
        hızını `(indirme_bps, yükleme_bps)` olarak döndürür.

        Dilim sınırı koruması: Yeni açılan `cur_slice` henüz kısmi doluyken
        `s0..s3` (aktif pencere) ile `s1..s4` (son 4 tam 250 ms dilim) arasından
        büyük olan seçilir; böylece hem sürekli akışta %25 düşük ölçüm hatası
        hem de ani patlamada bölme taşması sıfırlanır.
        """
        now = self._clock()
        cur_slice = int(now / RING_SLICE_SECONDS)
        cur_down = 0
        cur_up = 0
        prev_down = 0
        prev_up = 0

        with self._lock:
            for exe, st in self._states.items():
                if st.current_class != CLASS_BULK:
                    continue
                if eligible_filter is not None and not eligible_filter(exe):
                    continue
                st.advance_ring(cur_slice)
                for k in range(4):
                    slot_c = (cur_slice - k) % RING_SLICE_COUNT
                    cur_down += st.ring_down_bytes[slot_c]
                    cur_up += st.ring_up_bytes[slot_c]
                    slot_p = (cur_slice - 1 - k) % RING_SLICE_COUNT
                    prev_down += st.ring_down_bytes[slot_p]
                    prev_up += st.ring_up_bytes[slot_p]

        return float(max(cur_down, prev_down)), float(max(cur_up, prev_up))

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """UI ve CLI için tüm izlenen uygulamaların sınıf ve metrik özetini döndürür."""
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            for exe, st in self._states.items():
                out[exe] = {
                    "class": st.current_class,
                    "label": self.label_en(st.current_class),
                    "label_tr": self.label_en(st.current_class),
                    **st.last_metrics,
                }
            return out

    def _prune_oldest_locked(self, now: float) -> None:
        """Tablo `MAX_TRACKED_EXES` sınırına ulaştığında en eski kaydı siler."""
        if not self._states:
            return
        oldest_exe = min(self._states, key=lambda k: self._states[k].last_seen)
        self._states.pop(oldest_exe, None)
