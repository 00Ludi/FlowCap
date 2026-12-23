"""
FlowCap — Şifresiz DNS / TLS SNI Okuyucu ve Sessiz Upload Kalkanı (core/sni_inspector.py)
=========================================================================================
Bu modül, HTTPS şifresini KIRMAMAK (MITM YOK — PROJECT_SPEC §3 & §4D) koşuluyla
uygulamaların hangi alan adlarıyla iletişim kurduğunu görünür kılar ve arka planda
sessiz veri çıkışı (upload) yapan uygulamaları pop-up çıkarmadan frenleyip günlüğe yazar.

Tek Sorumluluk Prensibi (SRP) gereği 4 bağımsız parçaya ayrılmıştır:
1. **Saf Protokol Ayrıştırıcılar (`parse_dns_response_ips`, `parse_tls_client_hello_sni`):**
   - Port 53 DNS cevap paketlerinden `A` / `AAAA` (IPv4/IPv6) kayıtlarını ve
     CNAME zincirlerini okur.
   - Port 443 yeni TCP bağlantılarının yalnızca ilk `TLS ClientHello` paketindeki
     açık `server_name` (SNI) uzantısını okur; paketi değiştirmez veya bekletmez.
2. **`DomainCache`:**
   - En fazla `1000` kayıt tutan sabit boyutlu LRU + TTL önbelleği (`IP -> alan adı`).
   - SNI kaydı (öncelik 2) DNS kaydından (öncelik 1) önceliklidir.
   - Öğrenilen her `alan adı -> IP` eşlemesini canlı olarak `DomainRuleTable`'a
     iletir; böylece alan adı kara listesi/kısıtı alt alan adlarıyla birlikte
     gerçek zamanlı çalışır.
3. **`SilentUploadShield`:**
   - `AUTO` modundaki (manuel VIP ve Gerçek Zamanlı olmayan) bir uygulama
     varsayılan `> 100 KB/s` upload'ı `4 sn` sürdürürse kullanıcıya pop-up
     çıkarmadan yalnızca upload yönünü `64 KB/s`'ye frenler ve hedef alan adıyla
     birlikte `EventLog(CAT_UPLOAD)` sekmesine kaydeder.
4. **`SniInspector`:**
   - Ayrı salt-okunur (`SNIFF | RECV_ONLY`) DNS dinleyici thread'i, sabit boyutlu
     (`maxsize=256`) asenkron SNI işleyici kuyruğu ve 2 sn'lik Upload değerlendirici
     yaşam döngüsünü yönetir (uyku modunda tamamen kapanır).
"""

from __future__ import annotations

from collections import OrderedDict
import ipaddress
import logging
import queue
import socket
import struct
import threading
import time
from typing import Any, Callable

from config import (
    ConfigStore,
    MODE_PING_SHIELD,
    STATE_AUTO,
    SYSTEM_NOISE_PROCESS_NAMES,
    normalize_domain_target,
)
from core.classifier import CLASS_REALTIME, TrafficClassifier
from core.event_log import CAT_UPLOAD, EventLog
from core.throttler import PolicyEngine
from core.winsys import get_foreground_exe_name

logger = logging.getLogger("flowcap.sni_inspector")

# Önbellek ve kuyruk bellek sınırları (PROJECT_SPEC §8)
DEFAULT_DOMAIN_CACHE_MAX: int = 1000
MAX_SNI_QUEUE_SIZE: int = 256
MAX_IPS_PER_EXE: int = 32
MAX_TRACKED_UPLOAD_EXES: int = 256
MAX_OBSERVED_APP_DOMAINS: int = 400

# Önbellek kaynak öncelikleri (SNI aynı paylaşımlı CDN IP'sinde DNS'ten daha kesindir)
PRIORITY_DNS: int = 1
PRIORITY_SNI: int = 2

# Yaygın iki parçalı ülke uzantıları (harici kütüphane olmadan kök alan adı çıkarımı)
_TWO_PART_TLDS: frozenset[str] = frozenset({
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr", "bel.tr", "k12.tr",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "com.br", "org.br", "net.br", "com.mx", "com.ar",
    "co.kr", "co.in", "net.in", "org.in", "com.cn", "com.tw",
    "co.nz", "co.za", "co.il", "com.sg", "com.hk", "com.ua",
    "co.id", "com.pl", "co.th", "com.my", "com.vn", "com.eg", "com.sa", "com.pk",
})


def extract_root_domain(domain: str) -> str:
    """
    Verilen alan adından okunaklı kök alan adını (eTLD+1) çıkarır.
    Örnekler:
    - `rr3---sn-u0g3oxu-xnce.googlevideo.com` -> `googlevideo.com`
    - `mobile.events.data.microsoft.com`      -> `microsoft.com`
    - `www.youtube.com`                       -> `youtube.com`
    - `sub.haber.com.tr`                      -> `haber.com.tr`
    - IP adresleri aynen döndürülür.
    """
    norm = normalize_domain_target(domain)
    if not norm:
        return ""
    try:
        ipaddress.ip_address(norm)
        return norm
    except ValueError:
        pass

    parts = [p for p in norm.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)

    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in _TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


# ---------------------------------------------------------------------------
# 1. Saf Protokol Ayrıştırıcılar (Yan Etkisiz, Tam Sınır Kontrollü)
# ---------------------------------------------------------------------------
def _read_dns_name(buf: bytes, offset: int, max_jumps: int = 16) -> tuple[str | None, int]:
    """
    RFC 1035 DNS alan adını (sıkıştırma işaretçileri `0xC0` dahil) güvenli
    şekilde okur. Döngü, başlık içine işaretçi (`< 12`) veya sonlandırılmamış
    etiket varsa `(None, len(buf))` döner.
    """
    n = len(buf)
    labels: list[str] = []
    pos = offset
    end_pos = offset
    jumped = False
    jumps = 0
    terminated = False

    while pos < n:
        length = buf[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            terminated = True
            break
        # Sıkıştırma işaretçisi (ilk 2 bit = 11 -> 0xC0)
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= n:
                return None, n
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            # RFC 1035: sıkıştırma işaretçisi 12 baytlık DNS başlığına veya paket dışına bakamaz
            if ptr < 12 or ptr >= n or jumps >= max_jumps:
                return None, n
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
            jumps += 1
            continue
        # Geçersiz etiket bayrağı
        if (length & 0xC0) != 0:
            return None, n

        pos += 1
        if pos + length > n:
            return None, n
        try:
            labels.append(buf[pos : pos + length].decode("ascii"))
        except UnicodeDecodeError:
            return None, n
        pos += length
        if not jumped:
            end_pos = pos

    if not terminated or not labels:
        return None, end_pos
    return normalize_domain_target(".".join(labels)), end_pos


def parse_dns_response_ips(payload: bytes) -> list[tuple[str, str, int]]:
    """
    Şifresiz UDP Port 53 DNS cevap yükünden `(alan_adı, ip_adresi, ttl_sn)`
    eşlemelerini çıkarır.

    CNAME zinciri takibi: Örneğin `www.youtube.com` -> CNAME `google.com` ->
    A `142.250.x.x` döndüğünde IP'yi kullanıcının okuyabileceği asıl sorgulanan
    alan adına (`www.youtube.com`) eşler. Bozuk paketlerde asla hata fırlatmaz.
    """
    if not payload or len(payload) < 12:
        return []

    try:
        _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    except struct.error:
        return []

    # Yalnızca başarılı DNS yanıtları (QR=1, RCODE=0) ve en az 1 cevap kaydı
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0 or ancount == 0:
        return []

    pos = 12
    n = len(payload)
    queried_domain: str | None = None

    # Question bölümünü eksiksiz atla (qdcount > 8 olsa bile pos kaymasın)
    if qdcount > 32:
        return []
    for idx in range(qdcount):
        qname, pos = _read_dns_name(payload, pos)
        if pos + 4 > n:
            return []
        if idx == 0 and qname:
            queried_domain = qname
        pos += 4  # QTYPE (2) + QCLASS (2)

    results: list[tuple[str, str, int]] = []
    cname_targets: list[str] = []
    # Answer bölümünü oku (en fazla 64 kayıt — kötü niyetli dev paket koruması)
    for _ in range(min(ancount, 64)):
        if pos >= n:
            break
        rr_name, pos = _read_dns_name(payload, pos)
        if pos + 10 > n:
            break
        rr_type, rr_class, rr_ttl, rdlength = struct.unpack("!HHIH", payload[pos : pos + 10])
        pos += 10
        if pos + rdlength > n:
            break

        rdata_offset = pos
        rdata = payload[pos : pos + rdlength]
        pos += rdlength

        if rr_class != 1:  # IN (Internet)
            continue

        # CNAME (rr_type=5) hedefini yakala (CNAME cloaking tracker'ları da eşlensin)
        if rr_type == 5:
            if rdlength > 0:
                cname, cname_end = _read_dns_name(payload, rdata_offset)
                if cname and cname_end <= (rdata_offset + rdlength) and cname not in cname_targets and cname != queried_domain:
                    cname_targets.append(cname)
            continue

        domain_label = queried_domain or rr_name
        if not domain_label:
            continue

        ttl_clamped = max(30, min(int(rr_ttl), 3600))
        # Önce CNAME hedeflerini, EN SON okunaklı asıl sorgulanan alan adını ekle ki
        # DomainCache'te kullanıcıya ham CDN CNAME yerine `www.youtube.com` görünsün
        # (DomainRuleTable yine tüm CNAME hedeflerini alır!).
        if rr_type == 1 and rdlength == 4:  # IPv4 (A)
            ip_str = socket.inet_ntop(socket.AF_INET, rdata)
            for ct in cname_targets:
                results.append((ct, ip_str, ttl_clamped))
            results.append((domain_label, ip_str, ttl_clamped))
        elif rr_type == 28 and rdlength == 16:  # IPv6 (AAAA)
            ip_str = socket.inet_ntop(socket.AF_INET6, rdata)
            for ct in cname_targets:
                results.append((ct, ip_str, ttl_clamped))
            results.append((domain_label, ip_str, ttl_clamped))

    return results


def parse_tls_client_hello_sni(payload: bytes) -> str | None:
    """
    TLS 1.2 / 1.3 `ClientHello` el sıkışma paketinden şifresiz `server_name`
    (SNI) alan adını okur (RFC 6066). Şifre kırmaz, paketi değiştirmez.

    ECH (Encrypted ClientHello) veya parçalanmış paketlerde güvenle `None` döner.
    """
    n = len(payload)
    # Minimum TLS kayıt başlığı (5) + Handshake başlığı (4) + Versiyon (2) + Random (32) = 43 B
    if n < 43:
        return None

    # Byte 0: ContentType == Handshake (0x16), Byte 5: HandshakeType == ClientHello (0x01)
    if payload[0] != 0x16 or payload[5] != 0x01:
        return None

    # TLS Record sürümü: 0x03 0x00 .. 0x03 0x04
    if payload[1] != 0x03:
        return None

    # TLS kayıt uzunluğuna kırp (birden fazla kayıt aynı TCP segmentindeyse taşmayı önle)
    rec_len = struct.unpack("!H", payload[3:5])[0]
    if rec_len > 0:
        n = min(n, 5 + rec_len)
        if n < 43:
            return None

    pos = 5 + 4 + 2 + 32  # 43: Session ID uzunluğu alanı
    if pos >= n:
        return None

    # Session ID atla
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > n:
        return None

    # Cipher Suites atla
    cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > n:
        return None

    # Compression Methods atla
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > n:
        return None

    # Extensions bloğu
    ext_total_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2
    ext_end = min(n, pos + ext_total_len)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
        pos += 4
        if pos + ext_len > ext_end:
            break

        # Extension Type 0x0000 = server_name (SNI)
        if ext_type == 0x0000 and ext_len >= 5:
            sni_list_len = struct.unpack("!H", payload[pos : pos + 2])[0]
            sni_pos = pos + 2
            sni_end = min(pos + ext_len, sni_pos + sni_list_len)
            while sni_pos + 3 <= sni_end:
                name_type = payload[sni_pos]
                name_len = struct.unpack("!H", payload[sni_pos + 1 : sni_pos + 3])[0]
                sni_pos += 3
                if sni_pos + name_len > sni_end:
                    break
                if name_type == 0x00 and name_len > 0:  # host_name
                    try:
                        raw_host = payload[sni_pos : sni_pos + name_len].decode("ascii")
                    except UnicodeDecodeError:
                        return None
                    norm = normalize_domain_target(raw_host)
                    return norm if norm else None
                sni_pos += name_len

        pos += ext_len

    return None


# ---------------------------------------------------------------------------
# 2. Sabit Boyutlu LRU / TTL Alan Adı Önbelleği (Maks. 1000 Kayıt)
# ---------------------------------------------------------------------------
class DomainCache:
    """
    `IP -> alan adı` eşlemelerini sabit boyutlu LRU + TTL yapısında tutar.
    SNI (öncelik 2) aynı IP için DNS (öncelik 1) kaydının üzerine yazabilir.
    """

    def __init__(
        self,
        max_entries: int = DEFAULT_DOMAIN_CACHE_MAX,
        *,
        on_mapping: Callable[[str, str, float], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_entries = max(50, int(max_entries))
        self._on_mapping = on_mapping
        self._clock = clock
        self._lock = threading.Lock()
        # ip -> (domain, expires_at, priority)
        self._entries: OrderedDict[str, tuple[str, float, int]] = OrderedDict()

    def record(
        self,
        ip_addr: str,
        domain: str,
        ttl_seconds: float = 600.0,
        priority: int = PRIORITY_DNS,
    ) -> None:
        """Yeni `IP -> alan adı` kaydı ekler ve varsa `DomainRuleTable`'a bildirir."""
        dom = normalize_domain_target(domain)
        ip_clean = ip_addr.strip().split("%", 1)[0] if ip_addr else ""
        if not dom or not ip_clean:
            return

        now = self._clock()
        ttl = max(30.0, min(float(ttl_seconds), 3600.0))
        expires_at = now + ttl

        with self._lock:
            existing = self._entries.get(ip_clean)
            keep_existing = (
                existing is not None
                and existing[1] > now
                and existing[2] > priority
            )
            if keep_existing:
                self._entries.move_to_end(ip_clean)
            else:
                self._entries[ip_clean] = (dom, expires_at, priority)
                self._entries.move_to_end(ip_clean)
                while len(self._entries) > self._max_entries:
                    self._entries.popitem(last=False)

        # Paylaşımlı IP'de SNI kaydı korunmuş olsa bile DomainRuleTable'ı daima besle!
        if self._on_mapping is not None:
            try:
                self._on_mapping(dom, ip_clean, ttl)
            except Exception as exc:
                logger.debug("DomainCache yönlendirme hatası: %s", exc)

    def lookup(self, ip_addr: str | None) -> str | None:
        """Verilen IP için süresi dolmamış alan adını döndürür (yoksa None)."""
        if not ip_addr:
            return None
        ip_clean = ip_addr.strip().split("%", 1)[0]
        if not ip_clean:
            return None
        now = self._clock()
        with self._lock:
            entry = self._entries.get(ip_clean)
            if entry is None:
                return None
            dom, exp, _prio = entry
            if exp <= now:
                self._entries.pop(ip_clean, None)
                return None
            self._entries.move_to_end(ip_clean)
            return dom

    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    def recent_entries(self, limit: int = 100) -> list[tuple[str, str, int]]:
        """
        Önbellekteki süresi dolmamış en güncel `(domain, ip, priority)` kayıtlarını
        yeniden eskiye doğru döndürür (Rules ekranı canlı keşif akışı için).
        """
        now = self._clock()
        out: list[tuple[str, str, int]] = []
        with self._lock:
            for ip_s, (dom, exp, prio) in reversed(self._entries.items()):
                if exp <= now:
                    continue
                out.append((dom, ip_s, prio))
                if len(out) >= limit:
                    break
        return out


# ---------------------------------------------------------------------------
# 3. Sessiz Arka Plan Upload Kalkanı (PROJECT_SPEC §4D)
# ---------------------------------------------------------------------------
class _ExeUploadTrack:
    __slots__ = (
        "window_bytes",
        "ip_bytes",
        "sustained_s",
        "quiet_s",
        "braked",
        "last_seen",
        "recent_ips",
    )

    def __init__(self, now: float) -> None:
        self.window_bytes: int = 0
        self.ip_bytes: dict[str, int] = {}
        self.sustained_s: float = 0.0
        self.quiet_s: float = 0.0
        self.braked: bool = False
        self.last_seen: float = now
        self.recent_ips: OrderedDict[str, float] = OrderedDict()


class SilentUploadShield:
    """
    Arka planda belirgin upload başlatan `AUTO` uygulamalarını pop-up açmadan
    sessizce frenler (`brake_kbps`, varsayılan 64 KB/s) ve hedef alan adıyla
    birlikte `EventLog(CAT_UPLOAD)` sekmesine kaydeder.
    """

    def __init__(
        self,
        policy: PolicyEngine,
        classifier: TrafficClassifier,
        domain_cache: DomainCache,
        event_log: EventLog | None = None,
        config: ConfigStore | None = None,
        *,
        enabled: bool = True,
        threshold_kbps: int = 100,
        sustain_seconds: float = 4.0,
        brake_kbps: int = 32,
        release_quiet_s: float = 30.0,
        foreground_grace_s: float = 15.0,
        foreground_provider: Callable[[], str | None] = get_foreground_exe_name,
        focus_provider: Callable[[], frozenset[str]] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._policy = policy
        self._classifier = classifier
        self._domain_cache = domain_cache
        self._event_log = event_log
        self._clock = clock
        self._foreground_provider = foreground_provider
        self._focus_provider = focus_provider
        self._foreground_grace_s = max(0.0, float(foreground_grace_s))

        self._enabled = bool(enabled)
        self._threshold_kbps = float(threshold_kbps)
        self._sustain_seconds = float(sustain_seconds)
        self._brake_kbps = int(brake_kbps)
        self._release_quiet_s = float(release_quiet_s)

        self._lock = threading.Lock()
        self._tracks: dict[str, _ExeUploadTrack] = {}
        # Ön planda görülen uygulamaların son odaklanma zamanı (Speedtest/Drive koruması)
        self._last_foreground_seen: dict[str, float] = {}
        self._last_eval: float = self._clock()

        if config is not None:
            self._apply_config(config.snapshot())
            config.subscribe(self._apply_config)

    def _apply_config(self, snap: dict[str, Any]) -> None:
        up = snap.get("upload_shield", {})
        active_exes: list[str] = []
        with self._lock:
            self._enabled = bool(up.get("enabled", True))
            self._threshold_kbps = float(up.get("threshold_kbps", 100))
            self._sustain_seconds = float(up.get("sustain_seconds", 4))
            self._brake_kbps = int(up.get("brake_kbps", 32))
            if self._enabled:
                active_exes = [exe for exe, tr in self._tracks.items() if tr.braked]
            new_rate_bps = self._brake_kbps * 1024.0
        for exe in active_exes:
            self._policy.set_upload_brake(exe, new_rate_bps)

    def clear_track_brake(self, exe_name: str) -> None:
        """Kullanıcı uygulama durumunu değiştirdiğinde takip durumunu PolicyEngine ile eşitler."""
        exe = exe_name.strip().lower()
        with self._lock:
            tr = self._tracks.get(exe)
            if tr is not None:
                tr.braked = False
                tr.sustained_s = 0.0
                tr.quiet_s = 0.0

    def _evict_oldest_track_locked(self) -> str | None:
        """
        256 izleme sınırında önce frenli olmayan en eski kaydı atar; tüm kayıtlar
        frenliyse en eski kaydı atar ve freninin kaldırılması için adını döndürür.
        """
        non_braked = [k for k, tr in self._tracks.items() if not tr.braked]
        if non_braked:
            victim = min(non_braked, key=lambda k: self._tracks[k].last_seen)
            self._tracks.pop(victim, None)
            return None
        victim = min(self._tracks, key=lambda k: self._tracks[k].last_seen)
        self._tracks.pop(victim, None)
        return victim

    def record_upload(self, exe_name: str, remote_ip: str | None, num_bytes: int) -> None:
        """Giden (upload) paketi uygulama ve uzak IP bazında O(1) kaydeder."""
        if not exe_name or num_bytes <= 0:
            return
        now = self._clock()
        evicted_braked: str | None = None
        with self._lock:
            tr = self._tracks.get(exe_name)
            if tr is None:
                if len(self._tracks) >= MAX_TRACKED_UPLOAD_EXES:
                    evicted_braked = self._evict_oldest_track_locked()
                tr = _ExeUploadTrack(now)
                self._tracks[exe_name] = tr

            tr.window_bytes += num_bytes
            tr.last_seen = now
            if remote_ip:
                if remote_ip in tr.ip_bytes or len(tr.ip_bytes) < MAX_IPS_PER_EXE:
                    tr.ip_bytes[remote_ip] = tr.ip_bytes.get(remote_ip, 0) + num_bytes
                tr.recent_ips[remote_ip] = now
                tr.recent_ips.move_to_end(remote_ip)
                while len(tr.recent_ips) > MAX_IPS_PER_EXE:
                    tr.recent_ips.popitem(last=False)
        if evicted_braked is not None:
            self._policy.clear_upload_brake(evicted_braked)

    def record_upload_batch(self, items: dict[tuple[str, str | None], int]) -> None:
        """
        Toplu (batch) paket motorundan gelen `(exe, remote_ip) -> bytes`
        yükleme toplamlarını tek kilit ve tek `clock()` çağrısıyla işler.
        """
        if not items:
            return
        now = self._clock()
        evicted_braked: list[str] = []
        with self._lock:
            tracks = self._tracks
            for (exe_name, remote_ip), num_bytes in items.items():
                if not exe_name or num_bytes <= 0:
                    continue
                tr = tracks.get(exe_name)
                if tr is None:
                    if len(tracks) >= MAX_TRACKED_UPLOAD_EXES:
                        ev = self._evict_oldest_track_locked()
                        if ev is not None:
                            evicted_braked.append(ev)
                    tr = _ExeUploadTrack(now)
                    tracks[exe_name] = tr

                tr.window_bytes += num_bytes
                tr.last_seen = now
                if remote_ip:
                    if remote_ip in tr.ip_bytes or len(tr.ip_bytes) < MAX_IPS_PER_EXE:
                        tr.ip_bytes[remote_ip] = tr.ip_bytes.get(remote_ip, 0) + num_bytes
                    tr.recent_ips[remote_ip] = now
                    tr.recent_ips.move_to_end(remote_ip)
                    while len(tr.recent_ips) > MAX_IPS_PER_EXE:
                        tr.recent_ips.popitem(last=False)
        for ev in evicted_braked:
            self._policy.clear_upload_brake(ev)

    def recent_domains_for_exe(self, exe_name: str, limit: int = 5) -> list[str]:
        """Verilen uygulamanın son iletişim kurduğu çözümlenmiş alan adlarını döndürür."""
        exe = exe_name.strip().lower()
        with self._lock:
            tr = self._tracks.get(exe)
            ips = list(reversed(tr.recent_ips.keys())) if tr is not None else []

        domains: list[str] = []
        seen: set[str] = set()
        for ip_s in ips:
            dom = self._domain_cache.lookup(ip_s)
            if dom and dom not in seen:
                seen.add(dom)
                domains.append(dom)
                if len(domains) >= limit:
                    break
        return domains

    def recent_app_ips(self) -> list[tuple[str, str, float]]:
        """
        İzlenen tüm uygulamaların son temas ettiği `(exe, ip, last_seen)` üçlülerini
        en yeniden eskiye doğru döndürür (UI canlı keşif sekmesi için).
        """
        pairs: list[tuple[str, str, float]] = []
        with self._lock:
            for exe, tr in self._tracks.items():
                for ip_s, ts in tr.recent_ips.items():
                    pairs.append((exe, ip_s, ts))
        pairs.sort(key=lambda item: item[2], reverse=True)
        return pairs

    def active_braked_exes(self) -> list[str]:
        """Şu an sessiz upload freninde tutulan uygulamaları döndürür."""
        with self._lock:
            return sorted(exe for exe, tr in self._tracks.items() if tr.braked)

    def clear_all_brakes(self) -> None:
        """Uyku/kapanış/mod değişimi anında tüm geçici upload frenlerini ve pencere baytlarını temizler."""
        now = self._clock()
        with self._lock:
            braked = [exe for exe, tr in self._tracks.items() if tr.braked]
            for tr in self._tracks.values():
                tr.braked = False
                tr.sustained_s = 0.0
                tr.quiet_s = 0.0
                tr.window_bytes = 0
                tr.ip_bytes.clear()
            self._last_eval = now
        for exe in braked:
            self._policy.clear_upload_brake(exe)

    def evaluate_window(self) -> list[str]:
        """
        Her 2 saniyede bir çağrılır. Sürekli arka plan upload yapan uygun
        uygulamaları sessizce frenler ve `EventLog(CAT_UPLOAD)` kaydı oluşturur.
        """
        now = self._clock()
        events_to_log: list[tuple[str, str | None, str, float, int]] = []
        newly_braked: list[str] = []
        to_release: list[str] = []

        # Kullanıcının şu an ön planda kullandığı süreç ailesini oku (kilit dışında)
        fg_set: set[str] = set()
        if self._focus_provider is not None:
            try:
                fg_set.update(e.strip().lower() for e in self._focus_provider() if e)
            except Exception:
                pass
        else:
            try:
                raw_fg = self._foreground_provider()
                if raw_fg:
                    fg_set.add(raw_fg.strip().lower())
            except Exception:
                pass

        # Mobile Cap modunda tüm arka plan uygulamaları zaten sabit kota altında olduğundan
        # Sessiz Upload Kalkanı sahte "32 KB/s" freni veya yanlış log üretmemelidir.
        if self._policy.protection_mode != MODE_PING_SHIELD:
            self.clear_all_brakes()
            return []

        with self._lock:
            # Gerçek geçen süreyi kullan (uyku/askı sonrası hızı doğru küçültür ve sessizliği serbest bırakır),
            # ancak tek adımda biriken fren süresini 2.5 sn ile sınırla ki ani sıçrama yanlış fren açmasın!
            elapsed = max(0.2, now - self._last_eval)
            sustain_step = min(elapsed, 2.5)
            self._last_eval = now

            for f_exe in fg_set:
                self._last_foreground_seen[f_exe] = now
            # Eski ön plan kayıtlarını temizle (sabit bellek)
            if len(self._last_foreground_seen) > 128:
                fg_cut = now - max(self._foreground_grace_s, 60.0)
                for k in [k for k, ts in self._last_foreground_seen.items() if ts < fg_cut]:
                    self._last_foreground_seen.pop(k, None)

            if not self._enabled:
                # Kalkan kapatıldıysa mevcut geçici frenleri kaldır
                for exe, tr in self._tracks.items():
                    if tr.braked:
                        tr.braked = False
                        to_release.append(exe)
                    tr.window_bytes = 0
                    tr.ip_bytes.clear()
            else:
                idle_cutoff = now - 600.0
                for exe in list(self._tracks.keys()):
                    tr = self._tracks[exe]
                    up_kbps = (tr.window_bytes / 1024.0) / elapsed
                    top_ips = sorted(tr.ip_bytes.items(), key=lambda kv: kv[1], reverse=True)
                    tr.window_bytes = 0
                    tr.ip_bytes.clear()

                    # Uzun süre hareketsiz kayıtları temizle
                    if not tr.braked and tr.last_seen < idle_cutoff:
                        self._tracks.pop(exe, None)
                        continue

                    # Ön Plan Farkındalığı: kullanıcının şu an (veya son 15 sn'de)
                    # aktif baktığı pencere ve alt süreçleri ASLA sessiz upload frenine girmez!
                    fg_ts = self._last_foreground_seen.get(exe)
                    is_foreground = (
                        exe in fg_set
                        or (fg_ts is not None and (now - fg_ts) <= self._foreground_grace_s)
                    )

                    # Yalnızca arka plandaki, AUTO durumundaki ve Gerçek Zamanlı olmayan uygulamalar
                    eligible = (
                        not is_foreground
                        and self._policy.effective_state(exe) == STATE_AUTO
                        and self._classifier.get_class(exe) != CLASS_REALTIME
                    )
                    if not eligible:
                        if tr.braked:
                            tr.braked = False
                            to_release.append(exe)
                        tr.sustained_s = 0.0
                        tr.quiet_s = 0.0
                        continue

                    if not tr.braked:
                        if up_kbps >= self._threshold_kbps:
                            tr.sustained_s += sustain_step
                            if tr.sustained_s >= self._sustain_seconds:
                                tr.braked = True
                                tr.quiet_s = 0.0
                                newly_braked.append(exe)

                                # En çok upload yapılan hedef IP -> alan adı çözümle
                                top_ip = top_ips[0][0] if top_ips else None
                                resolved_dom = self._domain_cache.lookup(top_ip) if top_ip else None
                                display_target = resolved_dom or top_ip or "unknown"
                                events_to_log.append(
                                    (exe, resolved_dom or top_ip, display_target, up_kbps, self._brake_kbps)
                                )
                        else:
                            tr.sustained_s = max(0.0, tr.sustained_s - elapsed)
                    else:
                        # Fren aktif: serbest bırakma eşiği hem `threshold * 0.25` hem de
                        # `brake_kbps * 0.55` altında tutulur (kendi freniyle 30 sn salınım yapmaz!)
                        quiet_limit = min(self._threshold_kbps * 0.25, self._brake_kbps * 0.55)
                        if up_kbps < quiet_limit:
                            tr.quiet_s += elapsed
                            if tr.quiet_s >= self._release_quiet_s:
                                tr.braked = False
                                tr.sustained_s = 0.0
                                tr.quiet_s = 0.0
                                to_release.append(exe)
                        else:
                            tr.quiet_s = 0.0

        # Politika ve EventLog güncellemeleri kilit dışında yapılır
        for exe in newly_braked:
            self._policy.set_upload_brake(exe, self._brake_kbps * 1024.0)
        for exe in to_release:
            self._policy.clear_upload_brake(exe)

        if self._event_log is not None:
            for exe, dom_key, target_lbl, up_kbps, brake_k in events_to_log:
                self._event_log.add(
                    CAT_UPLOAD,
                    f"Silent upload braked ({up_kbps:.0f} KB/s -> {brake_k} KB/s): {exe} -> {target_lbl}",
                    exe=exe,
                    domain=dom_key,
                    details={
                        "upload_kbps": round(up_kbps, 1),
                        "brake_kbps": brake_k,
                        "target": target_lbl,
                    },
                    dedup_key=f"silent_upload:{exe}:{target_lbl}",
                    cooldown_s=30.0,
                )

        return newly_braked


# ---------------------------------------------------------------------------
# 4. SniInspector Orkestratörü (DNS Sniff + Asenkron SNI Kuyruğu + Upload)
# ---------------------------------------------------------------------------
class SniInspector:
    """
    DNS cevap dinleyicisini (salt-okunur `SNIFF`), asenkron TLS SNI kuyruğunu
    ve `SilentUploadShield` periyodik döngüsünü tek çatı altında yönetir.
    """

    def __init__(
        self,
        policy: PolicyEngine,
        classifier: TrafficClassifier,
        event_log: EventLog | None = None,
        config: ConfigStore | None = None,
        *,
        on_domain_ip: Callable[[str, str, float], None] | None = None,
        focus_provider: Callable[[], frozenset[str]] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.cache = DomainCache(
            max_entries=DEFAULT_DOMAIN_CACHE_MAX,
            on_mapping=on_domain_ip,
            clock=clock,
        )
        self.upload_shield = SilentUploadShield(
            policy=policy,
            classifier=classifier,
            domain_cache=self.cache,
            event_log=event_log,
            config=config,
            focus_provider=focus_provider,
            clock=clock,
        )

        self._clock = clock
        # Sıcak paket yolunu asla bekletmeyen sabit boyutlu SNI inceleme kuyruğu:
        # (remote_ip, payload_prefix, exe_name_or_none)
        self._sni_queue: queue.Queue[tuple[str, bytes, str | None]] = queue.Queue(
            maxsize=MAX_SNI_QUEUE_SIZE
        )

        # Doğrudan TLS SNI ile eşleşen `(exe, domain) -> (ip, last_seen, source)` kayıtları
        self._obs_lock = threading.Lock()
        self._app_domains: OrderedDict[tuple[str, str], tuple[str, float, str]] = OrderedDict()

        self._dns_handle: Any = None
        self._stop_event = threading.Event()
        self._dns_thread: threading.Thread | None = None
        self._worker_thread: threading.Thread | None = None
        self._eval_thread: threading.Thread | None = None

        # Tanı sayaçları
        self._dns_learned_count: int = 0
        self._sni_learned_count: int = 0

    @property
    def is_running(self) -> bool:
        return self._worker_thread is not None and self._worker_thread.is_alive()

    def start(self, enable_dns_sniff: bool = True) -> None:
        """Asenkron SNI işleyiciyi, upload değerlendiriciyi ve DNS dinleyiciyi başlatır."""
        if self.is_running:
            return
        self._stop_event.clear()

        self._worker_thread = threading.Thread(
            target=self._sni_worker_loop,
            name="FlowCap-SniWorker",
            daemon=True,
        )
        self._eval_thread = threading.Thread(
            target=self._upload_eval_loop,
            name="FlowCap-UploadShield",
            daemon=True,
        )
        self._worker_thread.start()
        self._eval_thread.start()

        if enable_dns_sniff:
            self._start_dns_sniffer()

        logger.info("SniInspector başlatıldı (DNS sniff=%s).", self._dns_handle is not None)

    def stop(self, timeout: float = 2.0) -> None:
        """DNS oturumunu ve tüm arka plan thread'lerini temizce kapatır (gerçek uyku)."""
        self._stop_event.set()
        self._stop_dns_sniffer(timeout=timeout)

        # Önce işçi thread'leri durdur, SONRA frenleri temizle (yarış koşulu sıfır!)
        for t_attr in ("_worker_thread", "_eval_thread"):
            t = getattr(self, t_attr)
            setattr(self, t_attr, None)
            if t is not None and t.is_alive() and t is not threading.current_thread():
                t.join(timeout=timeout)

        self.upload_shield.clear_all_brakes()

        # Kuyrukta kalan kopyaları temizle
        while True:
            try:
                self._sni_queue.get_nowait()
            except queue.Empty:
                break
        logger.info("SniInspector durduruldu.")

    # ------------------------------------------------------------------
    # Salt-Okunur WinDivert DNS Dinleyici (Trafiğe Asla Dokunmaz)
    # ------------------------------------------------------------------
    def _start_dns_sniffer(self) -> None:
        try:
            import pydivert

            # Yalnızca gelen (inbound) DNS cevaplarının salt-okunur kopyasını dinle
            handle = pydivert.WinDivert(
                "inbound and udp.SrcPort == 53",
                flags=pydivert.Flag.SNIFF | pydivert.Flag.RECV_ONLY,
            )
            handle.open()
        except Exception as exc:
            logger.warning("Salt-okunur DNS dinleyici açılamadı (yalnızca SNI aktif): %s", exc)
            return

        self._dns_handle = handle
        self._dns_thread = threading.Thread(
            target=self._dns_loop,
            name="FlowCap-DnsSniffer",
            daemon=True,
        )
        self._dns_thread.start()

    def _stop_dns_sniffer(self, timeout: float = 2.0) -> None:
        from core.fast_batch import WINDIVERT_SHUTDOWN_RECV, shutdown_windivert_handle

        handle = self._dns_handle
        self._dns_handle = None
        if handle is not None:
            shutdown_windivert_handle(handle, WINDIVERT_SHUTDOWN_RECV)
        t = self._dns_thread
        self._dns_thread = None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=min(timeout, 1.5))
        if handle is not None:
            try:
                handle.close()
            except Exception:
                pass
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.2, timeout - 1.5))

    def _dns_loop(self) -> None:
        while not self._stop_event.is_set():
            handle = self._dns_handle
            if handle is None:
                break
            try:
                pkt = handle.recv()
            except Exception:
                if self._stop_event.is_set() or self._dns_handle is None:
                    break
                time.sleep(0.05)
                continue

            payload = getattr(pkt, "payload", None)
            if payload:
                self.process_dns_payload(bytes(payload))

    # ------------------------------------------------------------------
    # Sıcak Yol Kancaları ve Veri İşleme
    # ------------------------------------------------------------------
    def enqueue_tls_sample(
        self,
        remote_ip: str | None,
        payload: bytes | memoryview,
        exe_name: str | None = None,
    ) -> None:
        """
        Paket motorundan O(1) çağrılır. Yalnızca TLS ClientHello başlangıç
        imzası (`0x16 ... 0x01`) eşleşiyorsa ilk 512 baytı kuyruğa kopyalar.
        Kuyruk doluysa paketi bekletmeden kopyayı düşürür.
        """
        if not remote_ip or len(payload) < 43:
            return
        if payload[0] != 0x16 or payload[5] != 0x01:
            return
        exe_norm = exe_name.strip().lower() if exe_name else None
        # Modern Post-Quantum TLS 1.3 (X25519MLKEM768) ClientHello'lar 1.2–1.6 KB
        # olabildiği için 512 yerine 2048 bayta kadar kopyala!
        try:
            self._sni_queue.put_nowait((remote_ip, bytes(payload[:2048]), exe_norm))
        except queue.Full:
            pass

    def record_upload(self, exe_name: str, remote_ip: str | None, num_bytes: int) -> None:
        """Paket motorundan giden paket boyutunu upload kalkanına bildirir."""
        self.upload_shield.record_upload(exe_name, remote_ip, num_bytes)

    def record_upload_batch(self, items: dict[tuple[str, str | None], int]) -> None:
        """Toplu paket motorundan gelen giden bayt toplamlarını tek kilit altında işler."""
        self.upload_shield.record_upload_batch(items)

    def _record_observed_app_domain(
        self,
        exe_name: str | None,
        domain: str,
        ip_addr: str,
        source: str,
    ) -> None:
        """Öğrenilen `(uygulama, alan_adı)` eşlemesini sabit boyutlu LRU tablosuna işler."""
        if not exe_name or not domain:
            return
        key = (exe_name.strip().lower(), normalize_domain_target(domain))
        if not key[0] or not key[1]:
            return
        now = self._clock()
        with self._obs_lock:
            self._app_domains[key] = (ip_addr, now, source)
            self._app_domains.move_to_end(key)
            while len(self._app_domains) > MAX_OBSERVED_APP_DOMAINS:
                self._app_domains.popitem(last=False)

    def process_dns_payload(self, payload: bytes) -> int:
        """DNS cevap yükünü ayrıştırıp `DomainCache`'e işler."""
        mappings = parse_dns_response_ips(payload)
        for domain, ip_str, ttl_s in mappings:
            self.cache.record(ip_str, domain, ttl_seconds=ttl_s, priority=PRIORITY_DNS)
            self._dns_learned_count += 1
        return len(mappings)

    def process_tls_sample(
        self,
        remote_ip: str,
        payload: bytes,
        exe_name: str | None = None,
    ) -> str | None:
        """TLS ClientHello yükünden SNI çıkarıp `DomainCache`'e işler."""
        sni = parse_tls_client_hello_sni(payload)
        if sni:
            self.cache.record(remote_ip, sni, ttl_seconds=1800.0, priority=PRIORITY_SNI)
            self._sni_learned_count += 1
            if exe_name:
                self._record_observed_app_domain(exe_name, sni, remote_ip, "SNI")
        return sni

    def observed_domains(self, limit: int = 100) -> list[dict[str, Any]]:
        """
        Rules ekranı için tek tıkla kural yazılabilen canlı keşfedilmiş
        `Uygulama -> Alan Adı` listesini döndürür.

        Birleştirme önceliği:
        1. Doğrudan TLS SNI el sıkışmasından yakalanan kesin `(exe, domain)` çiftleri.
        2. Uygulamaların temas ettiği uzak IP'lerin `DomainCache` (DNS/SNI) eşleşmeleri.
        3. Henüz bir uygulamayla eşleşmemiş güncel DNS cevapları (`exe="*"`).
        """
        now = self._clock()
        combined: dict[tuple[str, str], dict[str, Any]] = {}
        seen_domains: set[str] = set()

        # 1. Kesin TLS SNI `(exe, domain)` kayıtları (30 dk TTL) + IP sahiplik kümesi
        sni_cutoff = now - 1800.0
        with self._obs_lock:
            stale_keys = [k for k, v in self._app_domains.items() if v[1] < sni_cutoff]
            for k in stale_keys:
                self._app_domains.pop(k, None)
            sni_items = list(self._app_domains.items())
        sni_claimed_ips: dict[str, set[str]] = {}
        for (exe, dom), (ip_s, ts, src) in sni_items:
            sni_claimed_ips.setdefault(ip_s, set()).add(exe)
            combined[(exe, dom)] = {
                "exe": exe,
                "domain": dom,
                "ip": ip_s,
                "source": src,
                "last_seen": ts,
                "age_s": max(0.0, round(now - ts, 1)),
            }
            seen_domains.add(dom)

        # 2. Uygulama uzak IP geçmişi -> DomainCache çözümlemesi
        for exe, ip_s, ts in self.upload_shield.recent_app_ips():
            # Bu IP başka bir uygulamanın kesin SNI kaydıyla sahiplenilmişse
            # farklı bir uygulamaya (ör. spotify.exe -> safebrowsing.googleapis.com) yapıştırma!
            claimants = sni_claimed_ips.get(ip_s)
            if claimants is not None and exe not in claimants:
                continue
            dom = self.cache.lookup(ip_s)
            if not dom:
                continue
            seen_domains.add(dom)
            key = (exe, dom)
            prev = combined.get(key)
            if prev is None or ts > float(prev["last_seen"]):
                combined[key] = {
                    "exe": exe,
                    "domain": dom,
                    "ip": ip_s,
                    "source": prev["source"] if prev is not None else "DNS",
                    "last_seen": ts,
                    "age_s": max(0.0, round(now - ts, 1)),
                }

        # 3. Uygulaması henüz eşleşmemiş güncel DNS/SNI alan adları (genel kapsam)
        for dom, ip_s, prio in self.cache.recent_entries(limit=limit):
            if dom in seen_domains:
                continue
            seen_domains.add(dom)
            combined[("*", dom)] = {
                "exe": "*",
                "domain": dom,
                "ip": ip_s,
                "source": "SNI" if prio == PRIORITY_SNI else "DNS",
                "last_seen": 0.0,
                "age_s": 0.0,
            }

        items = sorted(
            combined.values(),
            key=lambda r: (0 if r["exe"] != "*" else 1, -float(r["last_seen"]), r["domain"]),
        )
        return items[:limit]

    def observed_domain_groups(
        self,
        limit: int = 80,
        *,
        include_system: bool = False,
    ) -> list[dict[str, Any]]:
        """
        Rules ekranı için tekrarları ve CDN alt-alan adı kalabalığını ortadan
        kaldıran **kök alan adı (eTLD+1) gruplu** canlı keşif listesi döndürür.

        Örneğin `rr1...googlevideo.com` ve `rr3...googlevideo.com` tek bir
        `googlevideo.com` satırında birleşir; aynı domaini kullanan uygulamalar
        tek satırda listelenir ve varsayılan olarak sistem/antivirüs gürültüsü gizlenir.
        """
        raw = self.observed_domains(limit=300)
        groups: dict[str, dict[str, Any]] = {}

        for row in raw:
            exe = str(row["exe"]).lower()
            dom = str(row["domain"]).lower()
            if not include_system and exe != "*" and exe in SYSTEM_NOISE_PROCESS_NAMES:
                continue

            root = extract_root_domain(dom) or dom
            grp = groups.get(root)
            if grp is None:
                grp = {
                    "root_domain": root,
                    "hosts": set(),
                    "apps": set(),
                    "source": row["source"],
                    "last_seen": float(row["last_seen"]),
                }
                groups[root] = grp

            grp["hosts"].add(dom)
            if exe != "*":
                grp["apps"].add(exe)
            if row["source"] == "SNI":
                grp["source"] = "SNI"
            if float(row["last_seen"]) > grp["last_seen"]:
                grp["last_seen"] = float(row["last_seen"])

        result: list[dict[str, Any]] = []
        for grp in groups.values():
            apps_sorted = sorted(grp["apps"])
            hosts_sorted = sorted(grp["hosts"])
            result.append(
                {
                    "root_domain": grp["root_domain"],
                    "hosts": hosts_sorted,
                    "host_count": len(hosts_sorted),
                    "apps": apps_sorted,
                    "primary_exe": apps_sorted[0] if apps_sorted else "*",
                    "source": grp["source"],
                    "last_seen": grp["last_seen"],
                }
            )

        result.sort(
            key=lambda g: (
                0 if g["apps"] else 1,
                0 if g["source"] == "SNI" else 1,
                -float(g["last_seen"]),
                g["root_domain"],
            )
        )
        return result[:limit]

    def _sni_worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                remote_ip, payload, exe_name = self._sni_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.process_tls_sample(remote_ip, payload, exe_name=exe_name)
            except Exception as exc:
                logger.debug("SNI ayrıştırma hatası: %s", exc)

    def _upload_eval_loop(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=2.0)
            if self._stop_event.is_set():
                break
            try:
                self.upload_shield.evaluate_window()
            except Exception as exc:
                logger.warning("SilentUploadShield değerlendirme hatası: %s", exc)

    def snapshot(self) -> dict[str, Any]:
        return {
            "running": self.is_running,
            "dns_sniffer_open": self._dns_handle is not None,
            "cache_size": self.cache.size(),
            "dns_learned": self._dns_learned_count,
            "sni_learned": self._sni_learned_count,
            "upload_braked_exes": self.upload_shield.active_braked_exes(),
        }
