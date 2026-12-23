"""
FlowCap — WinDivert Paket Motoru, TCP RST ve 0 ms Kara Liste (core/packet_engine.py)
====================================================================================
Bu modül, Microsoft imzalı WinDivert sürücüsüne `pydivert` üzerinden User Mode
erişim sağlayarak ağ paketlerini yakalar, 4 katmanlı güvenlik filtresinden,
0 ms hedef IP kara listesinden ve `PolicyEngine` kararından geçirir.

Faz A ile eklenen kritik yetenekler (PROJECT_SPEC §5 ve §6):
1. **Aktif Reddetme (`build_tcp_rst_packet` / `send_tcp_rst`):**
   Susturulmuş (`0 KB/s`) uygulamaların ve `"block"` kara listesindeki hedeflere
   giden TCP paketlerinin sessizce düşürülüp 15–20 sn timeout + yeniden deneme
   (CPU) fırtınasına girmesini önler. Yerel uygulamaya kaynak/hedef IP ve portu
   ters çevrilmiş, yönü `Inbound` olan geçerli bir `TCP RST+ACK` paketi enjekte
   eder; uygulama milisaniyeler içinde "Bağlantı reddedildi" yanıtı alıp durur.
   *(Kısıtlı / Throttle modunda bağlantı kopmaması için asla kullanılmaz.)*

2. **0 ms Hedef IP Kara Listesi ve Alan Adı Tablosu (`DomainRuleTable`):**
   - Korumalı sistem süreçleri ve DNS/DHCP/Loopback kontrolünden hemen sonra,
     fakat Fail-Open kontrolünden ÖNCE çalışır. Böylece uygulama yeni bir port
     açsa bile ilk `SYN` paketinde 0 ms'de yakalanıp reddedilir.
   - Hem doğrudan IP kurallarını hem de alan adı (`example.com` + alt alan
     adları) kurallarını O(1) kilitsiz bellek sözlüğünden okur.
"""

from __future__ import annotations

import heapq
import ipaddress
import logging
import os
import socket
import sys
import threading
import time
from typing import Any, Callable

import pydivert
from pydivert.packet.builder import PacketBuilder

from config import (
    ConfigStore,
    DOMAIN_ACTION_BLOCK,
    DOMAIN_ACTION_THROTTLE,
    PROTECTED_PIDS,
    PROTECTED_PROCESS_NAMES,
    STATE_MUTE,
    STATE_VIP,
    VITAL_PORTS,
    VITAL_TCP_PORTS,
    VITAL_UDP_PORTS,
    normalize_domain_target,
)
from core.classifier import TrafficClassifier
from core.domain_info import is_auto_telemetry_domain
from core.event_log import CAT_UPLOAD, EventLog
from core.fast_batch import (
    PROTO_TCP,
    WINDIVERT_SHUTDOWN_RECV,
    WinDivertBatchIO,
    boost_current_thread_priority,
    configure_windivert_queue,
    extract_remote_ip_str,
    is_raw_loopback,
    parse_raw_l3_l4,
    shutdown_windivert_handle,
    split_batch_frames,
)
from core.monitor import SystemMonitor
from core.sni_inspector import parse_tls_client_hello_sni
from core.safety_filter import (
    PacketMeta,
    SafetyFilter,
    WINDIVERT_FILTER,
)
from core.tcp_window import TcpWindowShaper
from core.throttler import (
    ActionType,
    DIR_DOWN,
    DIR_UP,
    PolicyEngine,
    SessionCounters,
)

logger = logging.getLogger("flowcap.packet_engine")

# Gecikme kuyruğu bellek üst sınırı (PROJECT_SPEC §8 — bounded buffer)
MAX_DELAY_QUEUE_SIZE: int = 2000

# Uygulama başına saniyede gönderilebilecek maksimum sahte TCP RST sayısı
# (Kötü yazılmış bir uygulama sonsuz connect() döngüsüne girse bile motoru yormaz)
MAX_RST_PER_SEC: int = 50

# IP kural tablosu bellek üst sınırı
MAX_DOMAIN_IP_ENTRIES: int = 2000


# ---------------------------------------------------------------------------
# Saf Yardımcı: Giden TCP Paketinden Yerel Uygulamaya Dönük TCP RST Üretimi
# ---------------------------------------------------------------------------
def build_tcp_rst_packet(packet: Any) -> pydivert.Packet | None:
    """
    Engellenen **giden (outbound)** bir TCP paketine karşılık, yerel uygulamaya
    uzak sunucudan gelmiş gibi görünen (`Direction.INBOUND`) geçerli bir
    `TCP RST+ACK` paketi inşa eder (RFC 793 / RFC 5961 uyumlu).

    Güvenlik kontrolleri:
    - Paket TCP değilse veya gelen (inbound) yöndeyse `None` döner.
    - Paketin kendisi zaten bir `RST` ise sonsuz döngü olmaması için `None` döner.
    - IPv4 ve IPv6 paketlerini otomatik ayırt eder ve aynı ağ arayüzünü korur.
    """
    tcp = getattr(packet, "tcp", None)
    if tcp is None:
        return None

    if not bool(getattr(packet, "is_outbound", False)):
        return None

    # Kural: RST paketine asla RST ile cevap verilmez (sonsuz döngü engeli)
    if bool(tcp.rst):
        return None
    tcp_hlen = getattr(tcp, "header_len", 20)
    if tcp_hlen is not None and int(tcp_hlen) < 20:
        return None

    src_addr = packet.src_addr
    dst_addr = packet.dst_addr
    src_port = packet.src_port
    dst_port = packet.dst_port
    if not src_addr or not dst_addr or not src_port or not dst_port:
        return None

    is_ipv4 = getattr(packet, "ipv4", None) is not None
    is_ipv6 = (not is_ipv4) and (getattr(packet, "ipv6", None) is not None)
    if not is_ipv4 and not is_ipv6:
        return None

    # Kaynak <-> Hedef IP ve portları ters çevirerek minimal boş TCP paketi kur
    builder = PacketBuilder()
    if is_ipv4:
        builder.ipv4(src=dst_addr, dst=src_addr, ttl=64)
    else:
        builder.ipv6(src=dst_addr, dst=src_addr, hop_limit=64)

    rst_pkt = builder.tcp(src_port=int(dst_port), dst_port=int(src_port)).build()
    rst_pkt.interface = packet.interface
    rst_pkt.direction = pydivert.Direction.INBOUND

    # RFC 793 §3.4 & RFC 5961 §3.2 dizi (sequence) ve onay (ack) hesabı:
    # - SYN veya FIN bayrakları 1 baytlık dizi numarası tüketir.
    # - Giden pakette ACK varsa, yerel soketin RCV.NXT değeri `tcp.ack_num`'dur;
    #   RST.SEQ = tcp.ack_num koymak Windows TCP yığınının bağlantıyı anında
    #   sıfırlamasını sağlar.
    # - Giden pakette ACK yoksa (ilk SYN paketi), SEQ = 0 ve ACK = ISS + 1
    #   koymak Windows'ta anında WSAECONNREFUSED ("Bağlantı reddedildi") üretir.
    payload = packet.payload
    payload_len = len(payload) if payload else 0
    seg_len = payload_len + (1 if tcp.syn else 0) + (1 if tcp.fin else 0)
    ack_advance = max(1, seg_len)

    assert rst_pkt.tcp is not None
    if tcp.ack:
        rst_pkt.tcp.seq_num = int(tcp.ack_num) & 0xFFFFFFFF
        rst_pkt.tcp.ack_num = (int(tcp.seq_num) + seg_len) & 0xFFFFFFFF
    else:
        rst_pkt.tcp.seq_num = 0
        rst_pkt.tcp.ack_num = (int(tcp.seq_num) + ack_advance) & 0xFFFFFFFF

    rst_pkt.tcp.syn = False
    rst_pkt.tcp.fin = False
    rst_pkt.tcp.psh = False
    rst_pkt.tcp.rst = True
    rst_pkt.tcp.ack = True
    rst_pkt.recalculate_checksums()
    return rst_pkt


def build_remote_tcp_rst_packet(packet: Any) -> pydivert.Packet | None:
    """
    Kurulu (established, `tcp.ack=True`) bir TCP bağlantısı ortasında engellendiğinde
    uzak sunucuya da `Direction.OUTBOUND` yönünde geçerli bir `TCP RST` inşa eder;
    böylece karşı sunucu mobil kotayı boşa harcayarak veri göndermeye devam etmez.
    """
    tcp = getattr(packet, "tcp", None)
    if tcp is None or not bool(getattr(packet, "is_outbound", False)):
        return None
    if bool(tcp.rst) or not bool(tcp.ack):
        return None

    src_addr = packet.src_addr
    dst_addr = packet.dst_addr
    src_port = packet.src_port
    dst_port = packet.dst_port
    if not src_addr or not dst_addr or not src_port or not dst_port:
        return None

    is_ipv4 = getattr(packet, "ipv4", None) is not None
    is_ipv6 = (not is_ipv4) and (getattr(packet, "ipv6", None) is not None)
    if not is_ipv4 and not is_ipv6:
        return None

    builder = PacketBuilder()
    if is_ipv4:
        builder.ipv4(src=src_addr, dst=dst_addr, ttl=64)
    else:
        builder.ipv6(src=src_addr, dst=dst_addr, hop_limit=64)

    rst_pkt = builder.tcp(src_port=int(src_port), dst_port=int(dst_port)).build()
    rst_pkt.interface = packet.interface
    rst_pkt.direction = pydivert.Direction.OUTBOUND
    assert rst_pkt.tcp is not None
    rst_pkt.tcp.seq_num = int(tcp.seq_num) & 0xFFFFFFFF
    rst_pkt.tcp.ack_num = int(tcp.ack_num) & 0xFFFFFFFF
    rst_pkt.tcp.syn = False
    rst_pkt.tcp.fin = False
    rst_pkt.tcp.psh = False
    rst_pkt.tcp.rst = True
    rst_pkt.tcp.ack = True
    rst_pkt.recalculate_checksums()
    return rst_pkt


# ---------------------------------------------------------------------------
# 0 ms O(1) Hedef IP Kara Listesi ve Alan Adı Kural Tablosu
# ---------------------------------------------------------------------------
def _canonical_ip(value: str) -> str | None:
    """IPv4/IPv6 adresini kanonik dizeye çevirir (IP değilse None döner)."""
    try:
        return str(ipaddress.ip_address(value.strip().split("%", 1)[0]))
    except ValueError:
        return None


def _is_ip_literal(value: str) -> bool:
    return _canonical_ip(value) is not None


def _domain_matches_rule(observed_domain: str, rule_domain: str) -> bool:
    """
    Gözlenen alan adının kural alan adıyla tam veya alt alan adı olarak
    eşleşip eşleşmediğini kontrol eder (`api.example.com` -> `example.com`).
    """
    obs = observed_domain.strip(". ").lower()
    rul = rule_domain.strip(". ").lower()
    while rul.startswith("*."):
        rul = rul[2:]
    rul = rul.strip(". ")
    if not obs or not rul:
        return False
    return obs == rul or obs.endswith("." + rul)


class DomainRuleTable:
    """
    `config.json` içindeki `domain_rules` kurallarını (alan adı veya doğrudan IP)
    sıcak paket yolunda **O(1) kilitsiz sözlük aramasıyla** sorgulanabilir hale
    getiren tablo.

    Çalışma prensibi:
    - Doğrudan IP kuralları (`93.184.216.34`) anında (0 ms) tabloya yazılır.
    - Alan adı kuralları (`example.com`) hem arka plan DNS çözümleyicisiyle
      (`socket.getaddrinfo`) hem de Faz D'deki canlı DNS/SNI yakalayıcısından
      gelen `register_resolved_ip()` çağrılarıyla dinamik olarak IP'ye eşlenir.
    - Sıcak yoldaki `lookup_ip()` hiçbir kilit beklemez ve sistem çağrısı yapmaz.
    """

    def __init__(
        self,
        config: ConfigStore | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        resolver: Callable[[str], set[str]] | None = None,
    ) -> None:
        self._clock = clock
        self._resolver = resolver or self._default_resolve_host
        self._lock = threading.RLock()

        # Ham kurallar: list[{"exe": "*", "domain": "example.com", "action": "block"}]
        self._rules: list[dict[str, str]] = []

        # Dinamik öğrenilen alan adı -> {ip: bitiş_monotonic} önbelleği (sınırlı)
        self._resolved_cache: dict[str, dict[str, float]] = {}

        # Sıcak yol atomik sözlüğü:
        # ip_str -> tuple[(exe_scope, domain_label, action, expires_at), ...]
        self._ip_snapshot: dict[str, tuple[tuple[str, str, str, float], ...]] = {}

        # Arka plan DNS çözümleme durumu (CLI testlerinde kısa bekleme ve eşzamanlılık sınırı)
        self._resolve_done_event = threading.Event()
        self._resolve_done_event.set()
        self._resolve_gen: int = 0
        self._inflight_domains: set[str] = set()
        self._dns_sem = threading.Semaphore(4)

        if config is not None:
            self.sync_rules(config.get_domain_rules())
            config.subscribe(lambda snap: self.sync_rules(snap.get("domain_rules", [])))

    @staticmethod
    def _default_resolve_host(domain: str) -> set[str]:
        """Verilen alan adının IPv4 ve IPv6 adreslerini arka planda çözümler."""
        ips: set[str] = set()
        for candidate in (domain, f"www.{domain}" if "." in domain and not domain.startswith("www.") else ""):
            if not candidate:
                continue
            try:
                infos = socket.getaddrinfo(candidate, None)
                for info in infos:
                    sockaddr = info[4]
                    if sockaddr and isinstance(sockaddr[0], str):
                        ip_clean = _canonical_ip(sockaddr[0])
                        if ip_clean:
                            ips.add(ip_clean)
            except OSError:
                continue
        return ips

    def sync_rules(self, rules: list[dict[str, str]]) -> None:
        """
        Kural listesi değiştiğinde doğrudan IP'leri hemen yayınlar, alan adları
        için ise arka plan DNS çözümleme görevini başlatır.
        """
        cleaned: list[dict[str, str]] = []
        domains_to_resolve: list[str] = []

        for item in rules or []:
            exe = str(item.get("exe", "*")).strip().lower() or "*"
            dom = normalize_domain_target(str(item.get("domain", "")))
            act = str(item.get("action", DOMAIN_ACTION_BLOCK)).strip().lower()
            if not dom or act not in (DOMAIN_ACTION_BLOCK, DOMAIN_ACTION_THROTTLE):
                continue
            cleaned.append({"exe": exe, "domain": dom, "action": act})
            if not _is_ip_literal(dom):
                domains_to_resolve.append(dom)

        with self._lock:
            # Alan adı kural listesi değişmediyse DNS iş parçacığı fırtınası başlatma!
            if cleaned == self._rules:
                return
            self._rules = cleaned
            self._rebuild_snapshot_locked()
            self._resolve_gen += 1
            gen = self._resolve_gen

            # Önbellekte henüz olmayan ve zaten çözümlenmekte olmayan alan adlarını sıraya al
            missing: list[str] = []
            seen_missing: set[str] = set()
            for d in domains_to_resolve:
                if d not in self._resolved_cache and d not in self._inflight_domains and d not in seen_missing:
                    missing.append(d)
                    seen_missing.add(d)
            if not missing:
                if not self._inflight_domains:
                    self._resolve_done_event.set()
                return
            self._inflight_domains.update(missing)
            self._resolve_done_event.clear()

        t = threading.Thread(
            target=self._resolve_worker,
            args=(gen, missing),
            name="FlowCap-DomainResolver",
            daemon=True,
        )
        t.start()

    @staticmethod
    def _cap_domain_bucket(bucket: dict[str, float], limit: int = 128) -> None:
        """Tek bir alan adının IP önbelleğini sabit üst sınırda (en taze 128 IP) tutar."""
        while len(bucket) > limit:
            oldest_ip = min(bucket.items(), key=lambda kv: kv[1])[0]
            bucket.pop(oldest_ip, None)

    def _resolve_worker(self, gen: int, domains: list[str]) -> None:
        """Paket döngüsünü bloklamadan ve eşzamanlılığı sınırlayarak alan adlarını IP'ye çevirir."""
        with self._dns_sem:
            try:
                for dom in domains:
                    with self._lock:
                        if gen != self._resolve_gen:
                            return
                    ips = self._resolver(dom)
                    if not ips:
                        continue
                    with self._lock:
                        if gen != self._resolve_gen:
                            return
                        exp = self._clock() + 1800.0  # 30 dk varsayılan TTL
                        bucket = self._resolved_cache.setdefault(dom, {})
                        for ip_str in ips:
                            bucket[ip_str] = exp
                        self._cap_domain_bucket(bucket)
                        self._rebuild_snapshot_locked()
            finally:
                with self._lock:
                    for dom in domains:
                        self._inflight_domains.discard(dom)
                    if gen == self._resolve_gen and not self._inflight_domains:
                        self._resolve_done_event.set()

    def wait_pending_resolution(self, timeout: float = 2.0) -> bool:
        """CLI `block <domain>` komutu sonrası çözümlemenin bitmesini kısa süre bekler."""
        return self._resolve_done_event.wait(timeout=timeout)

    def register_resolved_ip(
        self,
        domain: str,
        ip_addr: str,
        ttl_seconds: float = 600.0,
    ) -> None:
        """
        Canlı DNS cevabı veya TLS SNI paketi görüldüğünde alan adı -> IP eşlemesini
        tabloya bildirir (Faz D entegrasyon noktası). Yalnızca aktif bir kuralla
        eşleşen alan adları tabloya işlenir.
        """
        dom = normalize_domain_target(domain)
        ip_clean = _canonical_ip(ip_addr) if ip_addr else None
        if not dom or not ip_clean:
            return

        ttl = max(30.0, min(float(ttl_seconds), 3600.0))
        with self._lock:
            matched_rule_domains = [
                r["domain"]
                for r in self._rules
                if not _is_ip_literal(r["domain"]) and _domain_matches_rule(dom, r["domain"])
            ]
            if not matched_rule_domains:
                return

            exp = self._clock() + ttl
            for r_dom in matched_rule_domains:
                bucket = self._resolved_cache.setdefault(r_dom, {})
                bucket[ip_clean] = exp
                # Alan adı başına bellek sınırı (tek CDN tüm tabloyu boğmasın)
                if len(bucket) > 128:
                    oldest_ip = min(bucket.items(), key=lambda kv: kv[1])[0]
                    bucket.pop(oldest_ip, None)
            self._rebuild_snapshot_locked()

    def backfill_from_cache(self, entries: list[tuple[str, str, int]] | list[tuple[str, str]]) -> int:
        """
        Yeni bir alan adı kuralı eklendiğinde, `DomainCache`'te daha önce
        keşfedilmiş alt alan adı IP'lerini (örn. `rr3...googlevideo.com`)
        anında tabloya aktarır.
        """
        added = 0
        now = self._clock()
        with self._lock:
            if not self._rules:
                return 0
            rule_doms = [r["domain"] for r in self._rules if not _is_ip_literal(r["domain"])]
            if not rule_doms:
                return 0
            for item in entries:
                dom_raw, ip_raw = item[0], item[1]
                dom = normalize_domain_target(dom_raw)
                ip_clean = _canonical_ip(ip_raw)
                if not dom or not ip_clean:
                    continue
                for r_dom in rule_doms:
                    if _domain_matches_rule(dom, r_dom):
                        bucket = self._resolved_cache.setdefault(r_dom, {})
                        if ip_clean not in bucket:
                            added += 1
                        bucket[ip_clean] = now + 1800.0
                        self._cap_domain_bucket(bucket)
            if added:
                self._rebuild_snapshot_locked()
        return added

    def refresh_expiring_domains(self, lead_s: float = 300.0) -> None:
        """30 dk TTL dolmadan aktif alan adı kurallarının IP'lerini arka planda tazeler."""
        now = self._clock()
        with self._lock:
            to_refresh: list[str] = []
            for r in self._rules:
                dom = r["domain"]
                if _is_ip_literal(dom) or dom in to_refresh or dom in self._inflight_domains:
                    continue
                bucket = self._resolved_cache.get(dom)
                if not bucket or max(bucket.values(), default=0.0) <= (now + lead_s):
                    to_refresh.append(dom)
            if not to_refresh:
                return
            self._inflight_domains.update(to_refresh)
            gen = self._resolve_gen

        t = threading.Thread(
            target=self._resolve_worker,
            args=(gen, to_refresh),
            name="FlowCap-DomainRefresh",
            daemon=True,
        )
        t.start()

    def lookup_domain(
        self,
        observed_domain: str | None,
        exe_name: str | None = None,
    ) -> tuple[str, str] | None:
        """
        TLS ClientHello SNI alan adını doğrudan kural tablosuyla eşleştirir
        (paylaşımlı CDN IP'lerini kirletmeden 0 ms SNI-first eşleme).
        """
        if not observed_domain:
            return None
        obs = normalize_domain_target(observed_domain)
        if not obs:
            return None
        exe_norm = exe_name.lower() if exe_name else None
        with self._lock:
            best: tuple[int, int, str, str] | None = None
            for r in self._rules:
                r_dom = r["domain"]
                if _is_ip_literal(r_dom):
                    continue
                if not _domain_matches_rule(obs, r_dom):
                    continue
                r_exe = r["exe"]
                if r_exe != "*" and (exe_norm is None or r_exe != exe_norm):
                    continue
                act = r["action"]
                rank = (0 if act == DOMAIN_ACTION_BLOCK else 1, 0 if r_exe != "*" else 1)
                if best is None or rank < (best[0], best[1]):
                    best = (rank[0], rank[1], act, r_dom)
            return (best[2], best[3]) if best is not None else None

    def _rebuild_snapshot_locked(self) -> None:
        """
        Sıcak yol için yeni bir değişmez `ip -> kurallar` sözlüğü inşa edip
        tek referans atamasıyla devreye alır. Süresi dolmuş IP'leri temizler.
        """
        now = self._clock()

        # Süresi dolmuş önbellek kayıtlarını temizle
        for dom in list(self._resolved_cache.keys()):
            ip_dict = self._resolved_cache[dom]
            expired_ips = [ip_s for ip_s, exp in ip_dict.items() if exp <= now]
            for ip_s in expired_ips:
                ip_dict.pop(ip_s, None)
            if not ip_dict:
                self._resolved_cache.pop(dom, None)

        temp_map: dict[str, list[tuple[str, str, str, float]]] = {}
        total_entries = 0

        # Önce doğrudan IP kurallarını ekle, ardından alan adı kurallarına round-robin kota ver
        # (tek bir yüksek IP'li CDN kuralı diğer kuralları aç bırakmasın)
        ordered_rules = sorted(
            self._rules,
            key=lambda r: (0 if r["action"] == DOMAIN_ACTION_BLOCK else 1, 0 if r["exe"] != "*" else 1),
        )
        seen_pairs: set[tuple[str, str, str, str]] = set()
        domain_rule_queues: list[tuple[dict[str, str], list[tuple[str, float]]]] = []

        for rule in ordered_rules:
            exe = rule["exe"]
            dom = rule["domain"]
            act = rule["action"]

            if _is_ip_literal(dom):
                ip_key = _canonical_ip(dom) or dom
                dedup_k = (ip_key, exe, dom, act)
                if dedup_k not in seen_pairs and total_entries < MAX_DOMAIN_IP_ENTRIES:
                    seen_pairs.add(dedup_k)
                    temp_map.setdefault(ip_key, []).append((exe, dom, act, float("inf")))
                    total_entries += 1
            else:
                candidates: list[tuple[str, float]] = []
                for cached_dom, ip_dict in self._resolved_cache.items():
                    if _domain_matches_rule(cached_dom, dom):
                        for ip_s, exp in ip_dict.items():
                            if exp > now:
                                candidates.append((ip_s, exp))
                if candidates:
                    # En taze TTL'li IP'ler öncelikli
                    candidates.sort(key=lambda pair: pair[1], reverse=True)
                    domain_rule_queues.append((rule, candidates))

        round_idx = 0
        while domain_rule_queues and total_entries < MAX_DOMAIN_IP_ENTRIES:
            progressed = False
            for rule, candidates in domain_rule_queues:
                if round_idx >= len(candidates):
                    continue
                progressed = True
                if total_entries >= MAX_DOMAIN_IP_ENTRIES:
                    break
                ip_s, exp = candidates[round_idx]
                exe, dom, act = rule["exe"], rule["domain"], rule["action"]
                dedup_k = (ip_s, exe, dom, act)
                if dedup_k not in seen_pairs:
                    seen_pairs.add(dedup_k)
                    temp_map.setdefault(ip_s, []).append((exe, dom, act, exp))
                    total_entries += 1
            if not progressed:
                break
            round_idx += 1

        # Her IP için `block` kurallarını `throttle` kurallarının önüne sırala
        final_snap: dict[str, tuple[tuple[str, str, str, float], ...]] = {}
        for ip_s, entries in temp_map.items():
            entries.sort(key=lambda e: (0 if e[2] == DOMAIN_ACTION_BLOCK else 1, 0 if e[0] != "*" else 1))
            final_snap[ip_s] = tuple(entries)

        self._ip_snapshot = final_snap

    def lookup_ip(
        self,
        remote_ip: str | None,
        exe_name: str | None = None,
    ) -> tuple[str, str] | None:
        """
        Sıcak paket yolunda çağrılır (O(1), kilitsiz).
        Verilen uzak IP ve (biliniyorsa) `.exe` adı için eşleşen en yüksek
        öncelikli `(action, domain)` çiftini, eşleşme yoksa `None` döndürür.

        Not: `exe="*"` (genel) kara liste kuralları, `exe_name=None` (henüz port
        tablosunda olmayan yeni bağlantı) durumunda bile 0 ms'de eşleşir!
        """
        if not remote_ip or not self._ip_snapshot:
            return None
        entries = self._ip_snapshot.get(remote_ip)
        if not entries:
            return None

        now = self._clock()
        exe_norm = exe_name.lower() if exe_name else None

        for exe_scope, domain_label, action, expires_at in entries:
            if now > expires_at:
                continue
            if exe_scope == "*" or (exe_norm is not None and exe_scope == exe_norm):
                return action, domain_label
        return None

    @property
    def has_ip_rules(self) -> bool:
        """Sıcak IP tablosunda en az bir aktif kural var mı (O(1), kilitsiz)."""
        return bool(self._ip_snapshot)

    def mapped_ip_count(self) -> int:
        """Şu an sıcak tabloda izlenen benzersiz hedef IP sayısını döndürür."""
        return len(self._ip_snapshot)


class _HotStatsBatcher:
    """
    Sıcak paket döngüsü (`_recv_loop_batch`) içinde kilitsiz olarak biriktirilen
    izinli bayt, sınıflandırıcı ve upload metriklerini 64 pakette veya 40 ms'de
    bir tek kilit altında boşaltan iş parçacığı-yerel toplayıcı.
    """

    __slots__ = (
        "_counters",
        "_classifier",
        "_sni_inspector",
        "_allowed",
        "_cls_stats",
        "_uploads",
        "pending_packets",
        "_last_flush",
        "_flush_pkts",
        "_flush_interval_s",
    )

    def __init__(
        self,
        counters: SessionCounters,
        classifier: TrafficClassifier | None,
        sni_inspector: Any,
        *,
        flush_pkts: int = 64,
        flush_interval_s: float = 0.04,
    ) -> None:
        self._counters = counters
        self._classifier = classifier
        self._sni_inspector = sni_inspector
        self._allowed: dict[tuple[str | None, str], int] = {}
        self._cls_stats: dict[str, list[int]] = {}
        self._uploads: dict[tuple[str, str | None], int] = {}
        self.pending_packets: int = 0
        self._last_flush: float = time.monotonic()
        self._flush_pkts: int = max(1, int(flush_pkts))
        self._flush_interval_s: float = max(0.005, float(flush_interval_s))

    def add_allowed(self, exe_name: str | None, direction: str, pkt_len: int) -> None:
        key = (exe_name, direction)
        self._allowed[key] = self._allowed.get(key, 0) + pkt_len

    def add_classifier(self, exe_name: str, is_outbound: bool, pkt_len: int, is_udp: bool) -> None:
        bucket = self._cls_stats.get(exe_name)
        if bucket is None:
            if is_outbound:
                self._cls_stats[exe_name] = [0, 0, 1, pkt_len, 1 if is_udp else 0]
            else:
                self._cls_stats[exe_name] = [1, pkt_len, 0, 0, 1 if is_udp else 0]
        else:
            if is_outbound:
                bucket[2] += 1
                bucket[3] += pkt_len
            else:
                bucket[0] += 1
                bucket[1] += pkt_len
            if is_udp:
                bucket[4] += 1

    def add_upload(self, exe_name: str, remote_ip: str | None, pkt_len: int) -> None:
        key = (exe_name, remote_ip)
        self._uploads[key] = self._uploads.get(key, 0) + pkt_len

    def mark_batch(self, pkt_count: int) -> None:
        self.pending_packets += pkt_count

    def maybe_flush(self) -> None:
        if self.pending_packets <= 0:
            return
        if self.pending_packets >= self._flush_pkts:
            self.flush()
            return
        now = time.monotonic()
        if (now - self._last_flush) >= self._flush_interval_s:
            self.flush(now)

    def flush(self, now: float | None = None) -> None:
        if self._allowed:
            self._counters.record_allowed_batch(self._allowed)
            self._allowed.clear()
        if self._cls_stats and self._classifier is not None:
            self._classifier.record_batch(self._cls_stats)
            self._cls_stats.clear()
        if self._uploads and self._sni_inspector is not None:
            if hasattr(self._sni_inspector, "record_upload_batch"):
                self._sni_inspector.record_upload_batch(self._uploads)
            else:
                for (exe, rip), nbytes in self._uploads.items():
                    self._sni_inspector.record_upload(exe, rip, nbytes)
            self._uploads.clear()
        self.pending_packets = 0
        self._last_flush = time.monotonic() if now is None else now


# ---------------------------------------------------------------------------
# Ana WinDivert Paket Motoru
# ---------------------------------------------------------------------------
class PacketEngine:
    """
    WinDivert paket yakalama döngüsünü, gecikme kuyruğunu, `send_tcp_rst()`
    aktif reddetme mekanizmasını ve 0 ms IP kara listesini yöneten ana motor.
    """

    def __init__(
        self,
        monitor: SystemMonitor,
        safety_filter: SafetyFilter,
        policy: PolicyEngine,
        counters: SessionCounters,
        *,
        classifier: TrafficClassifier | None = None,
        sni_inspector: Any = None,
        domain_table: DomainRuleTable | None = None,
        event_log: EventLog | None = None,
        auto_block_telemetry: bool = True,
        send_remote_rst: bool = False,
        rtt_provider: Callable[[], float | None] | None = None,
        enable_rwnd_shaping: bool = True,
        filter_expr: str = WINDIVERT_FILTER,
        max_queue_size: int = MAX_DELAY_QUEUE_SIZE,
    ) -> None:
        self._monitor = monitor
        self._safety = safety_filter
        self._policy = policy
        self._counters = counters
        self._classifier = classifier
        self._sni_inspector = sni_inspector
        self._domain_table = domain_table if domain_table is not None else DomainRuleTable()
        self._event_log = event_log
        self._auto_block_telemetry: bool = bool(auto_block_telemetry)
        self._send_remote_rst: bool = bool(send_remote_rst)
        self._rtt_provider = rtt_provider
        self._enable_rwnd_shaping: bool = bool(enable_rwnd_shaping)
        self._tcp_shaper = TcpWindowShaper()
        self._telemetry_blocked_count: int = 0
        self._filter_expr = filter_expr
        self._max_queue_size = max(100, int(max_queue_size))

        # Yaşam döngüsü kilitleri ve tutamaçları
        self._state_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._handle: pydivert.WinDivert | None = None
        self._stop_event = threading.Event()
        self._recv_thread: threading.Thread | None = None
        self._release_thread: threading.Thread | None = None

        # Gecikme kuyruğu (min-heap): (release_time, seq, packet, exe_name, direction, pkt_len)
        self._queue_cond = threading.Condition()
        self._delay_heap: list[tuple[float, int, Any, str | None, str, int]] = []
        self._queue_per_exe: dict[str, int] = {}
        self._seq: int = 0

        # TCP RST hız sınırlayıcı (rate_key -> [pencere_başlangıcı, sayaç])
        self._rst_lock = threading.Lock()
        self._rst_windows: dict[str, list[float | int]] = {}
        self._rst_sent_count: int = 0

        # Hata / sağlık istatistikleri ve GIL anahtarlama süresi yedeği
        self._error_count: int = 0
        self._prev_switch_interval: float | None = None

    @property
    def is_open(self) -> bool:
        """WinDivert oturumu şu an açık ve paket yakalıyor mu?"""
        with self._state_lock:
            return self._handle is not None and not self._stop_event.is_set()

    @property
    def rst_sent_count(self) -> int:
        """Oturum boyunca yerel uygulamalara enjekte edilen toplam TCP RST sayısı."""
        return self._rst_sent_count

    @property
    def telemetry_blocked_count(self) -> int:
        """SNI-Only Telemetri Kalkanı tarafından kesilen bağlantı sayısı."""
        return self._telemetry_blocked_count

    @property
    def rwnd_clamped_count(self) -> int:
        """TCP Receive Window (RWND) şekillendirmesi uygulanan giden ACK sayısı."""
        return self._tcp_shaper.clamped_packets

    @property
    def auto_block_telemetry(self) -> bool:
        return self._auto_block_telemetry

    def set_auto_block_telemetry(self, enabled: bool) -> None:
        self._auto_block_telemetry = bool(enabled)

    def reset_counters(self) -> None:
        """
        Oturum sıfırlamada RST, telemetri ve RWND sayaçlarını temizler.
        Açık TCP bağlantılarının `wscale` tablosuna dokunmaz (thread-güvenli!).
        """
        self._rst_sent_count = 0
        self._telemetry_blocked_count = 0
        self._tcp_shaper.reset_counter_only()

    @property
    def domain_table(self) -> DomainRuleTable:
        return self._domain_table

    # ------------------------------------------------------------------
    # Açma ve Temiz Kapanış (Gerçek Uyku Modu)
    # ------------------------------------------------------------------
    def open(self) -> None:
        """
        WinDivert oturumunu açar ve paket yakalama + serbest bırakma
        thread'lerini başlatır. Zaten açıksa hiçbir şey yapmaz.
        """
        with self._state_lock:
            if self._handle is not None:
                return

            self._stop_event.clear()
            # Önceki oturumdan kalmış olabilecek bayat gecikme paketlerini temizle
            with self._queue_cond:
                self._delay_heap.clear()
                self._queue_per_exe.clear()

            self._monitor.start_flow_watcher()
            try:
                handle = pydivert.WinDivert(self._filter_expr)
                handle.open()
                configure_windivert_queue(handle)
            except Exception:
                self._monitor.stop_flow_watcher(timeout=1.0)
                raise
            self._handle = handle

            # Yüksek hızlı paket iletiminde UI / psutil GIL bekletmesini 5 ms -> 1 ms'ye düşür
            if os.name == "nt" and self._prev_switch_interval is None:
                try:
                    self._prev_switch_interval = sys.getswitchinterval()
                    sys.setswitchinterval(0.001)
                except Exception:
                    self._prev_switch_interval = None

            self._release_thread = threading.Thread(
                target=self._release_loop,
                name="FlowCap-DelayRelease",
                daemon=True,
            )
            self._recv_thread = threading.Thread(
                target=self._recv_loop,
                name="FlowCap-PacketLoop",
                daemon=True,
            )
            self._release_thread.start()
            self._recv_thread.start()
            logger.info("WinDivert oturumu açıldı (toplu hızlı yol etkin).")

    def close(self, timeout: float = 2.5) -> None:
        """
        WinDivert oturumunu yarış durumu olmadan tamamen kapatır (Katman 4):
        1. Durdurma bayrağı + `WinDivertShutdown(RECV)` ile `recv()` ve `release` uyandırılır.
        2. İşçi thread'ler (`recv`, `release`) tamamen bitene kadar beklenir (sıra ve close yarışı 0).
        3. Kalan gecikme kuyruğu tek seferde sıralı boşaltılır, `_send_lock` altında `handle.close()`.
        4. Tüm durum sıfırlaması (`_delay_heap`, `_tcp_shaper`, `flow_watcher`) `_state_lock` altında biter.
        """
        with self._state_lock:
            handle = self._handle
            if handle is None:
                return

            self._stop_event.set()
            with self._queue_cond:
                self._queue_cond.notify_all()

            # WinDivertRecv / WinDivertRecvEx bekleyişini gönderim yönünü kapatmadan nazikçe kır
            shutdown_windivert_handle(handle, WINDIVERT_SHUTDOWN_RECV)

            recv_t = self._recv_thread
            rel_t = self._release_thread
            self._recv_thread = None
            self._release_thread = None

            # Önce her iki işçi thread'in çıkmasını bekle (hem WinDivertClose hem sıra yarışı 0)
            join_wait = min(max(0.5, float(timeout)), 1.5)
            if recv_t is not None and recv_t.is_alive() and recv_t is not threading.current_thread():
                recv_t.join(timeout=join_wait)
            if rel_t is not None and rel_t.is_alive() and rel_t is not threading.current_thread():
                rel_t.join(timeout=join_wait)

            # İşçiler durduktan sonra kuyrukta kalan paketleri tek seferde ve tam sırayla serbest bırak
            self._flush_delay_queue_now(handle)

            # Close'u _send_lock altında yap ki aktif handle.send() / WinDivertSendEx ile yarışmasın
            with self._send_lock:
                try:
                    handle.close()
                except Exception as exc:
                    logger.warning("WinDivert kapatılırken uyarı: %s", exc)
                self._handle = None

            # Hala uyanmayan thread varsa close() sonrası son kısa bekleme
            if recv_t is not None and recv_t.is_alive() and recv_t is not threading.current_thread():
                recv_t.join(timeout=0.5)
            if rel_t is not None and rel_t.is_alive() and rel_t is not threading.current_thread():
                rel_t.join(timeout=0.5)

            if self._prev_switch_interval is not None:
                try:
                    sys.setswitchinterval(self._prev_switch_interval)
                except Exception:
                    pass
                self._prev_switch_interval = None

            with self._queue_cond:
                self._delay_heap.clear()
                self._queue_per_exe.clear()
            self._tcp_shaper.reset()
            self._monitor.stop_flow_watcher(timeout=min(timeout, 1.5))

        logger.info("WinDivert oturumu kapatıldı (gerçek uyku / temiz kapanış).")

    # ------------------------------------------------------------------
    # Güvenli Paket Gönderimi ve Aktif Reddetme (send_tcp_rst)
    # ------------------------------------------------------------------
    def _safe_send(self, handle: pydivert.WinDivert | None, packet: Any) -> bool:
        """Paketi içeriğine dokunmadan (`recalculate_checksum=False`) geri bırakır."""
        if handle is None:
            return False
        with self._send_lock:
            try:
                handle.send(packet, recalculate_checksum=False)
                return True
            except Exception:
                return False

    def _allow_rst(self, rate_key: str) -> bool:
        """
        Uygulama / anahtar başına saniyede en fazla `MAX_RST_PER_SEC` (50) RST
        üretilmesine izin verir; fazlası sessizce standart `Drop`'a düşer.
        """
        now = time.monotonic()
        with self._rst_lock:
            if len(self._rst_windows) > 256:
                stale = [k for k, v in self._rst_windows.items() if (now - float(v[0])) > 5.0]
                for k in stale:
                    self._rst_windows.pop(k, None)
                if len(self._rst_windows) > 256:
                    oldest = sorted(self._rst_windows.items(), key=lambda kv: float(kv[1][0]))[:64]
                    for k, _ in oldest:
                        self._rst_windows.pop(k, None)

            win = self._rst_windows.get(rate_key)
            if win is None or (now - float(win[0])) >= 1.0:
                self._rst_windows[rate_key] = [now, 1]
                return True
            if int(win[1]) >= MAX_RST_PER_SEC:
                return False
            win[1] = int(win[1]) + 1
            return True

    def send_tcp_rst(
        self,
        handle: pydivert.WinDivert | None,
        packet: Any,
        rate_key: str = "__global__",
    ) -> bool:
        """
        Engellenen giden TCP paketinin yerine yerel uygulamaya `TCP RST+ACK`
        enjekte eder (PROJECT_SPEC §5).

        Herhangi bir hata oluşursa veya hız sınırı aşılırsa motor çökmez;
        güvenli şekilde `False` döner (orijinal paket zaten gönderilmediği için
        standart `Drop` uygulanmış olur).
        """
        if handle is None:
            return False
        try:
            # Önce geçerli RST kurulabilir mi kontrol et (boşuna hız kotası yakma!)
            rst_pkt = build_tcp_rst_packet(packet)
            if rst_pkt is None:
                return False
            if not self._allow_rst(rate_key):
                return False
            # Uzak RST paketini de _send_lock dışında hazırla (kilit süresi minimum!)
            remote_rst = build_remote_tcp_rst_packet(packet) if self._send_remote_rst else None
            with self._send_lock:
                # Canlı oturumda tutamaç kapandıysa gönderme; birim testindeki sahte handle'lara izin ver
                if self._stop_event.is_set() and self._handle is None:
                    return False
                handle.send(rst_pkt, recalculate_checksum=True)
                if remote_rst is not None:
                    try:
                        handle.send(remote_rst, recalculate_checksum=True)
                    except Exception:
                        pass
            self._rst_sent_count += 1
            return True
        except Exception as exc:
            logger.debug("TCP RST gönderilemedi (standart Drop'a düşüldü): %s", exc)
            return False

    def _flush_delay_queue_now(self, handle: pydivert.WinDivert) -> None:
        """Kapanışta kuyrukta bekleyen tüm paketleri sıra bozulmadan serbest bırakır."""
        with self._queue_cond:
            pending = sorted(self._delay_heap, key=lambda item: (item[0], item[1]))
            self._delay_heap.clear()
            self._queue_per_exe.clear()

        for _, _, packet, exe_name, direction, pkt_len in pending:
            if self._safe_send(handle, packet):
                self._counters.record_allowed(exe_name, direction, pkt_len)

    # ------------------------------------------------------------------
    # Ana Paket Yakalama Döngüsü (WinDivert 2.2 Toplu Hızlı Yol + Tekli Yedek)
    # ------------------------------------------------------------------
    def _safe_send_batch_in_place(
        self,
        batch_io: WinDivertBatchIO,
        recv_len: int,
        pkt_count: int,
    ) -> bool:
        """Tüm batch `PASS` ise tek kilit + sıfır kopya ile çekirdeğe geri enjekte eder."""
        with self._send_lock:
            handle = self._handle
            if handle is None:
                return False
            raw_handle = getattr(handle, "_handle", None)
            if raw_handle is None:
                return False
            return batch_io.send_all_in_place(raw_handle, recv_len, pkt_count)

    def _safe_send_batch_selected(
        self,
        batch_io: WinDivertBatchIO,
        selected: list[tuple[int, int, int]],
    ) -> bool:
        """Karma batch içindeki tüm `PASS` paketlerini tek `WinDivertSendEx` çağrısıyla gönderir."""
        if not selected:
            return True
        with self._send_lock:
            handle = self._handle
            if handle is None:
                return False
            raw_handle = getattr(handle, "_handle", None)
            if raw_handle is None:
                return False
            return batch_io.send_selected(raw_handle, selected)

    def _recv_loop(self) -> None:
        """
        WinDivert'ten paketleri okur ve karar yolundan geçirir.
        Gerçek Windows WinDivert tutamacı varsa sıfır-kopya `WinDivertRecvEx`/
        `WinDivertSendEx` toplu yolunu kullanır; test/sahte tutamaçlarda tekli
        `handle.recv()` yoluna otomatik düşer.
        """
        boost_current_thread_priority()
        handle = self._handle
        if handle is None:
            return

        if os.name == "nt" and getattr(handle, "_handle", None) is not None:
            self._recv_loop_batch()
            return

        while not self._stop_event.is_set():
            handle = self._handle
            if handle is None:
                break

            try:
                packet = handle.recv()
            except Exception as exc:
                if self._stop_event.is_set() or self._handle is None:
                    break
                self._error_count += 1
                logger.warning("Paket okuma hatası (#%d): %s", self._error_count, exc)
                time.sleep(0.05)
                continue

            # --- Katman 1: Fail-Open Koruma Bloğu ---
            try:
                self._handle_packet(handle, packet)
            except Exception as exc:
                self._error_count += 1
                logger.debug("Paket işleme hatası -> fail-open: %s", exc)
                self._safe_send(handle, packet)

    def _recv_loop_batch(self) -> None:
        """
        WinDivert 2.2 yerel toplu (batch) yakalama ve sıfır-kopya geri enjekte döngüsü.
        80+ Mbps trafikte sistem çağrısı ve Python kilit sayısını ~30-60x azaltır.
        """
        batch_io = WinDivertBatchIO()
        stats = _HotStatsBatcher(
            self._counters,
            self._classifier,
            self._sni_inspector,
        )
        ip_cache: dict[bytes, str] = {}

        try:
            while not self._stop_event.is_set():
                handle = self._handle
                if handle is None:
                    break
                raw_handle = getattr(handle, "_handle", None)
                if raw_handle is None:
                    break

                try:
                    recv_len, pkt_count = batch_io.recv_batch(raw_handle)
                except Exception as exc:
                    if self._stop_event.is_set() or self._handle is None:
                        break
                    self._error_count += 1
                    logger.warning("Toplu paket okuma hatası (#%d): %s", self._error_count, exc)
                    time.sleep(0.05)
                    continue

                if recv_len <= 0 or pkt_count <= 0:
                    continue

                # --- Katman 1: Fail-Open Koruma Bloğu ---
                try:
                    self._process_batch_buffer(handle, batch_io, recv_len, pkt_count, stats, ip_cache)
                except Exception as exc:
                    self._error_count += 1
                    logger.debug("Toplu paket işleme hatası -> fail-open: %s", exc)
                    self._safe_send_batch_in_place(batch_io, recv_len, pkt_count)
        finally:
            try:
                stats.flush()
            except Exception:
                pass

    def _process_batch_buffer(
        self,
        handle: Any,
        batch_io: WinDivertBatchIO,
        recv_len: int,
        pkt_count: int,
        stats: _HotStatsBatcher,
        ip_cache: dict[bytes, str],
        *,
        in_place_sender: Callable[[int, int], bool] | None = None,
        selected_sender: Callable[[list[tuple[int, int, int]]], bool] | None = None,
    ) -> None:
        """
        `batch_io.recv_view` içindeki `pkt_count` adet ham paketi tek geçişte
        değerlendirir, `PASS` paketlerini istatistik/log kilitlerinden ÖNCE
        çekirdeğe geri enjekte eder ve nadir `DELAY`/`REJECT`/`DROP` paketlerini
        işler. (`in_place_sender` / `selected_sender` birim testleri için enjekte
        edilebilir.)
        """
        mv = batch_io.recv_view
        addrs = batch_io.recv_addrs
        send_in_place = in_place_sender or (
            lambda rlen, pcnt: self._safe_send_batch_in_place(batch_io, rlen, pcnt)
        )
        send_selected = selected_sender or (
            lambda sel: self._safe_send_batch_selected(batch_io, sel)
        )

        frames = split_batch_frames(mv, recv_len, pkt_count)
        if frames is None:
            # Çerçeve belirsizse fail-open: tüm tamponu dokunmadan geri enjekte et
            send_in_place(recv_len, pkt_count)
            return

        # Sıcak döngüde öznitelik aramalarını yerel değişkenlere al
        monitor_lookup = self._monitor.lookup
        self_pid = self._safety.self_pid
        domain_table = self._domain_table
        has_ip_rules = domain_table.has_ip_rules
        domain_lookup_ip = domain_table.lookup_ip
        policy_decide = self._policy.decide
        policy_dl_cap_info = self._policy.effective_download_cap_info
        fast_restricted_exes = self._policy._fast_cache[1]
        classifier = self._classifier
        sni_insp = self._sni_inspector
        event_log = self._event_log
        auto_block_tel = self._auto_block_telemetry
        rwnd_enabled = self._enable_rwnd_shaping
        tcp_shaper = self._tcp_shaper
        batch_now = time.monotonic() if rwnd_enabled else 0.0
        rtt_s = 0.045
        if rwnd_enabled and self._rtt_provider is not None:
            try:
                raw_rtt = self._rtt_provider()
                if raw_rtt is not None and raw_rtt > 0:
                    rtt_s = max(0.012, min(0.15, float(raw_rtt) / 1000.0))
            except Exception:
                pass
        recv_cbuf = batch_io.recv_cbuf

        all_pass = True
        pass_indices: list[tuple[int, int, int]] = []
        delay_items: list[tuple[Any, str, str, int, float]] = []
        # (packet, rate_key, owner_exe, pkt_len, log_tuple_or_None)
        reject_items: list[tuple[Any, str, str | None, int, tuple[Any, ...] | None]] = []
        blocked_items: list[tuple[str | None, int, tuple[Any, ...] | None]] = []
        tls_samples: list[tuple[str, bytes, str]] = []

        for idx, (off, pkt_len) in enumerate(frames):
            addr = addrs[idx]
            ip_ver, proto_num, src_port, dst_port, payload_off, payload_len = parse_raw_l3_l4(
                mv, off, pkt_len
            )
            if proto_num == 0:
                pass_indices.append((idx, off, pkt_len))
                continue

            is_tcp = proto_num == PROTO_TCP
            is_udp = not is_tcp
            proto = "tcp" if is_tcp else "udp"
            is_outbound = bool(addr.Outbound)
            direction = DIR_UP if is_outbound else DIR_DOWN
            local_port = src_port if is_outbound else dst_port

            owner = monitor_lookup(proto, local_port) if local_port else None

            # 1. Katman 3 (Loopback / DNS / DHCP) ve Katman 2 (Korumalı Süreçler)
            vital_ports = VITAL_TCP_PORTS if is_tcp else VITAL_UDP_PORTS
            if (
                addr.Loopback
                or is_raw_loopback(mv, off, ip_ver)
                or src_port in vital_ports
                or dst_port in vital_ports
            ):
                pass_indices.append((idx, off, pkt_len))
                stats.add_allowed(owner.exe_name if owner else None, direction, pkt_len)
                continue

            if owner is not None:
                pid = owner.pid
                exe_raw = owner.exe_name
                if (
                    pid in PROTECTED_PIDS
                    or pid == self_pid
                    or (exe_raw and exe_raw.strip().lower() in PROTECTED_PROCESS_NAMES)
                ):
                    pass_indices.append((idx, off, pkt_len))
                    stats.add_allowed(exe_raw, direction, pkt_len)
                    continue

            # 2. 0 ms Hedef IP Kara Listesi (yalnızca aktif IP kuralı varsa inet_ntop yap!)
            owner_exe = owner.exe_name if owner else None
            remote_addr: str | None = None
            dom_match: tuple[str, str] | None = None
            if has_ip_rules:
                remote_addr = extract_remote_ip_str(mv, off, ip_ver, is_outbound, ip_cache)
                dom_match = domain_lookup_ip(remote_addr, owner_exe)
                if dom_match is not None and dom_match[0] == DOMAIN_ACTION_BLOCK:
                    all_pass = False
                    matched_domain = dom_match[1]
                    app_label = owner_exe or "new-port"
                    log_info = (
                        ("blacklist_ip", app_label, owner_exe, matched_domain, remote_addr)
                        if event_log is not None
                        else None
                    )
                    if is_tcp and is_outbound:
                        pkt_obj = batch_io.materialize_packet(idx, off, pkt_len)
                        reject_items.append(
                            (pkt_obj, owner_exe or "__blacklist__", owner_exe, pkt_len, log_info)
                        )
                    else:
                        blocked_items.append((owner_exe, pkt_len, log_info))
                    continue

            # TCP RWND akış takibi (kara liste kontrolünden SONRA; susturulmuş uygulama SYN
            # spam'i 2048'lik LRU tablosunu boşaltamasın; gelen SYN+ACK ile RFC 7323 doğrulanır).
            tcp_l4_off: int | None = None
            if rwnd_enabled and is_tcp:
                if is_outbound:
                    if (
                        owner_exe is None
                        or owner_exe not in fast_restricted_exes
                        or self._policy.effective_state(owner_exe) != STATE_MUTE
                    ):
                        tcp_l4_off = tcp_shaper.observe_outbound_tcp_raw(
                            mv, off, pkt_len, ip_ver, src_port, dst_port, now=batch_now
                        )
                else:
                    tcp_shaper.observe_inbound_tcp_raw(
                        mv, off, pkt_len, ip_ver, src_port, dst_port, now=batch_now
                    )

            # 3. Katman 1 Fail-Open: Sahibi henüz bilinmeyen normal paketleri serbest bırak
            if owner is None or not owner_exe:
                pass_indices.append((idx, off, pkt_len))
                stats.add_allowed(None, direction, pkt_len)
                continue

            # 4. Sıfır Ayarlı Trafik Sınıflandırıcı (iş parçacığı-yerel toplama)
            if classifier is not None:
                stats.add_classifier(owner_exe, is_outbound, pkt_len, is_udp)

            # 5. Giden Trafik: Upload Kalkanı + Sıfır-Kopya TLS ClientHello SNI Kontrolü
            has_tcp_payload = is_tcp and payload_len > 0
            sni_domain_match: tuple[str, str] | None = None
            if is_outbound:
                if sni_insp is not None and (is_udp or has_tcp_payload or pkt_len > 80):
                    if remote_addr is None:
                        remote_addr = extract_remote_ip_str(mv, off, ip_ver, True, ip_cache)
                    stats.add_upload(owner_exe, remote_addr, pkt_len)

                # Yalnızca 2 bayt kontrolü (`0x16 ... 0x01`) ile %99.99 HTTPS upload'ta 0 kopya!
                if (
                    is_tcp
                    and dst_port == 443
                    and payload_len >= 43
                    and mv[payload_off] == 0x16
                    and mv[payload_off + 5] == 0x01
                ):
                    sample_len = payload_len if payload_len <= 2048 else 2048
                    payload_bytes = bytes(mv[payload_off : payload_off + sample_len])
                    sni_host = parse_tls_client_hello_sni(payload_bytes)
                    if remote_addr is None:
                        remote_addr = extract_remote_ip_str(mv, off, ip_ver, True, ip_cache)

                    # 5A. SNI-First kullanıcı alan adı engelleme kuralı
                    if sni_host:
                        sni_domain_match = domain_table.lookup_domain(sni_host, owner_exe)
                        if sni_domain_match is not None and sni_domain_match[0] == DOMAIN_ACTION_BLOCK:
                            all_pass = False
                            pkt_obj = batch_io.materialize_packet(idx, off, pkt_len)
                            log_info = (
                                ("blacklist_sni", owner_exe, sni_domain_match[1], sni_host, remote_addr)
                                if event_log is not None
                                else None
                            )
                            reject_items.append((pkt_obj, owner_exe, owner_exe, pkt_len, log_info))
                            continue

                    # 5B. SNI-Only Otomatik Telemetri Kalkanı
                    if (
                        sni_host
                        and auto_block_tel
                        and self._policy.effective_state(owner_exe) != STATE_VIP
                        and is_auto_telemetry_domain(sni_host)
                    ):
                        all_pass = False
                        self._telemetry_blocked_count += 1
                        pkt_obj = batch_io.materialize_packet(idx, off, pkt_len)
                        log_info = (
                            ("telemetry_sni", owner_exe, sni_host, remote_addr)
                            if event_log is not None
                            else None
                        )
                        reject_items.append((pkt_obj, owner_exe, owner_exe, pkt_len, log_info))
                        continue

                    if sni_insp is not None and remote_addr:
                        tls_samples.append((remote_addr, payload_bytes, owner_exe))

            # 6. Politika Motoru Kararı (VIP / Otomatik / Kısıtlı / Susturulmuş)
            is_tcp_control = is_tcp and (not has_tcp_payload)
            force_throttle = (
                (dom_match is not None and dom_match[0] == DOMAIN_ACTION_THROTTLE)
                or (sni_domain_match is not None and sni_domain_match[0] == DOMAIN_ACTION_THROTTLE)
            )

            decision = policy_decide(
                exe_name=owner_exe,
                direction=direction,
                packet_len=pkt_len,
                is_tcp_control=is_tcp_control,
                is_tcp=is_tcp,
                force_throttle=force_throttle,
                normalized=True,
            )
            action = decision.action
            if action == ActionType.PASS:
                # Sıfır Paket Kayıplı TCP RWND Şekillendirme (yalnızca aktif indirme limitli
                # uygulamanın giden ACK paketlerinde — yerinde modifikasyon, 0 kopya!)
                if tcp_l4_off is not None:
                    cap_info = policy_dl_cap_info(owner_exe, normalized=True)
                    if cap_info is not None:
                        dl_cap, cap_scope = cap_info
                        tcp_shaper.clamp_outbound_ack_raw(
                            mv,
                            off,
                            pkt_len,
                            tcp_l4_off,
                            src_port,
                            dst_port,
                            dl_cap,
                            rtt_s,
                            scope=cap_scope,
                            now=batch_now,
                            cbuf=recv_cbuf,
                            addr=addr,
                        )
                pass_indices.append((idx, off, pkt_len))
                stats.add_allowed(owner_exe, direction, pkt_len)
            elif action == ActionType.DELAY:
                all_pass = False
                pkt_obj = batch_io.materialize_packet(idx, off, pkt_len)
                delay_items.append((pkt_obj, owner_exe, direction, pkt_len, decision.delay_seconds))
            elif action == ActionType.REJECT:
                all_pass = False
                pkt_obj = batch_io.materialize_packet(idx, off, pkt_len)
                reject_items.append((pkt_obj, owner_exe, owner_exe, pkt_len, None))
            else:
                all_pass = False
                blocked_items.append((owner_exe, pkt_len, None))

        # --- ANINDA GERİ ENJEKSİYON (tüm istatistik/log kilitlerinden ÖNCE!) ---
        if all_pass:
            send_in_place(recv_len, pkt_count)
        else:
            if pass_indices:
                send_selected(pass_indices)

        # --- ENJEKSİYON SONRASI İŞLEMLER (ayrı koruma: gönderilmiş batch asla 2. kez enjekte edilmez!) ---
        try:
            if not all_pass:
                for pkt_obj, exe_name, direction, pkt_len, delay_s in delay_items:
                    if self._enqueue_delayed(pkt_obj, exe_name, direction, pkt_len, delay_s):
                        self._counters.record_delayed(exe_name, pkt_len)
                    else:
                        self._policy.refund_tokens(exe_name, direction, pkt_len, normalized=True)
                        self._counters.record_blocked(exe_name, pkt_len)

                for pkt_obj, rate_key, owner_exe, pkt_len, log_info in reject_items:
                    rst_ok = self.send_tcp_rst(handle, pkt_obj, rate_key=rate_key)
                    self._counters.record_blocked(owner_exe, pkt_len)
                    if log_info is not None and event_log is not None:
                        self._emit_batch_block_log(event_log, log_info, rst_ok)

                for owner_exe, pkt_len, log_info in blocked_items:
                    self._counters.record_blocked(owner_exe, pkt_len)
                    if log_info is not None and event_log is not None:
                        self._emit_batch_block_log(event_log, log_info, False)

            if tls_samples and sni_insp is not None:
                for r_ip, p_bytes, exe_name in tls_samples:
                    sni_insp.enqueue_tls_sample(r_ip, p_bytes, exe_name=exe_name)

            stats.mark_batch(pkt_count)
            stats.maybe_flush()
        except Exception as post_exc:
            self._error_count += 1
            logger.debug("Enjeksiyon sonrası muhasebe hatası (çift enjeksiyon engellendi): %s", post_exc)

    @staticmethod
    def _emit_batch_block_log(
        event_log: EventLog,
        log_info: tuple[Any, ...],
        rst_ok: bool,
    ) -> None:
        """Toplu yolda biriken engelleme/telemetri olayını `EventLog`'a yazar."""
        kind = log_info[0]
        if kind == "blacklist_ip":
            _, app_label, owner_exe, matched_domain, remote_addr = log_info
            method_str = "TCP RST" if rst_ok else "Drop"
            event_log.add(
                CAT_UPLOAD,
                f"Blacklist blocked ({method_str}): {app_label} -> {matched_domain} ({remote_addr})",
                exe=owner_exe,
                domain=matched_domain,
                details={"ip": remote_addr, "method": method_str},
                dedup_key=f"blacklist:{app_label}:{matched_domain}",
                cooldown_s=10.0,
            )
        elif kind == "blacklist_sni":
            _, owner_exe, matched_domain, sni_host, remote_addr = log_info
            method_str = "SNI RST" if rst_ok else "Drop"
            event_log.add(
                CAT_UPLOAD,
                f"Blacklist blocked ({method_str}): {owner_exe} -> {matched_domain} ({sni_host})",
                exe=owner_exe,
                domain=matched_domain,
                details={"ip": remote_addr, "method": method_str},
                dedup_key=f"blacklist:{owner_exe}:{matched_domain}",
                cooldown_s=10.0,
            )
        elif kind == "telemetry_sni":
            _, owner_exe, sni_host, remote_addr = log_info
            method_str = "SNI RST" if rst_ok else "SNI Drop"
            event_log.add(
                CAT_UPLOAD,
                f"Telemetry blocked ({method_str}): {owner_exe} -> {sni_host}",
                exe=owner_exe,
                domain=sni_host,
                details={"ip": remote_addr, "method": method_str},
                dedup_key=f"telemetry:{owner_exe}:{sni_host}",
                cooldown_s=30.0,
            )

    def _handle_packet(self, handle: pydivert.WinDivert, packet: Any) -> None:
        """
        Tek bir paketi O(1) hızlı yoldan geçirir (PROJECT_SPEC §6):
        1. Hayati protokol / Korumalı sistem süreci -> Geçir
        2. 0 ms Hedef IP Kara Listesi -> TCP ise `send_tcp_rst`, UDP ise `Drop`
        3. Sahip bilinmiyorsa -> Fail-Open Geçir
        4. `PolicyEngine.decide()` -> PASS / DELAY / REJECT (TCP RST) / DROP
        """
        is_tcp = packet.tcp is not None
        is_udp = (not is_tcp) and (packet.udp is not None)
        if not is_tcp and not is_udp:
            self._safe_send(handle, packet)
            return

        proto = "tcp" if is_tcp else "udp"
        is_outbound = bool(packet.is_outbound)
        direction = DIR_UP if is_outbound else DIR_DOWN
        src_port = packet.src_port
        dst_port = packet.dst_port
        # src_addr / dst_addr her erişimde inet_ntop çağırdığı için tek seferde önbellekle
        src_addr = packet.src_addr
        dst_addr = packet.dst_addr
        local_port = src_port if is_outbound else dst_port
        remote_addr = dst_addr if is_outbound else src_addr
        pkt_len = len(packet.raw)

        # O(1) bellek içi sözlükten sahip süreci bul
        owner = self._monitor.lookup(proto, local_port) if local_port else None

        # 1. Hayati protokoller (DNS/DHCP/Loopback) ve Korumalı Windows Süreçleri
        #    (Sıfır-tahsisli hızlı kontrol; kara listede bile olsa asla engellenmez!)
        if self._safety.is_vital_or_protected_fast(
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            bool(packet.is_loopback),
            owner,
            is_tcp=is_tcp,
        ):
            self._safe_send(handle, packet)
            self._counters.record_allowed(owner.exe_name if owner else None, direction, pkt_len)
            return

        # 2. 0 ms Hedef IP Kara Listesi / Alan Adı Kural Kontrolü
        owner_exe = owner.exe_name if owner else None
        dom_match = self._domain_table.lookup_ip(remote_addr, owner_exe)
        if dom_match is not None and dom_match[0] == DOMAIN_ACTION_BLOCK:
            matched_domain = dom_match[1]
            rst_applied = False
            if is_tcp and is_outbound:
                rst_applied = self.send_tcp_rst(
                    handle,
                    packet,
                    rate_key=owner_exe or "__blacklist__",
                )
            self._counters.record_blocked(owner_exe, pkt_len)

            if self._event_log is not None:
                method_str = "TCP RST" if rst_applied else "Drop"
                app_label = owner_exe or "new-port"
                self._event_log.add(
                    CAT_UPLOAD,
                    f"Blacklist blocked ({method_str}): {app_label} -> {matched_domain} ({remote_addr})",
                    exe=owner_exe,
                    domain=matched_domain,
                    details={"ip": remote_addr, "method": method_str},
                    dedup_key=f"blacklist:{app_label}:{matched_domain}",
                    cooldown_s=10.0,
                )
            return

        # 3. Katman 1 Fail-Open: Sahibi henüz bilinmeyen normal paketleri serbest bırak
        if owner is None or not owner_exe:
            self._safe_send(handle, packet)
            self._counters.record_allowed(None, direction, pkt_len)
            return

        # 4. Sıfır Ayarlı Trafik Sınıflandırıcıya paket imzasını bildir (O(1))
        if self._classifier is not None:
            self._classifier.record(owner_exe, direction, pkt_len, is_udp=is_udp)

        # 5. DNS/SNI, SNI-First Alan Adı Kuralı, SNI-Only Telemetri Kalkanı ve Upload Kalkanı
        # Sıfır-kopya TCP yük uzunluğu kontrolü (her pakette `packet.payload` bytes kopyalamaz!)
        if is_tcp:
            tcp_hdr = packet.tcp
            tcp_raw = getattr(tcp_hdr, "raw", None)
            tcp_hlen = getattr(tcp_hdr, "header_len", None)
            if tcp_raw is not None and tcp_hlen is not None and tcp_hlen >= 20:
                has_tcp_payload = len(tcp_raw) > tcp_hlen
            else:
                has_tcp_payload = bool(packet.payload)
        else:
            has_tcp_payload = False

        sni_domain_match: tuple[str, str] | None = None
        if is_outbound:
            if self._sni_inspector is not None and (not is_tcp or has_tcp_payload or pkt_len > 80):
                self._sni_inspector.record_upload(owner_exe, remote_addr, pkt_len)
            # Yalnızca giden Port 443 TCP paketlerinin ilk TLS ClientHello yükünü incele
            # (Önce 2 bayt başlık kontrolü yap; veri yükleyen HTTPS paketlerinde payload kopyalama!)
            if is_tcp and dst_port == 443 and has_tcp_payload:
                looks_like_client_hello = True
                if tcp_raw is not None and tcp_hlen is not None and tcp_hlen >= 20:
                    rem_len = len(tcp_raw) - tcp_hlen
                    looks_like_client_hello = (
                        rem_len >= 43
                        and tcp_raw[tcp_hlen] == 0x16
                        and tcp_raw[tcp_hlen + 5] == 0x01
                    )
                if looks_like_client_hello:
                    payload = packet.payload
                else:
                    payload = None
                if payload and len(payload) >= 43 and payload[0] == 0x16 and payload[5] == 0x01:
                    sni_host = parse_tls_client_hello_sni(payload)

                    # 5A. SNI-First kullanıcı alan adı engelleme kuralı (paylaşımlı CDN IP yan etkisi 0!)
                    if sni_host:
                        sni_domain_match = self._domain_table.lookup_domain(sni_host, owner_exe)
                        if sni_domain_match is not None and sni_domain_match[0] == DOMAIN_ACTION_BLOCK:
                            rst_ok = self.send_tcp_rst(handle, packet, rate_key=owner_exe)
                            self._counters.record_blocked(owner_exe, pkt_len)
                            if self._event_log is not None:
                                method_str = "SNI RST" if rst_ok else "Drop"
                                self._event_log.add(
                                    CAT_UPLOAD,
                                    f"Blacklist blocked ({method_str}): {owner_exe} -> {sni_domain_match[1]} ({sni_host})",
                                    exe=owner_exe,
                                    domain=sni_domain_match[1],
                                    details={"ip": remote_addr, "method": method_str},
                                    dedup_key=f"blacklist:{owner_exe}:{sni_domain_match[1]}",
                                    cooldown_s=10.0,
                                )
                            return

                    # 5B. SNI-Only Otomatik Telemetri Kalkanı:
                    # Paylaşımlı CDN IP'sini kara listeye veya DomainCache'e EKLEMEDEN
                    # yalnızca bu tek telemetri bağlantısını ClientHello anında keser!
                    if (
                        sni_host
                        and self._auto_block_telemetry
                        and self._policy.effective_state(owner_exe) != STATE_VIP
                        and is_auto_telemetry_domain(sni_host)
                    ):
                        rst_ok = self.send_tcp_rst(handle, packet, rate_key=owner_exe)
                        self._counters.record_blocked(owner_exe, pkt_len)
                        self._telemetry_blocked_count += 1
                        if self._event_log is not None:
                            method_str = "SNI RST" if rst_ok else "SNI Drop"
                            self._event_log.add(
                                CAT_UPLOAD,
                                f"Telemetry blocked ({method_str}): {owner_exe} -> {sni_host}",
                                exe=owner_exe,
                                domain=sni_host,
                                details={"ip": remote_addr, "method": method_str},
                                dedup_key=f"telemetry:{owner_exe}:{sni_host}",
                                cooldown_s=30.0,
                            )
                        return

                    # Engellenmeyen temiz TLS bağlantılarını keşif önbelleğine bildir
                    if self._sni_inspector is not None:
                        self._sni_inspector.enqueue_tls_sample(remote_addr, payload, exe_name=owner_exe)

        # 6. Politika Motoru Kararı (VIP / Otomatik / Kısıtlı / Susturulmuş)
        is_tcp_control = is_tcp and (not has_tcp_payload)
        force_throttle = (
            (dom_match is not None and dom_match[0] == DOMAIN_ACTION_THROTTLE)
            or (sni_domain_match is not None and sni_domain_match[0] == DOMAIN_ACTION_THROTTLE)
        )

        decision = self._policy.decide(
            exe_name=owner_exe,
            direction=direction,
            packet_len=pkt_len,
            is_tcp_control=is_tcp_control,
            is_tcp=is_tcp,
            force_throttle=force_throttle,
            normalized=True,
        )

        if decision.action == ActionType.PASS:
            self._safe_send(handle, packet)
            self._counters.record_allowed(owner_exe, direction, pkt_len)
        elif decision.action == ActionType.DELAY:
            if self._enqueue_delayed(packet, owner_exe, direction, pkt_len, decision.delay_seconds):
                self._counters.record_delayed(owner_exe, pkt_len)
            else:
                self._policy.refund_tokens(owner_exe, direction, pkt_len, normalized=True)
                self._counters.record_blocked(owner_exe, pkt_len)
        elif decision.action == ActionType.REJECT:
            # Susturulmuş (0 KB/s) giden TCP paketi -> aktif TCP RST ile anında reddet
            self.send_tcp_rst(handle, packet, rate_key=owner_exe)
            self._counters.record_blocked(owner_exe, pkt_len)
        else:
            # ActionType.DROP (UDP susturma, gelen paket veya kuyruk taşması)
            self._counters.record_blocked(owner_exe, pkt_len)

    # ------------------------------------------------------------------
    # Gecikme Kuyruğu (Bounded Heap + Condition.wait)
    # ------------------------------------------------------------------
    def _enqueue_delayed(
        self,
        packet: Any,
        exe_name: str,
        direction: str,
        pkt_len: int,
        delay_seconds: float,
    ) -> bool:
        """Geciktirilecek paketi sabit üst sınırlı ve uygulama başına adil öncelik kuyruğuna ekler."""
        if self._stop_event.is_set():
            return False
        release_at = time.monotonic() + delay_seconds
        per_exe_limit = max(128, self._max_queue_size // 4)
        with self._queue_cond:
            if len(self._delay_heap) >= self._max_queue_size:
                return False
            cur_exe_cnt = self._queue_per_exe.get(exe_name, 0)
            if cur_exe_cnt >= per_exe_limit:
                return False
            self._seq += 1
            self._queue_per_exe[exe_name] = cur_exe_cnt + 1
            heapq.heappush(
                self._delay_heap,
                (release_at, self._seq, packet, exe_name, direction, pkt_len),
            )
            if self._delay_heap[0][0] == release_at:
                self._queue_cond.notify()
        return True

    def _release_loop(self) -> None:
        """Gecikme kuyruğundaki paketleri zamanı gelince topluca serbest bırakır."""
        boost_current_thread_priority()
        release_io = WinDivertBatchIO() if os.name == "nt" else None

        while not self._stop_event.is_set():
            ready_batch: list[tuple[Any, str | None, str, int]] = []
            with self._queue_cond:
                while not self._stop_event.is_set() and not self._delay_heap:
                    self._queue_cond.wait(timeout=0.5)

                if self._stop_event.is_set():
                    break

                now = time.monotonic()
                earliest = self._delay_heap[0][0]
                if earliest > now:
                    self._queue_cond.wait(timeout=earliest - now)
                    continue

                while self._delay_heap and self._delay_heap[0][0] <= now:
                    _, _, pkt, exe_name, direction, pkt_len = heapq.heappop(self._delay_heap)
                    if exe_name:
                        rem = self._queue_per_exe.get(exe_name, 1) - 1
                        if rem <= 0:
                            self._queue_per_exe.pop(exe_name, None)
                        else:
                            self._queue_per_exe[exe_name] = rem
                    ready_batch.append((pkt, exe_name, direction, pkt_len))

            handle = self._handle
            if handle is None:
                break

            # Birden fazla hazır paket varsa gerçek WinDivert tutamacında tek toplu SendEx kullan
            if (
                release_io is not None
                and len(ready_batch) > 1
                and getattr(handle, "_handle", None) is not None
            ):
                sent_indices: list[int] = []
                with self._send_lock:
                    cur_handle = self._handle
                    raw_h = getattr(cur_handle, "_handle", None) if cur_handle is not None else None
                    if raw_h is not None:
                        sent_indices = release_io.send_packet_objects_indices(
                            raw_h, [item[0] for item in ready_batch]
                        )
                if sent_indices:
                    sent_set = set(sent_indices)
                    agg: dict[tuple[str | None, str], int] = {}
                    for i in sent_indices:
                        _, exe_name, direction, pkt_len = ready_batch[i]
                        key = (exe_name, direction)
                        agg[key] = agg.get(key, 0) + pkt_len
                    self._counters.record_allowed_batch(agg)
                    if len(sent_set) < len(ready_batch):
                        for i, (_, exe_name, _, pkt_len) in enumerate(ready_batch):
                            if i not in sent_set:
                                self._counters.record_blocked(exe_name, pkt_len)
                else:
                    for _, exe_name, _, pkt_len in ready_batch:
                        self._counters.record_blocked(exe_name, pkt_len)
                continue

            for pkt, exe_name, direction, pkt_len in ready_batch:
                if self._safe_send(handle, pkt):
                    self._counters.record_allowed(exe_name, direction, pkt_len)
                else:
                    self._counters.record_blocked(exe_name, pkt_len)
