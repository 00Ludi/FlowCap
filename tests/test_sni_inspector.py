"""
FlowCap — Faz D DNS/TLS SNI Ayrıştırıcı ve Sessiz Upload Kalkanı Testleri
=========================================================================
Gerçek ham DNS (sıkıştırma işaretçili) ve TLS ClientHello baytlarıyla:
1. `parse_dns_response_ips()` IPv4/IPv6 + CNAME çözümleme ve bozuk paket koruması,
2. `parse_tls_client_hello_sni()` SNI çıkarma ve kesik/bozuk paket koruması,
3. `DomainCache` LRU kapasite sınırı, SNI > DNS önceliği ve `DomainRuleTable`
   canlı alt alan adı kara liste beslemesi,
4. `SilentUploadShield` tetikleme (4 sn), yalnızca upload freni (indirme serbest),
   VIP / Gerçek Zamanlı muafiyeti ve 30 sn sakinlik sonrası fren kaldırmasını doğrular.
"""

from __future__ import annotations

import socket
import struct
import sys
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import DOMAIN_ACTION_BLOCK, MODE_PING_SHIELD, STATE_AUTO, STATE_VIP  # noqa: E402
from core.classifier import CLASS_REALTIME, TrafficClassifier  # noqa: E402
from core.event_log import CAT_UPLOAD, EventLog  # noqa: E402
from core.packet_engine import DomainRuleTable  # noqa: E402
from core.sni_inspector import (  # noqa: E402
    DomainCache,
    PRIORITY_DNS,
    PRIORITY_SNI,
    SilentUploadShield,
    SniInspector,
    extract_root_domain,
    parse_dns_response_ips,
    parse_tls_client_hello_sni,
)
from core.throttler import ActionType, DIR_DOWN, DIR_UP, PolicyEngine  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 2000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _build_dns_response(qname: str, ipv4: str | None = None, ipv6: str | None = None) -> bytes:
    """RFC 1035 sıkıştırma işaretçili gerçek ham DNS cevap paketi üretir."""
    encoded_q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".")) + b"\x00"
    ancount = (1 if ipv4 else 0) + (1 if ipv6 else 0)
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, ancount, 0, 0)
    question = encoded_q + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN

    answers = b""
    # 0xC00C -> offset 12'deki question adına sıkıştırma işaretçisi
    if ipv4:
        rdata4 = socket.inet_pton(socket.AF_INET, ipv4)
        answers += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + rdata4
    if ipv6:
        rdata6 = socket.inet_pton(socket.AF_INET6, ipv6)
        answers += b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 300, 16) + rdata6

    return header + question + answers


def _build_tls_client_hello(sni_host: str) -> bytes:
    """Gerçek RFC 6066 `server_name` uzantılı TLS ClientHello yükü üretir."""
    host_bytes = sni_host.encode("ascii")
    sni_entry = struct.pack("!BH", 0x00, len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    # Bir tane de sahte başka uzantı (supported_versions 0x002B) ekleyelim
    dummy_ext = struct.pack("!HH", 0x002B, 3) + b"\x02\x03\x04"
    extensions = dummy_ext + sni_ext

    body = (
        b"\x03\x03"                     # Client Version (TLS 1.2)
        + (b"\xAB" * 32)                # Random (32 byte)
        + b"\x00"                       # Session ID len = 0
        + struct.pack("!HH", 2, 0x1301) # Cipher Suites (1 suite)
        + b"\x01\x00"                   # Compression Methods (null)
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def test_dns_response_parser_ipv4_ipv6_and_malformed_safety() -> None:
    raw = _build_dns_response("www.youtube.com", ipv4="142.250.185.78", ipv6="2a00:1450:4001:829::200e")
    parsed = parse_dns_response_ips(raw)
    assert ("www.youtube.com", "142.250.185.78", 300) in parsed
    assert ("www.youtube.com", "2a00:1450:4001:829::200e", 300) in parsed

    # Bozuk / kesik / işaretçi döngülü paketler çökmeden [] dönmeli
    assert parse_dns_response_ips(b"") == []
    assert parse_dns_response_ips(b"\x00" * 5) == []
    loop_pkt = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    assert parse_dns_response_ips(loop_pkt) == []


def test_tls_sni_parser_valid_and_malformed_safety() -> None:
    hello = _build_tls_client_hello("Speed.Cloudflare.COM")
    assert parse_tls_client_hello_sni(hello) == "speed.cloudflare.com"

    # Kesik veya TLS olmayan yükler çökmeden None dönmeli
    assert parse_tls_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n" + b"X" * 40) is None
    assert parse_tls_client_hello_sni(hello[:20]) is None
    assert parse_tls_client_hello_sni(hello[:60]) is None


def test_domain_cache_lru_priority_and_live_blacklist_feed() -> None:
    clock = FakeClock()
    dom_table = DomainRuleTable(clock=clock, resolver=lambda _: set())
    dom_table.sync_rules([{"exe": "*", "domain": "telemetry.vendor.com", "action": DOMAIN_ACTION_BLOCK}])

    cache = DomainCache(max_entries=50, on_mapping=dom_table.register_resolved_ip, clock=clock)

    # Önce DNS (öncelik 1), sonra SNI (öncelik 2) gelir -> SNI kazanır; tekrar DNS ezemez
    cache.record("198.51.100.5", "cdn.shared.net", ttl_seconds=300, priority=PRIORITY_DNS)
    assert cache.lookup("198.51.100.5") == "cdn.shared.net"
    cache.record("198.51.100.5", "sub.telemetry.vendor.com", ttl_seconds=600, priority=PRIORITY_SNI)
    assert cache.lookup("198.51.100.5") == "sub.telemetry.vendor.com"
    cache.record("198.51.100.5", "other.cdn.net", ttl_seconds=300, priority=PRIORITY_DNS)
    assert cache.lookup("198.51.100.5") == "sub.telemetry.vendor.com"

    # Alt alan adı canlı olarak DomainRuleTable'a işlendi -> 0 ms kara listede eşleşmeli!
    match = dom_table.lookup_ip("198.51.100.5", None)
    assert match == (DOMAIN_ACTION_BLOCK, "telemetry.vendor.com")

    # LRU üst sınır (50) testi: 80 kayıt ekle -> boyut asla 50'yi aşmamalı
    for i in range(80):
        cache.record(f"10.0.0.{i + 1}", f"host{i}.example.com", ttl_seconds=600)
    assert cache.size() == 50


def test_silent_upload_shield_brakes_upload_only_and_releases() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    ev_log = EventLog(clock=clock)
    cache = DomainCache(clock=clock)
    cache.record("104.18.2.3", "backup.cloud.example", ttl_seconds=600, priority=PRIORITY_SNI)

    shield = SilentUploadShield(
        policy=policy,
        classifier=cls,
        domain_cache=cache,
        event_log=ev_log,
        threshold_kbps=100,
        sustain_seconds=4.0,
        brake_kbps=32,
        release_quiet_s=30.0,
        foreground_provider=lambda: "zen.exe",  # Kullanıcı şu an zen.exe'de Speedtest yapıyor!
        clock=clock,
    )

    # VIP uygulama, ön plandaki tarayıcı (zen.exe) ve arka plandaki backup.exe aynı anda 200 KB/s upload yapsın
    policy.set_rule("vip_app.exe", STATE_VIP)

    # 1. pencere (2 sn): henüz 4 sn dolmadı -> fren yok
    shield.record_upload("backup.exe", "104.18.2.3", 400 * 1024)
    shield.record_upload("zen.exe", "104.18.2.3", 400 * 1024)
    shield.record_upload("vip_app.exe", "104.18.2.3", 400 * 1024)
    clock.advance(2.0)
    assert shield.evaluate_window() == []
    assert not policy.has_upload_brake("backup.exe")

    # 2. pencere (toplam 4 sn): yalnızca arka plandaki backup.exe 32 KB/s frenine alınmalı!
    # Ön plandaki zen.exe (Speedtest) ve manuel VIP vip_app.exe kesinlikle muaf!
    shield.record_upload("backup.exe", "104.18.2.3", 400 * 1024)
    shield.record_upload("zen.exe", "104.18.2.3", 400 * 1024)
    shield.record_upload("vip_app.exe", "104.18.2.3", 400 * 1024)
    clock.advance(2.0)
    newly = shield.evaluate_window()
    assert newly == ["backup.exe"]
    assert policy.has_upload_brake("backup.exe") is True
    assert policy.has_upload_brake("zen.exe") is False      # Ön plandaki tarayıcı muaf!
    assert policy.has_upload_brake("vip_app.exe") is False  # VIP muaf!
    assert policy.effective_action_label("backup.exe") == "Auto·UpCap"

    # Yalnızca UPLOAD frenlenmeli, backup.exe'nin DOWNLOAD yönü serbest PASS kalmalı!
    for _ in range(30):
        assert policy.decide("backup.exe", DIR_DOWN, 1400).action == ActionType.PASS
    for _ in range(30):
        policy.decide("backup.exe", DIR_UP, 1400)
    assert policy.decide("backup.exe", DIR_UP, 1400).action in (ActionType.DELAY, ActionType.DROP)

    # EventLog(CAT_UPLOAD) içine alan adıyla temiz İngilizce kayıt düşmüş olmalı
    logs = ev_log.recent(CAT_UPLOAD)
    assert len(logs) == 1
    assert logs[0].exe == "backup.exe"
    assert logs[0].domain == "backup.cloud.example"
    assert "backup.cloud.example" in logs[0].message

    # 30 sn boyunca upload durunca geçici fren otomatik kalkmalı
    clock.advance(31.0)
    shield.evaluate_window()
    assert policy.has_upload_brake("backup.exe") is False


def test_observed_domains_combines_sni_dns_and_app_ips() -> None:
    """Rules sekmesi için canlı keşif listesi SNI + DNS + uygulama IP'lerini birleştirmeli."""
    clock = FakeClock()
    classifier = TrafficClassifier(clock=clock)
    policy = PolicyEngine(classifier=classifier, default_state=STATE_AUTO, clock=clock)
    inspector = SniInspector(policy=policy, classifier=classifier, clock=clock)

    # 1. Doğrudan TLS SNI el sıkışması (kesin exe -> domain eşlemesi)
    ch = _build_tls_client_hello("play.googleapis.com")
    assert inspector.process_tls_sample("142.250.1.10", ch, exe_name="language_server.exe") == "play.googleapis.com"

    # 2. DNS cevabı + giden uygulama paketi eşlemesi
    dns_pkt = _build_dns_response("www.youtube.com", ipv4="142.250.74.78")
    assert inspector.process_dns_payload(dns_pkt) == 1
    clock.advance(1.0)
    inspector.record_upload("zen.exe", "142.250.74.78", 1200)

    # 3. Henüz uygulamayla eşleşmemiş saf DNS cevabı -> genel (*) kapsamda görünmeli
    dns_only = _build_dns_response("cdn.example.net", ipv4="93.184.216.55")
    assert inspector.process_dns_payload(dns_only) == 1

    obs = inspector.observed_domains(limit=20)
    pairs = {(row["exe"], row["domain"]): row["source"] for row in obs}
    assert pairs[("language_server.exe", "play.googleapis.com")] == "SNI"
    assert pairs[("zen.exe", "www.youtube.com")] == "DNS"
    assert pairs[("*", "cdn.example.net")] == "DNS"


def test_root_domain_grouping_and_cdn_cross_app_guard() -> None:
    """
    Paylaşımlı CDN IP çarpışması başka uygulamaya yapışmamalı ve
    `observed_domain_groups()` alt-alan adlarını kök domain altında birleştirmeli.
    """
    assert extract_root_domain("rr3---sn-u0g3oxu-xnce.googlevideo.com") == "googlevideo.com"
    assert extract_root_domain("mobile.events.data.microsoft.com") == "microsoft.com"
    assert extract_root_domain("api.haber.com.tr") == "haber.com.tr"
    assert extract_root_domain("1.1.1.1") == "1.1.1.1"

    clock = FakeClock()
    classifier = TrafficClassifier(clock=clock)
    policy = PolicyEngine(classifier=classifier, default_state=STATE_AUTO, clock=clock)
    inspector = SniInspector(policy=policy, classifier=classifier, clock=clock)

    # zen.exe paylaşımlı Google IP'sine SNI ile safebrowsing.googleapis.com açıyor
    ch_sb = _build_tls_client_hello("safebrowsing.googleapis.com")
    inspector.process_tls_sample("142.250.99.1", ch_sb, exe_name="zen.exe")
    # spotify.exe aynı Google IP'sine paket atsa bile safebrowsing.googleapis.com Spotify'a yapışmamalı!
    inspector.record_upload("spotify.exe", "142.250.99.1", 512)

    obs = inspector.observed_domains(limit=30)
    assert ("spotify.exe", "safebrowsing.googleapis.com") not in {(r["exe"], r["domain"]) for r in obs}

    # Birden fazla googlevideo CDN alt-alan adı tek grupta toplanmalı; Defender gürültüsü gizlenmeli
    inspector.process_tls_sample("142.250.99.2", _build_tls_client_hello("rr1.sn-abc.googlevideo.com"), exe_name="zen.exe")
    inspector.process_tls_sample("142.250.99.3", _build_tls_client_hello("rr3.sn-xyz.googlevideo.com"), exe_name="zen.exe")
    inspector.process_tls_sample("20.42.1.1", _build_tls_client_hello("ecs.office.com"), exe_name="mpdefendercoreservice.exe")

    groups = inspector.observed_domain_groups(limit=20, include_system=False)
    by_root = {g["root_domain"]: g for g in groups}
    assert "googlevideo.com" in by_root
    assert by_root["googlevideo.com"]["host_count"] == 2
    assert by_root["googlevideo.com"]["apps"] == ["zen.exe"]
    assert "office.com" not in by_root

