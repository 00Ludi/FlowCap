"""
FlowCap — Faz A Birim Testleri: EventLog, TCP RST ve 0 ms Kara Liste (tests/test_phase_a.py)
============================================================================================
Yönetici yetkisi veya gerçek WinDivert sürücüsü açmadan `PacketBuilder` ve
sahte WinDivert tutamacı kullanarak:
1. `EventLog` sabit boyutlu `deque(maxlen=200)` taşma ve tekrar bastırma (cooldown),
2. `build_tcp_rst_packet()` RFC 793 dizi/onay numaraları, IPv4/IPv6, döngü koruması,
3. `PacketEngine.send_tcp_rst()` hız sınırı (50 RST/sn) ve hata durumunda Drop fallback,
4. 0 ms IP kara listesi ile korumalı Windows süreçlerinin önceliğini doğrular.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pydivert
from pydivert.packet.builder import PacketBuilder

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import DOMAIN_ACTION_BLOCK, DOMAIN_ACTION_THROTTLE, STATE_MUTE, STATE_THROTTLE  # noqa: E402
from core.event_log import CAT_DISK, CAT_PING, CAT_UPLOAD, EventLog  # noqa: E402
from core.monitor import ProcessInfo  # noqa: E402
from core.packet_engine import (  # noqa: E402
    DomainRuleTable,
    MAX_RST_PER_SEC,
    PacketEngine,
    build_tcp_rst_packet,
)
from core.safety_filter import SafetyFilter  # noqa: E402
from core.throttler import PolicyEngine, SessionCounters  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 500.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class DummyMonitor:
    """Port -> ProcessInfo eşlemesini kontrol edebildiğimiz test izleyicisi."""

    def __init__(self) -> None:
        self.ports: dict[tuple[str, int], ProcessInfo] = {}

    def lookup(self, proto: str, local_port: int) -> ProcessInfo | None:
        return self.ports.get((proto, local_port))


class DummyHandle:
    """Gönderilen paketleri kaydeden sahte WinDivert tutamacı."""

    def __init__(self, fail_on_rst: bool = False) -> None:
        self.sent: list[tuple[Any, bool]] = []
        self.fail_on_rst = fail_on_rst

    def send(self, packet: Any, recalculate_checksum: bool = True) -> int:
        if self.fail_on_rst and recalculate_checksum:
            raise OSError("Simüle edilen RST gönderim hatası")
        self.sent.append((packet, recalculate_checksum))
        return len(packet.raw)


def _make_outbound_tcp(
    *,
    src_ip: str = "192.168.1.50",
    dst_ip: str = "93.184.216.34",
    src_port: int = 51000,
    dst_port: int = 443,
    syn: bool = False,
    ack: bool = False,
    rst: bool = False,
    seq_num: int = 1000,
    ack_num: int = 0,
    payload: bytes = b"",
    ipv6: bool = False,
) -> pydivert.Packet:
    b = PacketBuilder()
    if ipv6:
        b.ipv6(src=src_ip, dst=dst_ip)
    else:
        b.ipv4(src=src_ip, dst=dst_ip)
    pkt = b.tcp(src_port=src_port, dst_port=dst_port).payload(payload).build()
    pkt.direction = pydivert.Direction.OUTBOUND
    pkt.interface = (7, 0)
    assert pkt.tcp is not None
    pkt.tcp.syn = syn
    pkt.tcp.ack = ack
    pkt.tcp.rst = rst
    pkt.tcp.seq_num = seq_num
    pkt.tcp.ack_num = ack_num
    pkt.recalculate_checksums()
    return pkt


# ---------------------------------------------------------------------------
# 1. EventLog Testleri
# ---------------------------------------------------------------------------
def test_event_log_bounded_capacity_and_dedup_cooldown() -> None:
    clock = FakeClock()
    ev_log = EventLog(max_per_category=15, clock=clock)

    for i in range(25):
        ev_log.add(CAT_PING, f"olay-{i}", exe="steam.exe")

    counts = ev_log.counts()
    assert counts[CAT_PING] == 15
    assert counts[CAT_UPLOAD] == 0
    assert counts[CAT_DISK] == 0

    recent_ping = ev_log.recent(CAT_PING, limit=20)
    assert len(recent_ping) == 15
    # En yeni kayıt ilk sırada, taşan ilk 10 kayıt silinmiş olmalı
    assert recent_ping[0].message == "olay-24"
    assert recent_ping[-1].message == "olay-10"

    # Cooldown testi: aynı dedup_key 10 sn içinde tekrar yazılmamalı
    e1 = ev_log.add(CAT_UPLOAD, "engel-1", dedup_key="k1", cooldown_s=10.0)
    e2 = ev_log.add(CAT_UPLOAD, "engel-2", dedup_key="k1", cooldown_s=10.0)
    assert e1 is not None
    assert e2 is None

    clock.advance(11.0)
    e3 = ev_log.add(CAT_UPLOAD, "engel-3", dedup_key="k1", cooldown_s=10.0)
    assert e3 is not None


# ---------------------------------------------------------------------------
# 2. TCP RST Paket İnşası Testleri
# ---------------------------------------------------------------------------
def test_build_tcp_rst_for_syn_and_established_packets() -> None:
    # A) İlk bağlantı SYN paketi (ACK yok)
    syn_pkt = _make_outbound_tcp(syn=True, ack=False, seq_num=4000)
    rst_syn = build_tcp_rst_packet(syn_pkt)

    assert rst_syn is not None
    assert rst_syn.is_inbound is True
    assert rst_syn.interface == (7, 0)
    assert rst_syn.src_addr == "93.184.216.34"
    assert rst_syn.dst_addr == "192.168.1.50"
    assert rst_syn.src_port == 443
    assert rst_syn.dst_port == 51000
    assert rst_syn.tcp is not None
    assert rst_syn.tcp.rst is True
    assert rst_syn.tcp.ack is True
    assert rst_syn.tcp.syn is False
    assert rst_syn.tcp.seq_num == 0
    assert rst_syn.tcp.ack_num == 4001  # SYN 1 dizi numarası tüketir
    assert not rst_syn.payload

    # B) Kurulu bağlantı veri paketi (ACK var, 120 bayt payload)
    data_pkt = _make_outbound_tcp(
        syn=False,
        ack=True,
        seq_num=5000,
        ack_num=9000,
        payload=b"A" * 120,
    )
    rst_data = build_tcp_rst_packet(data_pkt)
    assert rst_data is not None
    assert rst_data.tcp is not None
    assert rst_data.tcp.seq_num == 9000  # Yerel soketin RCV.NXT değeri
    assert rst_data.tcp.ack_num == 5120
    assert not rst_data.payload

    # C) IPv6 desteği
    v6_pkt = _make_outbound_tcp(
        src_ip="2001:db8::2",
        dst_ip="2606:4700::1",
        syn=True,
        seq_num=77,
        ipv6=True,
    )
    rst_v6 = build_tcp_rst_packet(v6_pkt)
    assert rst_v6 is not None
    assert rst_v6.ipv6 is not None
    assert rst_v6.src_addr == "2606:4700::1"
    assert rst_v6.dst_addr == "2001:db8::2"


def test_build_tcp_rst_guards_against_loops_inbound_and_udp() -> None:
    # RST paketine tekrar RST üretilmemeli
    already_rst = _make_outbound_tcp(rst=True, ack=True)
    assert build_tcp_rst_packet(already_rst) is None

    # Gelen (inbound) pakete yerel RST üretilmemeli
    inbound_pkt = _make_outbound_tcp(syn=True)
    inbound_pkt.direction = pydivert.Direction.INBOUND
    assert build_tcp_rst_packet(inbound_pkt) is None

    # UDP paketine RST üretilmemeli
    udp_pkt = PacketBuilder().ipv4("192.168.1.50", "93.184.216.34").udp(51000, 443).payload(b"quic").build()
    udp_pkt.direction = pydivert.Direction.OUTBOUND
    assert build_tcp_rst_packet(udp_pkt) is None


# ---------------------------------------------------------------------------
# 3. 0 ms Kara Liste, Korumalı Süreç Önceliği ve Susturma / Hata Koruması
# ---------------------------------------------------------------------------
def test_blacklist_0ms_blocks_unknown_port_but_never_protected_process() -> None:
    clock = FakeClock()
    monitor = DummyMonitor()
    safety = SafetyFilter(self_pid=9999)
    policy = PolicyEngine(default_state="auto", clock=clock)
    counters = SessionCounters(clock=clock)
    ev_log = EventLog(clock=clock)
    dom_table = DomainRuleTable(
        clock=clock,
        resolver=lambda host: {"93.184.216.34"} if "example.com" in host else set(),
    )
    dom_table.sync_rules([{"exe": "*", "domain": "example.com", "action": DOMAIN_ACTION_BLOCK}])
    dom_table.wait_pending_resolution(timeout=2.0)

    engine = PacketEngine(
        monitor=monitor,  # type: ignore[arg-type]
        safety_filter=safety,
        policy=policy,
        counters=counters,
        domain_table=dom_table,
        event_log=ev_log,
    )

    # Senaryo 1: Port haritasında HENÜZ OLMAYAN yeni bağlantı -> 0 ms'de TCP RST ile engellenmeli!
    h1 = DummyHandle()
    pkt_unknown = _make_outbound_tcp(src_port=60001, dst_ip="93.184.216.34", syn=True)
    engine._handle_packet(h1, pkt_unknown)  # type: ignore[arg-type]

    # Orijinal paket gönderilmemeli; yalnızca 1 adet Inbound RST gönderilmeli
    assert len(h1.sent) == 1
    sent_pkt, recalc = h1.sent[0]
    assert recalc is True
    assert sent_pkt.is_inbound is True
    assert sent_pkt.tcp.rst is True
    assert counters.totals()["blocked_bytes"] == len(pkt_unknown.raw)
    assert len(ev_log.recent(CAT_UPLOAD)) == 1

    # Senaryo 2: Korumalı sistem süreci (svchost.exe) aynı kara liste IP'sine giderse ASLA engellenmemeli!
    monitor.ports[("tcp", 60002)] = ProcessInfo(1050, "svchost.exe", None)
    h2 = DummyHandle()
    pkt_sys = _make_outbound_tcp(src_port=60002, dst_ip="93.184.216.34", syn=True)
    engine._handle_packet(h2, pkt_sys)  # type: ignore[arg-type]

    assert len(h2.sent) == 1
    passed_pkt, recalc_sys = h2.sent[0]
    assert recalc_sys is False  # Orijinal paket dokunulmadan geçirildi!
    assert passed_pkt.is_outbound is True


def test_app_scoped_blacklist_and_mute_rst_rate_limit_and_fallback() -> None:
    clock = FakeClock()
    monitor = DummyMonitor()
    monitor.ports[("tcp", 55001)] = ProcessInfo(2001, "curl.exe", None)
    monitor.ports[("tcp", 55002)] = ProcessInfo(2002, "zen.exe", None)
    monitor.ports[("tcp", 55003)] = ProcessInfo(2003, "throttled.exe", None)

    safety = SafetyFilter(self_pid=9999)
    policy = PolicyEngine(default_state="auto", throttle_rate_kbps=5, clock=clock)
    policy.set_rule("throttled.exe", STATE_THROTTLE)
    counters = SessionCounters(clock=clock)

    # Yalnızca curl.exe için 203.0.113.10 kara listede
    dom_table = DomainRuleTable(clock=clock)
    dom_table.sync_rules([
        {"exe": "curl.exe", "domain": "203.0.113.10", "action": DOMAIN_ACTION_BLOCK},
        {"exe": "zen.exe", "domain": "198.51.100.20", "action": DOMAIN_ACTION_THROTTLE},
    ])

    engine = PacketEngine(
        monitor=monitor,  # type: ignore[arg-type]
        safety_filter=safety,
        policy=policy,
        counters=counters,
        domain_table=dom_table,
    )

    # zen.exe 203.0.113.10'a serbest geçmeli, curl.exe RST almalı
    h_zen = DummyHandle()
    engine._handle_packet(h_zen, _make_outbound_tcp(src_port=55002, dst_ip="203.0.113.10", syn=True))  # type: ignore[arg-type]
    assert len(h_zen.sent) == 1 and h_zen.sent[0][0].is_outbound is True

    h_curl = DummyHandle()
    engine._handle_packet(h_curl, _make_outbound_tcp(src_port=55001, dst_ip="203.0.113.10", syn=True))  # type: ignore[arg-type]
    assert len(h_curl.sent) == 1 and h_curl.sent[0][0].tcp.rst is True

    # Susturulmuş (MUTE) uygulamada hız sınırı (MAX_RST_PER_SEC = 50) ve hata durumunda Drop fallback
    policy.set_rule("curl.exe", STATE_MUTE)
    h_burst = DummyHandle()
    for _ in range(MAX_RST_PER_SEC + 15):
        engine._handle_packet(h_burst, _make_outbound_tcp(src_port=55001, dst_ip="1.2.3.4", syn=True))  # type: ignore[arg-type]
    # En fazla MAX_RST_PER_SEC RST gönderilmeli (ilk 1 tanesi yukarıda gönderildi)
    assert len(h_burst.sent) == MAX_RST_PER_SEC - 1

    # RST gönderimi hata fırlatsa bile motor çökmemeli, sessizce Drop yapmalı
    h_fail = DummyHandle(fail_on_rst=True)
    policy.set_rule("zen.exe", STATE_MUTE)
    engine._handle_packet(h_fail, _make_outbound_tcp(src_port=55002, dst_ip="1.2.3.4", syn=True))  # type: ignore[arg-type]
    assert h_fail.sent == []

    # Kısıtlı (THROTTLE) modda kova taşsa bile ASLA TCP RST gönderilmemeli!
    h_thr = DummyHandle()
    for _ in range(30):
        engine._handle_packet(
            h_thr,
            _make_outbound_tcp(src_port=55003, dst_ip="8.8.4.4", ack=True, payload=b"X" * 1400),
        )  # type: ignore[arg-type]
    assert all(not p.tcp.rst for p, _ in h_thr.sent)


def _build_tls_client_hello(hostname: str) -> bytes:
    """Birim testi için geçerli minimum TLS 1.2 ClientHello + SNI paketi üretir."""
    host_b = hostname.encode("ascii")
    sni_entry = b"\x00" + len(host_b).to_bytes(2, "big") + host_b
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    exts = len(sni_ext).to_bytes(2, "big") + sni_ext

    body = (
        b"\x03\x03"                 # TLS 1.2
        + (b"\x11" * 32)            # Random
        + b"\x00"                   # Session ID len = 0
        + b"\x00\x02\x13\x01"       # Cipher suites
        + b"\x01\x00"               # Compression methods
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def test_sni_only_telemetry_blocker_zero_cdn_collateral() -> None:
    """
    SNI-Only Telemetri Kalkanı testi:
    1. Doğrulanmış telemetri hostları (`mobile.events.data.microsoft.com`, `sentry.io`)
       ClientHello anında `TCP RST` ile kesilir; genel/giriş hostları ASLA kesilmez.
    2. Paylaşımlı CDN IP (`142.250.74.78`) kara listeye eklenmez — 1 ms sonra AYNI IP'ye
       `login.microsoftonline.com` SNI'sı ile giden bağlantı sorunsuz geçer!
    3. Manuel `VIP` uygulamalara dokunulmaz; ayar kapatılınca tüm telemetri serbest geçer.
    """
    from config import STATE_VIP
    from core.domain_info import is_auto_telemetry_domain

    # Pozitif ve negatif güvenlik doğrulamaları
    assert is_auto_telemetry_domain("mobile.events.data.microsoft.com") is True
    assert is_auto_telemetry_domain("telemetry.gfe.nvidia.com") is True
    assert is_auto_telemetry_domain("doubleclick.net") is True
    assert is_auto_telemetry_domain("microsoft.com") is False
    assert is_auto_telemetry_domain("googleapis.com") is False
    assert is_auto_telemetry_domain("login.microsoftonline.com") is False
    assert is_auto_telemetry_domain("oauth2.googleapis.com") is False
    assert is_auto_telemetry_domain("safebrowsing.googleapis.com") is False

    clock = FakeClock()
    monitor = DummyMonitor()
    monitor.ports[("tcp", 56001)] = ProcessInfo(3001, "code.exe", None)
    monitor.ports[("tcp", 56002)] = ProcessInfo(3002, "zen.exe", None)

    safety = SafetyFilter(self_pid=9999)
    policy = PolicyEngine(default_state="auto", clock=clock)
    policy.set_rule("zen.exe", STATE_VIP)
    counters = SessionCounters(clock=clock)
    ev_log = EventLog(clock=clock)
    dom_table = DomainRuleTable(clock=clock)

    engine = PacketEngine(
        monitor=monitor,  # type: ignore[arg-type]
        safety_filter=safety,
        policy=policy,
        counters=counters,
        domain_table=dom_table,
        event_log=ev_log,
        auto_block_telemetry=True,
    )

    shared_cdn_ip = "142.250.74.78"

    # 1. code.exe -> mobile.events.data.microsoft.com (paylaşımlı IP'de) -> SNI RST ile kesilir!
    h_tel = DummyHandle()
    pkt_tel = _make_outbound_tcp(
        src_port=56001,
        dst_ip=shared_cdn_ip,
        dst_port=443,
        ack=True,
        payload=_build_tls_client_hello("mobile.events.data.microsoft.com"),
    )
    engine._handle_packet(h_tel, pkt_tel)  # type: ignore[arg-type]
    assert len(h_tel.sent) == 1
    assert h_tel.sent[0][0].is_inbound is True and h_tel.sent[0][0].tcp.rst is True
    assert engine.telemetry_blocked_count == 1
    assert dom_table.mapped_ip_count() == 0  # Paylaşımlı IP kara listeye KİRLENMEDİ!
    assert any("Telemetry blocked" in ev.message for ev in ev_log.recent(CAT_UPLOAD))

    # 2. AYNI paylaşımlı IP'ye `login.microsoftonline.com` SNI'sı -> %100 GEÇER!
    h_ok = DummyHandle()
    pkt_ok = _make_outbound_tcp(
        src_port=56001,
        dst_ip=shared_cdn_ip,
        dst_port=443,
        ack=True,
        payload=_build_tls_client_hello("login.microsoftonline.com"),
    )
    engine._handle_packet(h_ok, pkt_ok)  # type: ignore[arg-type]
    assert len(h_ok.sent) == 1
    assert h_ok.sent[0][0].is_outbound is True

    # 3. Manuel VIP uygulama (zen.exe) telemetriye gitse bile muaf kalır
    h_vip = DummyHandle()
    pkt_vip = _make_outbound_tcp(
        src_port=56002,
        dst_ip=shared_cdn_ip,
        dst_port=443,
        ack=True,
        payload=_build_tls_client_hello("sentry.io"),
    )
    engine._handle_packet(h_vip, pkt_vip)  # type: ignore[arg-type]
    assert len(h_vip.sent) == 1 and h_vip.sent[0][0].is_outbound is True

    # 4. Kalkan kapatılınca telemetri paketi serbest geçer
    engine.set_auto_block_telemetry(False)
    h_off = DummyHandle()
    engine._handle_packet(h_off, pkt_tel)  # type: ignore[arg-type]
    assert len(h_off.sent) == 1 and h_off.sent[0][0].is_outbound is True
