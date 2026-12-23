"""
FlowCap — WinDivert 2.2 Toplu Hızlı Yol Birim Testleri (tests/test_fast_batch.py)
=================================================================================
`core/fast_batch.py` ham paket ayrıştırıcılarını, `WinDivertBatchIO` tampon
yönetimini, `PacketEngine._process_batch_buffer()` sıfır-kopya/karma toplu
işlem yollarını ve toplu istatistik kayıt metotlarını yönetici izni gerekmeden
doğrular.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import Any

import pydivert
from pydivert.packet.builder import PacketBuilder

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import (
    DOMAIN_ACTION_BLOCK,
    MODE_PING_SHIELD,
    STATE_AUTO,
    STATE_MUTE,
    STATE_THROTTLE,
    STATE_VIP,
)
from core.classifier import TrafficClassifier
from core.event_log import CAT_UPLOAD, EventLog
from core.fast_batch import (
    PROTO_TCP,
    PROTO_UDP,
    WinDivertBatchIO,
    extract_remote_ip_str,
    is_raw_loopback,
    parse_raw_l3_l4,
    split_batch_frames,
)
from core.monitor import ProcessInfo, SystemMonitor
from core.packet_engine import (
    DomainRuleTable,
    PacketEngine,
    _HotStatsBatcher,
    build_tcp_rst_packet,
)
from core.safety_filter import SafetyFilter
from core.sni_inspector import DomainCache, SilentUploadShield, SniInspector
from core.throttler import DIR_DOWN, DIR_UP, PolicyEngine, SessionCounters


def _build_tls_client_hello(hostname: str) -> bytes:
    """Testler için RFC 6066 uyumlu geçerli TLS 1.2 ClientHello SNI yükü üretir."""
    host_b = hostname.encode("ascii")
    sni_entry = struct.pack("!BH", 0x00, len(host_b)) + host_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _load_batch(
    batch_io: WinDivertBatchIO,
    specs: list[tuple[pydivert.Packet, bool, bool]],
) -> tuple[int, int]:
    """
    `[(Packet, is_outbound, is_loopback), ...]` listesini `WinDivertBatchIO`
    alım tamponuna gerçek `WinDivertRecvEx` formatında bitişik olarak yazar.
    """
    off = 0
    for idx, (pkt, is_out, is_loop) in enumerate(specs):
        raw = pkt.raw
        n = len(raw)
        batch_io.recv_view[off : off + n] = raw
        addr = batch_io.recv_addrs[idx]
        addr.Outbound = 1 if is_out else 0
        addr.Loopback = 1 if is_loop else 0
        addr.IPv6 = 1 if pkt.ipv6 is not None else 0
        addr.IPChecksum = 1
        addr.TCPChecksum = 1
        addr.UDPChecksum = 1
        addr.u.Network.IfIdx = 7
        addr.u.Network.SubIfIdx = 0
        off += n
    return off, len(specs)


class _DummyHandle:
    def __init__(self) -> None:
        self.sent: list[Any] = []

    def send(self, packet: Any, recalculate_checksum: bool = False) -> None:
        self.sent.append(packet)


class _StaticMonitor(SystemMonitor):
    def __init__(self, table: dict[tuple[str, int], ProcessInfo]) -> None:
        super().__init__()
        self._port_map = dict(table)


# ---------------------------------------------------------------------------
# 1. Ham Çerçeve Bölme, L3/L4 Ayrıştırma ve Sıfır-inet_ntop Loopback Testleri
# ---------------------------------------------------------------------------
def test_split_and_parse_ipv4_ipv6_tcp_udp() -> None:
    p1 = (
        PacketBuilder()
        .ipv4(src="192.168.1.50", dst="1.1.1.1")
        .tcp(src_port=51234, dst_port=443)
        .payload(b"hello-world")
        .build()
    )
    p2 = (
        PacketBuilder()
        .ipv6(src="2001:db8::10", dst="2606:4700:4700::1111")
        .udp(src_port=60000, dst_port=443)
        .payload(b"quic-datagram")
        .build()
    )
    p3 = (
        PacketBuilder()
        .ipv4(src="1.1.1.1", dst="192.168.1.50")
        .tcp(src_port=443, dst_port=51234)
        .build()  # Boş TCP ACK kontrol paketi
    )

    buf = bytearray(p1.raw) + bytearray(p2.raw) + bytearray(p3.raw)
    mv = memoryview(buf)
    frames = split_batch_frames(mv, len(buf), 3)
    assert frames == [
        (0, len(p1.raw)),
        (len(p1.raw), len(p2.raw)),
        (len(p1.raw) + len(p2.raw), len(p3.raw)),
    ]

    ver1, proto1, sp1, dp1, poff1, plen1 = parse_raw_l3_l4(mv, frames[0][0], frames[0][1])
    assert (ver1, proto1, sp1, dp1, plen1) == (4, PROTO_TCP, 51234, 443, len(b"hello-world"))
    assert bytes(mv[poff1 : poff1 + plen1]) == b"hello-world"

    ver2, proto2, sp2, dp2, poff2, plen2 = parse_raw_l3_l4(mv, frames[1][0], frames[1][1])
    assert (ver2, proto2, sp2, dp2, plen2) == (6, PROTO_UDP, 60000, 443, len(b"quic-datagram"))
    assert bytes(mv[poff2 : poff2 + plen2]) == b"quic-datagram"

    ver3, proto3, sp3, dp3, _poff3, plen3 = parse_raw_l3_l4(mv, frames[2][0], frames[2][1])
    assert (ver3, proto3, sp3, dp3, plen3) == (4, PROTO_TCP, 443, 51234, 0)

    # IP önbellekli çözümleme doğrulaması
    ip_cache: dict[bytes, str] = {}
    assert extract_remote_ip_str(mv, frames[0][0], 4, True, ip_cache) == "1.1.1.1"
    assert extract_remote_ip_str(mv, frames[0][0], 4, True, ip_cache) == "1.1.1.1"
    assert extract_remote_ip_str(mv, frames[1][0], 6, True, ip_cache) == "2606:4700:4700::1111"
    assert extract_remote_ip_str(mv, frames[2][0], 4, False, ip_cache) == "1.1.1.1"


def test_raw_loopback_v4_and_v6() -> None:
    p_v4_lo = PacketBuilder().ipv4(src="127.0.0.1", dst="127.0.0.5").tcp(src_port=1000, dst_port=2000).build()
    p_v4_pub = PacketBuilder().ipv4(src="192.168.1.5", dst="8.8.8.8").tcp(src_port=1000, dst_port=443).build()
    p_v6_lo = PacketBuilder().ipv6(src="::1", dst="::1").tcp(src_port=1000, dst_port=2000).build()
    p_v6_map = PacketBuilder().ipv6(src="::ffff:127.0.0.1", dst="::ffff:192.168.1.2").tcp(src_port=1000, dst_port=2000).build()
    p_v6_pub = PacketBuilder().ipv6(src="2001:db8::1", dst="2606:4700::1").tcp(src_port=1000, dst_port=443).build()

    assert is_raw_loopback(memoryview(p_v4_lo.raw), 0, 4) is True
    assert is_raw_loopback(memoryview(p_v4_pub.raw), 0, 4) is False
    assert is_raw_loopback(memoryview(p_v6_lo.raw), 0, 6) is True
    assert is_raw_loopback(memoryview(p_v6_map.raw), 0, 6) is True
    assert is_raw_loopback(memoryview(p_v6_pub.raw), 0, 6) is False


def test_materialize_packet_supports_tcp_rst_generation() -> None:
    p_out = (
        PacketBuilder()
        .ipv4(src="192.168.1.10", dst="93.184.216.34")
        .tcp(src_port=52000, dst_port=443)
        .payload(b"blocked-data")
        .build()
    )
    p_out.tcp.ack = True
    p_out.tcp.seq_num = 1000
    p_out.tcp.ack_num = 5000

    bio = WinDivertBatchIO(max_packets=4)
    _load_batch(bio, [(p_out, True, False)])
    mat = bio.materialize_packet(0, 0, len(p_out.raw))

    rst = build_tcp_rst_packet(mat)
    assert rst is not None
    assert rst.is_inbound
    assert rst.tcp is not None and rst.tcp.rst and rst.tcp.ack
    assert rst.src_addr == "93.184.216.34"
    assert rst.dst_addr == "192.168.1.10"
    assert rst.src_port == 443
    assert rst.dst_port == 52000
    assert rst.interface == (7, 0)


# ---------------------------------------------------------------------------
# 2. _process_batch_buffer: All-PASS Zero-Copy + Karma Batch + SNI/Telemetri
# ---------------------------------------------------------------------------
def test_batch_all_pass_uses_zero_copy_in_place_send() -> None:
    mon = _StaticMonitor({("tcp", 50001): ProcessInfo(1234, "zen.exe", None)})
    policy = PolicyEngine(default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD)
    counters = SessionCounters()
    classifier = TrafficClassifier()
    engine = PacketEngine(mon, SafetyFilter(self_pid=9999), policy, counters, classifier=classifier)

    bio = WinDivertBatchIO(max_packets=8)
    pkts = [
        (
            PacketBuilder()
            .ipv4(src="1.1.1.1", dst="192.168.1.5")
            .tcp(src_port=443, dst_port=50001)
            .payload(b"X" * 1200)
            .build(),
            False,
            False,
        )
        for _ in range(4)
    ]
    recv_len, pkt_count = _load_batch(bio, pkts)
    stats = _HotStatsBatcher(counters, classifier, None, flush_pkts=1)
    in_place_calls: list[tuple[int, int]] = []
    selected_calls: list[list[tuple[int, int, int]]] = []

    engine._process_batch_buffer(
        _DummyHandle(),
        bio,
        recv_len,
        pkt_count,
        stats,
        {},
        in_place_sender=lambda rl, pc: (in_place_calls.append((rl, pc)) or True),
        selected_sender=lambda sel: (selected_calls.append(list(sel)) or True),
    )

    # Tümü PASS olduğundan tek sıfır-kopya in-place gönderim yapılmalı!
    assert in_place_calls == [(recv_len, 4)]
    assert selected_calls == []
    assert counters.totals()["allowed_bytes"] == recv_len


def test_batch_mixed_pass_reject_telemetry_and_delay() -> None:
    mon = _StaticMonitor(
        {
            ("tcp", 51001): ProcessInfo(1001, "vip_app.exe", None),
            ("tcp", 51002): ProcessInfo(1002, "muted_app.exe", None),
            ("tcp", 51003): ProcessInfo(1003, "bg_app.exe", None),
            ("tcp", 51004): ProcessInfo(1004, "capped_app.exe", None),
        }
    )
    policy = PolicyEngine(default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, throttle_rate_kbps=5)
    policy.set_rule("vip_app.exe", STATE_VIP)
    policy.set_rule("muted_app.exe", STATE_MUTE)
    policy.set_rule("capped_app.exe", STATE_THROTTLE)

    counters = SessionCounters()
    event_log = EventLog()
    handle = _DummyHandle()
    engine = PacketEngine(
        mon,
        SafetyFilter(self_pid=9999),
        policy,
        counters,
        event_log=event_log,
        auto_block_telemetry=True,
    )

    # capped_app kovasını önce tüket ki batch içindeki paketi DELAY alsın
    policy.decide("capped_app.exe", DIR_DOWN, 6000, normalized=True)

    p_vip = PacketBuilder().ipv4(src="1.1.1.1", dst="192.168.1.5").tcp(src_port=443, dst_port=51001).payload(b"A" * 500).build()
    p_mute = PacketBuilder().ipv4(src="192.168.1.5", dst="8.8.4.4").tcp(src_port=51002, dst_port=443).payload(b"B" * 200).build()
    p_tel = (
        PacketBuilder()
        .ipv4(src="192.168.1.5", dst="20.42.65.90")
        .tcp(src_port=51003, dst_port=443)
        .payload(_build_tls_client_hello("v10.events.data.microsoft.com"))
        .build()
    )
    p_delay = PacketBuilder().ipv4(src="1.2.3.4", dst="192.168.1.5").tcp(src_port=443, dst_port=51004).payload(b"D" * 1400).build()

    bio = WinDivertBatchIO(max_packets=8)
    recv_len, pkt_count = _load_batch(
        bio,
        [
            (p_vip, False, False),
            (p_mute, True, False),
            (p_tel, True, False),
            (p_delay, False, False),
        ],
    )
    stats = _HotStatsBatcher(counters, None, None, flush_pkts=1)
    in_place_calls: list[tuple[int, int]] = []
    selected_calls: list[list[tuple[int, int, int]]] = []

    engine._process_batch_buffer(
        handle,
        bio,
        recv_len,
        pkt_count,
        stats,
        {},
        in_place_sender=lambda rl, pc: (in_place_calls.append((rl, pc)) or True),
        selected_sender=lambda sel: (selected_calls.append(list(sel)) or True),
    )

    # Karma batch -> yalnızca index 0 (VIP) seçici gönderimle anında gitmeli
    assert in_place_calls == []
    assert len(selected_calls) == 1
    assert [idx for idx, _, _ in selected_calls[0]] == [0]
    # Muted + Telemetry için 2 TCP RST enjekte edilmiş olmalı
    assert engine.rst_sent_count == 2
    assert engine.telemetry_blocked_count == 1
    assert len(handle.sent) == 2
    # Delay paket kuyruğa girmiş olmalı
    assert counters.totals()["delayed_bytes"] == len(p_delay.raw)
    assert counters.totals()["blocked_bytes"] == len(p_mute.raw) + len(p_tel.raw)
    # EventLog'da telemetri olayı bulunmalı
    tel_events = event_log.recent(CAT_UPLOAD)
    assert any("v10.events.data.microsoft.com" in ev.message for ev in tel_events)


def test_batch_framing_mismatch_fails_open_in_place() -> None:
    mon = _StaticMonitor({})
    policy = PolicyEngine(default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD)
    counters = SessionCounters()
    engine = PacketEngine(mon, SafetyFilter(self_pid=9999), policy, counters)

    bio = WinDivertBatchIO(max_packets=4)
    # Bozuk IPv4 başlık (version=4 ama total_len=0) + count=2 -> fail-open tetiklemeli
    bio.recv_view[0:40] = b"\x45\x00\x00\x00" + b"\x00" * 36
    in_place_calls: list[tuple[int, int]] = []
    stats = _HotStatsBatcher(counters, None, None, flush_pkts=1)

    engine._process_batch_buffer(
        _DummyHandle(),
        bio,
        40,
        2,
        stats,
        {},
        in_place_sender=lambda rl, pc: (in_place_calls.append((rl, pc)) or True),
        selected_sender=lambda _sel: False,
    )
    assert in_place_calls == [(40, 2)]


# ---------------------------------------------------------------------------
# 3. Toplu İstatistik Kayıt Metotları (record_allowed_batch / record_batch / record_upload_batch)
# ---------------------------------------------------------------------------
def test_batched_stats_match_single_packet_accounting() -> None:
    now = [100.0]
    clock = lambda: now[0]

    counters = SessionCounters(clock=clock)
    counters.record_allowed_batch(
        {
            ("zen.exe", DIR_DOWN): 15_000,
            ("zen.exe", DIR_UP): 2_000,
            (None, DIR_DOWN): 500,
        }
    )
    assert counters.totals()["allowed_bytes"] == 17_500
    assert counters.total_directional_bytes() == (15_000, 2_000)

    cls = TrafficClassifier(clock=clock)
    cls.record_batch({"curl.exe": [500, 700_000, 50, 3_000, 0]})
    now[0] += 2.0
    cls.evaluate_window()
    cls.record_batch({"curl.exe": [500, 700_000, 50, 3_000, 0]})
    now[0] += 2.0
    cls.evaluate_window()
    assert cls.get_class("curl.exe") == "bulk"

    policy = PolicyEngine(default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    cache = DomainCache(clock=clock)
    shield = SilentUploadShield(policy, cls, cache, clock=clock, foreground_provider=lambda: "other.exe")
    shield.record_upload_batch({("backup.exe", "1.2.3.4"): 350_000})
    now[0] += 2.0
    shield.evaluate_window()
    shield.record_upload_batch({("backup.exe", "1.2.3.4"): 350_000})
    now[0] += 2.0
    braked = shield.evaluate_window()
    assert "backup.exe" in braked
