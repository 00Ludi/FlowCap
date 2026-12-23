"""
FlowCap — TCP Alıcı Penceresi (RWND) Şekillendirici Testleri (tests/test_tcp_window.py)
========================================================================================
Sıfır paket kayıplı indirme şekillendirmesi (`core/tcp_window.py` + `PacketEngine`
toplu hızlı yol entegrasyonu) için kapsamlı birim ve gerçek `WinDivertHelperCalcChecksums`
doğrulama testleri.
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import socket
import struct
import sys

import pytest

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import MODE_MOBILE_QUOTA, STATE_AUTO, STATE_VIP
from core.fast_batch import WinDivertAddress
from core.monitor import ProcessInfo
from core.packet_engine import PacketEngine
from core.safety_filter import SafetyFilter
from core.tcp_window import (
    TcpWindowShaper,
    compute_target_window_u16,
    find_tcp_l4_offset,
    parse_tcp_syn_wscale,
    rfc1624_update_checksum_u16,
)
from core.throttler import PolicyEngine, SessionCounters


def _build_ipv4_tcp_packet(
    src_ip: str = "192.168.1.50",
    dst_ip: str = "104.16.132.229",
    src_port: int = 54321,
    dst_port: int = 443,
    flags: int = 0x10,
    window: int = 1024,
    options: bytes = b"",
    payload: bytes = b"",
) -> bytearray:
    """Gerçek IPv4 + TCP ham paket bayt dizisi oluşturur (checksum WinDivert ile doldurulabilir)."""
    pad = (4 - (len(options) % 4)) % 4
    opts = options + (b"\x01" * pad)
    tcp_hlen = 20 + len(opts)
    data_off = (tcp_hlen // 4) << 4
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        1000,
        2000,
        data_off,
        flags,
        window,
        0,  # checksum placeholder
        0,
    ) + opts
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        0x4000,
        64,
        6,  # TCP
        0,  # header checksum placeholder
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return bytearray(ip_hdr + tcp_hdr + payload)


def _build_ipv6_tcp_packet(
    src_ip: str = "2001:db8::1",
    dst_ip: str = "2606:4700:4700::1111",
    src_port: int = 55555,
    dst_port: int = 443,
    flags: int = 0x10,
    window: int = 2048,
    options: bytes = b"",
    payload: bytes = b"",
) -> bytearray:
    """Gerçek IPv6 + TCP ham paket bayt dizisi oluşturur."""
    pad = (4 - (len(options) % 4)) % 4
    opts = options + (b"\x01" * pad)
    tcp_hlen = 20 + len(opts)
    data_off = (tcp_hlen // 4) << 4
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        500,
        900,
        data_off,
        flags,
        window,
        0,
        0,
    ) + opts
    pay_len = len(tcp_hdr) + len(payload)
    ip6_hdr = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        pay_len,
        6,  # Next Header: TCP
        64,
        socket.inet_pton(socket.AF_INET6, src_ip),
        socket.inet_pton(socket.AF_INET6, dst_ip),
    )
    return bytearray(ip6_hdr + tcp_hdr + payload)


def _calc_checksums_windivert(pkt: bytearray, outbound: bool = True) -> WinDivertAddress:
    """WinDivert64.dll'nin gerçek C checksum motorunu çalıştırır."""
    from pydivert import windivert_dll

    cbuf = (ctypes.c_ubyte * len(pkt)).from_buffer(pkt)
    addr = WinDivertAddress()
    addr.Outbound = 1 if outbound else 0
    ok = windivert_dll.WinDivertHelperCalcChecksums(
        ctypes.byref(cbuf),
        len(pkt),
        ctypes.byref(addr),
        0,
    )
    assert ok == 1
    assert addr.TCPChecksum == 1
    return addr


def test_parse_tcp_syn_wscale_options() -> None:
    """RFC 7323 Window Scale ayrıştırıcısı tüm seçenek dizilimlerinde doğru çalışmalı."""
    # 1. Seçenek yok -> 0
    p0 = _build_ipv4_tcp_packet(flags=0x02, options=b"")
    assert parse_tcp_syn_wscale(memoryview(p0), 20, len(p0)) == 0

    # 2. MSS(4B) + NOP(1B) + WSCALE(7) + SACK_PERM(2B)
    opts = b"\x02\x04\x05\xb4" + b"\x01" + b"\x03\x03\x07" + b"\x04\x02"
    p1 = _build_ipv4_tcp_packet(flags=0x02, options=opts)
    assert parse_tcp_syn_wscale(memoryview(p1), 20, len(p1)) == 7

    # 3. RFC 7323 üst sınırı: 14'ten büyük değer 14'e sabitlenir
    p2 = _build_ipv4_tcp_packet(flags=0x02, options=b"\x03\x03\x13")
    assert parse_tcp_syn_wscale(memoryview(p2), 20, len(p2)) == 14

    # 4. Bozuk/sıfır uzunluklu seçenek sonsuz döngüye girmemeli
    p3 = _build_ipv4_tcp_packet(flags=0x02, options=b"\x08\x00\x03\x03\x06")
    assert parse_tcp_syn_wscale(memoryview(p3), 20, len(p3)) == 0

    # 5. End-of-Option (Kind=0) sonrası yoksayılır
    p4 = _build_ipv4_tcp_packet(flags=0x02, options=b"\x00\x03\x03\x08")
    assert parse_tcp_syn_wscale(memoryview(p4), 20, len(p4)) == 0


@pytest.mark.skipif(os.name != "nt", reason="WinDivertHelperCalcChecksums Windows'ta çalışır")
def test_rfc1624_checksum_matches_windivert_ipv4_and_ipv6() -> None:
    """RFC 1624 artımlı TCP checksum güncellemesi IPv4 ve IPv6'da WinDivert ile birebir örtüşmeli."""
    for builder, ip_ver in ((_build_ipv4_tcp_packet, 4), (_build_ipv6_tcp_packet, 6)):
        for old_win, new_win in ((0xFFFF, 0x0010), (0x4000, 0x0001), (0x1234, 0x0040), (0x0100, 0x0002)):
            pkt_inc = builder(window=old_win, payload=b"hello-flowcap-rwnd")
            _calc_checksums_windivert(pkt_inc)
            l4 = find_tcp_l4_offset(memoryview(pkt_inc), 0, len(pkt_inc), ip_ver)
            assert l4 is not None

            old_csum = struct.unpack_from("!H", pkt_inc, l4 + 16)[0]
            struct.pack_into("!H", pkt_inc, l4 + 14, new_win)
            new_csum = rfc1624_update_checksum_u16(old_csum, old_win, new_win)
            struct.pack_into("!H", pkt_inc, l4 + 16, new_csum)

            # Aynı paketi baştan WinDivert ile sıfırdan hesapla ve karşılaştır!
            pkt_ref = builder(window=new_win, payload=b"hello-flowcap-rwnd")
            _calc_checksums_windivert(pkt_ref)
            ref_csum = struct.unpack_from("!H", pkt_ref, l4 + 16)[0]
            assert new_csum == ref_csum, f"IPv{ip_ver} {old_win:#x}->{new_win:#x} uyuşmadı!"


def test_tcp_window_shaper_safety_guarantees() -> None:
    """RWND şekillendirici: bilinmeyen sokete dokunma, pencereyi büyütme, sıfır yapma, FIN/RST temizle."""
    shaper = TcpWindowShaper(max_flows=64)

    # 1. Asla büyütme ve asla 0 döndürme
    assert compute_target_window_u16(10_240.0, 0.045, wscale=8, current_win=1) is None
    assert compute_target_window_u16(10_240.0, 0.045, wscale=8, current_win=2) is None  # min 512 >> 8 = 2
    assert compute_target_window_u16(10_240.0, 0.045, wscale=8, current_win=100) == 2
    assert compute_target_window_u16(10_240.0, 0.045, wscale=10, current_win=50) == 1  # >= 1 (0 olmaz!)

    # 2. SYN görülmemiş eski soket -> asla dokunmaz
    ack_old = _build_ipv4_tcp_packet(src_port=40001, dst_port=443, flags=0x10, window=500)
    mv_old = memoryview(ack_old)
    l4 = shaper.observe_outbound_tcp_raw(mv_old, 0, len(ack_old), 4, 40001, 443)
    assert l4 == 20
    assert shaper.clamp_outbound_ack_raw(mv_old, 0, len(ack_old), l4, 40001, 443, 10_240.0, 0.045) is False
    assert struct.unpack_from("!H", ack_old, 34)[0] == 500
    assert shaper.clamped_packets == 0

    # 3. SYN (wscale=8) sonrası ACK daraltılır, FIN sonrası akış silinir
    syn = _build_ipv4_tcp_packet(src_port=40002, dst_port=443, flags=0x02, window=65535, options=b"\x03\x03\x08")
    shaper.observe_outbound_tcp_raw(memoryview(syn), 0, len(syn), 4, 40002, 443)
    assert shaper.tracked_flows == 1

    ack = _build_ipv4_tcp_packet(src_port=40002, dst_port=443, flags=0x10, window=1024)
    if os.name == "nt":
        addr = _calc_checksums_windivert(ack)
    else:
        addr = None
    assert shaper.clamp_outbound_ack_raw(memoryview(ack), 0, len(ack), 20, 40002, 443, 10_240.0, 0.045, addr=addr) is True
    assert struct.unpack_from("!H", ack, 34)[0] == 2  # 512 B >> 8 = 2
    assert shaper.clamped_packets == 1

    # FIN gelince akış tablodan silinmeli
    fin = _build_ipv4_tcp_packet(src_port=40002, dst_port=443, flags=0x11, window=1024)
    shaper.observe_outbound_tcp_raw(memoryview(fin), 0, len(fin), 4, 40002, 443)
    assert shaper.tracked_flows == 0


def test_tcp_window_shaper_multistream_fair_share_and_handshake_rtt() -> None:
    """
    Çoklu paralel akış (örn. 3 stream indirme) adil paylaşım (`cap_bps / N`) ve
    3-yollu el sıkışma (`SYN -> ilk ACK`) RTT ölçümü doğrulaması:
    - 3 akış aynı `__bulk__` limitini paylaşınca her akış toplam pencerenin 1/3'ünü alır
      (3x aşırı pencere -> modem kuyruğu şişmesi ve 1.4 sn testere dalgalanması biter!).
    - Şişmiş bufferbloat anında açılan bağlantının yüksek el sıkışma RTT'si, taban RTT'nin
      %125'i ile kırpılır ki şişiklik RWND'ye gömülmesin.
    """
    now = [100.0]
    shaper = TcpWindowShaper(clock=lambda: now[0], flow_active_ttl_s=2.0)

    # 3 paralel akış SYN (wscale=8) gönderir
    ports = (52001, 52002, 52003)
    for p in ports:
        syn = _build_ipv4_tcp_packet(src_port=p, dst_port=443, flags=0x02, window=65535, options=b"\x03\x03\x08")
        shaper.observe_outbound_tcp_raw(memoryview(syn), 0, len(syn), 4, p, 443, now=now[0])

    # 30 ms sonra ilk el sıkışma ACK'ları gelir -> gerçek akış RTT = 0.030s öğrenilir
    now[0] += 0.030
    for p in ports:
        ack0 = _build_ipv4_tcp_packet(src_port=p, dst_port=443, flags=0x10, window=4096)
        shaper.observe_outbound_tcp_raw(memoryview(ack0), 0, len(ack0), 4, p, 443, now=now[0])
        assert shaper._flows[(4, p, 443, socket.inet_aton("104.16.132.229"))][2] == pytest.approx(0.030, abs=1e-4)

    # 3 akış aynı 4.5 MB/s ortak Yığın limitini paylaşıyor
    cap_bps = 4_500_000.0
    for p in ports:
        ack = _build_ipv4_tcp_packet(src_port=p, dst_port=443, flags=0x10, window=4096)
        shaper.clamp_outbound_ack_raw(
            memoryview(ack), 0, len(ack), 20, p, 443, cap_bps, rtt_s=0.031, scope="__bulk__", now=now[0]
        )

    assert shaper.active_flow_count("__bulk__", now=now[0]) == 3

    # Artık 3 akış da aktif -> her akış `4.5 MB/s / 3 = 1.5 MB/s` payı almalı!
    # 1_500_000 * 0.030 * 0.85 = 38_250 B -> >> 8 = 149 (~38 KB/akış, toplam ~114 KB!)
    ack_fair = _build_ipv4_tcp_packet(src_port=52001, dst_port=443, flags=0x10, window=4096)
    assert shaper.clamp_outbound_ack_raw(
        memoryview(ack_fair), 0, len(ack_fair), 20, 52001, 443, cap_bps, rtt_s=0.031, scope="__bulk__", now=now[0]
    ) is True
    win_per_flow = struct.unpack_from("!H", ack_fair, 34)[0]
    assert win_per_flow == (int((cap_bps / 3.0) * 0.030 * 0.85) >> 8)
    assert (win_per_flow << 8) * 3 <= int(cap_bps * 0.031)  # Toplam BDP asla aşılmaz!

    # 2 akış FIN ile kapanınca kalan tek akış hemen tam paya dönmeli
    for p in (52002, 52003):
        fin = _build_ipv4_tcp_packet(src_port=p, dst_port=443, flags=0x11, window=1024)
        shaper.observe_outbound_tcp_raw(memoryview(fin), 0, len(fin), 4, p, 443, now=now[0])
    assert shaper.active_flow_count("__bulk__", now=now[0]) == 1

    ack_solo = _build_ipv4_tcp_packet(src_port=52001, dst_port=443, flags=0x10, window=4096)
    shaper.clamp_outbound_ack_raw(
        memoryview(ack_solo), 0, len(ack_solo), 20, 52001, 443, cap_bps, rtt_s=0.031, scope="__bulk__", now=now[0]
    )
    win_solo = struct.unpack_from("!H", ack_solo, 34)[0]
    assert win_solo == (int(cap_bps * 0.030 * 0.85) >> 8)
    assert win_solo > win_per_flow * 2


@pytest.mark.skipif(os.name != "nt", reason="WinDivert offload checksum testi Windows'ta çalışır")
def test_packet_engine_batch_rwnd_clamping_end_to_end() -> None:
    """
    Toplu hızlı yol (Batch Fast-Path) uçtan uca doğrulama:
    1. Yeni bağlantının ilk SYN'i (`owner=None` iken bile!) `wscale=8` öğrenir.
    2. Mobile Cap altında kısıtlı `curl.exe` giden ACK'ı yerinde (0 kopya) daraltılır
       ve NIC offload (`TCPChecksum=0`) için `WinDivertHelperCalcChecksums` çalışır.
    3. `VIP` olan `zen.exe` ACK'ına ASLA dokunulmaz.
    """
    class _FakeMonitor:
        def __init__(self) -> None:
            self.table: dict[tuple[str, int], ProcessInfo] = {}

        def lookup(self, proto: str, local_port: int) -> ProcessInfo | None:
            return self.table.get((proto, local_port))

    class _FakeBatchIO:
        def __init__(self, raw_packets: list[bytes], addrs: list[WinDivertAddress]) -> None:
            self._ba = bytearray(b"".join(raw_packets))
            self._mv = memoryview(self._ba)
            self._cbuf = (ctypes.c_char * max(1, len(self._ba))).from_buffer(self._ba)
            self._addrs = addrs
            self.total_len = len(self._ba)
            self.pkt_count = len(raw_packets)
            self.sent_in_place = 0

        @property
        def recv_view(self) -> memoryview:
            return self._mv

        @property
        def recv_cbuf(self):
            return self._cbuf

        @property
        def recv_addrs(self):
            return self._addrs

        def send_in_place_cb(self, recv_len: int, pkt_count: int) -> bool:
            self.sent_in_place += pkt_count
            return True

    mon = _FakeMonitor()
    policy = PolicyEngine(
        default_state=STATE_AUTO,
        protection_mode=MODE_MOBILE_QUOTA,
        throttle_rate_kbps=10,
    )
    policy.set_rule("zen.exe", STATE_VIP)
    counters = SessionCounters()
    engine = PacketEngine(
        monitor=mon,  # type: ignore[arg-type]
        safety_filter=SafetyFilter(),
        policy=policy,
        counters=counters,
        rtt_provider=lambda: 40.0,
    )

    # Paket 1: curl.exe yeni bağlantı SYN (owner henüz bilinmiyor -> Fail-Open ama wscale=8 öğrenilmeli!)
    syn_curl = _build_ipv4_tcp_packet(src_port=51001, dst_port=443, flags=0x02, window=65535, options=b"\x03\x03\x08")
    # Paket 2: zen.exe (VIP) SYN (wscale=8)
    syn_zen = _build_ipv4_tcp_packet(src_port=51002, dst_port=443, flags=0x02, window=65535, options=b"\x03\x03\x08")
    a_syn1, a_syn2 = WinDivertAddress(), WinDivertAddress()
    a_syn1.Outbound = 1
    a_syn2.Outbound = 1

    bio1 = _FakeBatchIO([bytes(syn_curl), bytes(syn_zen)], [a_syn1, a_syn2])
    from core.packet_engine import _HotStatsBatcher
    stats = _HotStatsBatcher(counters, None, None)
    ip_cache: dict[bytes, str] = {}

    engine._process_batch_buffer(
        None,
        bio1,  # type: ignore[arg-type]
        bio1.total_len,
        bio1.pkt_count,
        stats,
        ip_cache,
        in_place_sender=bio1.send_in_place_cb,
    )
    assert bio1.sent_in_place == 2
    assert engine.rwnd_clamped_count == 0

    # Şimdi portlar haritalandı: curl.exe (AUTO -> Mobile Cap 10K) ve zen.exe (VIP)
    mon.table[("tcp", 51001)] = ProcessInfo(pid=1001, exe_name="curl.exe", exe_path=None)
    mon.table[("tcp", 51002)] = ProcessInfo(pid=1002, exe_name="zen.exe", exe_path=None)

    # Paket 3: curl.exe ACK (NIC offload TCPChecksum=0 -> WinDivertHelperCalcChecksums ile yerinde daraltılmalı!)
    ack_curl = _build_ipv4_tcp_packet(src_port=51001, dst_port=443, flags=0x10, window=1024)
    # Paket 4: zen.exe (VIP) ACK -> dokunulmamalı!
    ack_zen = _build_ipv4_tcp_packet(src_port=51002, dst_port=443, flags=0x10, window=1024)
    a_ack1, a_ack2 = WinDivertAddress(), WinDivertAddress()
    a_ack1.Outbound = 1
    a_ack1.TCPChecksum = 0  # NIC offload simülasyonu
    a_ack2.Outbound = 1
    a_ack2.TCPChecksum = 1

    bio2 = _FakeBatchIO([bytes(ack_curl), bytes(ack_zen)], [a_ack1, a_ack2])
    engine._process_batch_buffer(
        None,
        bio2,  # type: ignore[arg-type]
        bio2.total_len,
        bio2.pkt_count,
        stats,
        ip_cache,
        in_place_sender=bio2.send_in_place_cb,
    )

    assert bio2.sent_in_place == 2  # Sıfır-kopya all_pass yolu korundu!
    assert engine.rwnd_clamped_count == 1
    # curl.exe penceresi 1024 -> 2 (512B >> 8) olarak yerinde daraltıldı ve offload checksum doğrulandı
    clamped_win = struct.unpack_from("!H", bio2.recv_view, 34)[0]
    assert clamped_win == 2
    assert a_ack1.TCPChecksum == 1
    # zen.exe (VIP) penceresi 1024 olarak kaldı!
    vip_win = struct.unpack_from("!H", bio2.recv_view, len(ack_curl) + 34)[0]
    assert vip_win == 1024

    # Dinamik Ping Shield (AIMD) modunda AUTO Bulk için RWND kapalı olmalı (RFC 793 pencere daraltma yok!)
    from config import MODE_PING_SHIELD, STATE_THROTTLE
    policy.set_protection_mode(MODE_PING_SHIELD)
    policy.set_bulk_limits(4_000_000.0, None)
    assert policy.effective_download_cap_info("curl.exe") is None
    # Ancak manuel sabit Limit kuralında RWND hâlâ aktiftir!
    policy.set_rule("manual.exe", STATE_THROTTLE)
    assert policy.effective_download_cap_info("manual.exe") == (10 * 1024.0, "manual.exe")
