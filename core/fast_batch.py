"""
FlowCap — WinDivert 2.2 Toplu (Batch) I/O ve Sıfır-Tahsisli Paket Ayrıştırıcı (core/fast_batch.py)
==================================================================================================
Tek Sorumluluk (SRP):
Bu modül yalnızca yüksek hızlı paket yakalama/enjekte etme (`WinDivertRecvEx` /
`WinDivertSendEx`) ile ham IPv4/IPv6/TCP/UDP başlıklarının sıfır-kopya `memoryview`
ayrıştırmasını ve Win32 iş parçacığı öncelik / kuyruk ayarlarını üstlenir.

Neden gerekli?
- `pydivert`'in tekli `handle.recv()` / `handle.send()` döngüsü 80+ Mbps trafikte
  saniyede ~20.000 çekirdek çağrısı + ~50.000 Python nesne/kilit tahsisi üreterek
  saf geçişte (pass-through) bile +50 ms gecikme ve %25 upload kaybı yaratır.
- WinDivert 2.2'nin yerel `WinDivertRecvEx` / `WinDivertSendEx` API'si tek çağrıda
  64 pakete kadar (ve tek paket varken beklemeden anında 1 paket) alır/gönderir.
- Tüm paketler `PASS` ise (sakin Wi-Fi / VIP / oyun trafiği) tek bayt kopyalamadan
  (`send_all_in_place`) aynı tamponu doğrudan çekirdeğe geri enjekte eder.
- Yalnızca nadir `DELAY` veya `REJECT (TCP RST)` paketleri için `pydivert.Packet`
  nesnesi oluşturulur (`materialize_packet`).
"""

from __future__ import annotations

import ctypes
import logging
import os
import socket
import struct
from typing import Any

import pydivert
from pydivert import windivert_dll
from pydivert.windivert_dll import WinDivertAddress

logger = logging.getLogger("flowcap.fast_batch")

# WinDivert 2.2 toplu I/O sabitleri
BATCH_MAX_PACKETS: int = 64
# 256 KB: 64 x 1500 B MTU (~96 KB) veya 4 x 64 KB LSO jumbo paketi rahatça sığar
BATCH_BUFFER_BYTES: int = 256 * 1024
ADDR_STRUCT_SIZE: int = ctypes.sizeof(WinDivertAddress)

# WinDivertShutdown yön sabitleri (WinDivert 2.2 C API)
WINDIVERT_SHUTDOWN_RECV: int = 0x1
WINDIVERT_SHUTDOWN_SEND: int = 0x2
WINDIVERT_SHUTDOWN_BOTH: int = 0x3

# IP protokol sabitleri
PROTO_TCP: int = 6
PROTO_UDP: int = 17

# IPv6 uzantı başlığı kodları (RFC 2460 / 4302)
_IPV6_EXT_HEADERS: frozenset[int] = frozenset({0, 43, 44, 51, 60})

# IPv6 ::1 ve ::ffff:127.0.0.0/104 sabit önekleri (sıfır inet_ntop loopback kontrolü)
_IPV6_LOOPBACK_BYTES: bytes = b"\x00" * 15 + b"\x01"
_IPV6_V4MAPPED_LOOPBACK_PREFIX: bytes = b"\x00" * 10 + b"\xff\xff\x7f"

# Win32 Thread Priority sabitleri
_THREAD_PRIORITY_HIGHEST: int = 2

# Önceden derlenmiş struct açıcılar (sıcak yolda format string aramasını yok eder)
_UNPACK_U16 = struct.Struct("!H").unpack_from
_UNPACK_2U16 = struct.Struct("!HH").unpack_from


# ---------------------------------------------------------------------------
# 1. Saf, Birim-Test Edilebilir Ham Bayt Ayrıştırıcılar (Zero-Allocation)
# ---------------------------------------------------------------------------
def split_batch_frames(
    buf: memoryview,
    total_len: int,
    count: int,
) -> list[tuple[int, int]] | None:
    """
    `WinDivertRecvEx`'in art arda yerleştirdiği `count` adet ham IPv4/IPv6
    paketinin `(offset, length)` dilimlerini çıkarır.

    - Tek paket (`count == 1`) durumunda başlık uzunluğuna bile güvenmeden
      doğrudan `[(0, total_len)]` döner (LSO / özel uzunluklar için %100 güvenli).
    - Çoklu pakette herhangi bir çerçeve tutarsızlığı tespit edilirse `None`
      döner; çağıran motor fail-open olarak tüm tamponu tek seferde geri bırakır.
    """
    if count <= 0 or total_len <= 0:
        return []
    if count == 1:
        return [(0, total_len)]

    frames: list[tuple[int, int]] = []
    off = 0
    last_idx = count - 1

    for i in range(count):
        if off >= total_len:
            return None
        if i == last_idx:
            rem = total_len - off
            if rem < 20:
                return None
            frames.append((off, rem))
            return frames

        ver = buf[off] >> 4
        if ver == 4:
            if off + 20 > total_len:
                return None
            pkt_len = _UNPACK_U16(buf, off + 2)[0]
            if pkt_len < 20 or off + pkt_len > total_len:
                return None
        elif ver == 6:
            if off + 40 > total_len:
                return None
            payload_len = _UNPACK_U16(buf, off + 4)[0]
            pkt_len = 40 + payload_len
            if payload_len == 0 and (off + 40 < total_len):
                # Jumbogram veya geçersiz uzunluk -> fail-open
                return None
            if off + pkt_len > total_len:
                return None
        else:
            return None

        frames.append((off, pkt_len))
        off += pkt_len

    return frames if off == total_len else None


def parse_raw_l3_l4(
    buf: memoryview,
    off: int,
    pkt_len: int,
) -> tuple[int, int, int, int, int, int]:
    """
    Ham IPv4/IPv6 paket diliminden sıfır nesne tahsisli L3 + L4 özetini okur.

    Dönüş:
        `(ip_ver, proto_num, src_port, dst_port, payload_off, payload_len)`
        - `proto_num`: `6` (TCP), `17` (UDP) veya `0` (desteklenmeyen / ikinci IP parçası).
        - `payload_off`: `buf` içindeki L4 yük başlangıç ofseti.
        - `payload_len`: L4 yük uzunluğu (TCP kontrol paketlerinde `0`).
    """
    if pkt_len < 20:
        return 0, 0, 0, 0, 0, 0

    end = off + pkt_len
    first_byte = buf[off]
    ip_ver = first_byte >> 4

    if ip_ver == 4:
        ihl = (first_byte & 0x0F) * 4
        if ihl < 20 or off + ihl > end:
            return 0, 0, 0, 0, 0, 0
        # Ethernet çerçeve dolgusu (padding) varsa gerçek IPv4 toplam uzunluğuna kırp
        tot_len = _UNPACK_U16(buf, off + 2)[0]
        if ihl <= tot_len <= pkt_len:
            end = off + tot_len
        # İlk olmayan IPv4 parçalarının (frag_offset != 0) TCP/UDP başlığı yoktur
        frag_field = _UNPACK_U16(buf, off + 6)[0]
        if (frag_field & 0x1FFF) != 0:
            return 4, 0, 0, 0, 0, 0
        proto = buf[off + 9]
        l4_off = off + ihl
    elif ip_ver == 6:
        if pkt_len < 40:
            return 0, 0, 0, 0, 0, 0
        ip6_plen = _UNPACK_U16(buf, off + 4)[0]
        if ip6_plen > 0 and (40 + ip6_plen) <= pkt_len:
            end = off + 40 + ip6_plen
        proto = buf[off + 6]
        l4_off = off + 40
        # Nadir IPv6 uzantı başlıklarını RFC 2460 / 4302'ye göre atla
        while proto in _IPV6_EXT_HEADERS:
            if l4_off + 2 > end:
                return 6, 0, 0, 0, 0, 0
            next_proto = buf[l4_off]
            if proto == 44:  # Fragment Header (8 bayt sabit)
                if l4_off + 8 > end:
                    return 6, 0, 0, 0, 0, 0
                frag_off = _UNPACK_U16(buf, l4_off + 2)[0] & 0xFFF8
                proto = next_proto
                l4_off += 8
                if frag_off != 0:
                    return 6, 0, 0, 0, 0, 0
                continue
            if proto == 51:  # AH Header
                hdr_len = (buf[l4_off + 1] + 2) * 4
            else:
                hdr_len = (buf[l4_off + 1] + 1) * 8
            if hdr_len <= 0 or l4_off + hdr_len > end:
                return 6, 0, 0, 0, 0, 0
            proto = next_proto
            l4_off += hdr_len
    else:
        return 0, 0, 0, 0, 0, 0

    if proto == PROTO_TCP:
        if l4_off + 20 > end:
            return ip_ver, 0, 0, 0, 0, 0
        src_port, dst_port = _UNPACK_2U16(buf, l4_off)
        tcp_hlen = (buf[l4_off + 12] >> 4) * 4
        if tcp_hlen < 20 or l4_off + tcp_hlen > end:
            return ip_ver, 0, 0, 0, 0, 0
        payload_off = l4_off + tcp_hlen
        payload_len = end - payload_off
        return ip_ver, PROTO_TCP, src_port, dst_port, payload_off, payload_len

    if proto == PROTO_UDP:
        if l4_off + 8 > end:
            return ip_ver, 0, 0, 0, 0, 0
        src_port, dst_port = _UNPACK_2U16(buf, l4_off)
        payload_off = l4_off + 8
        payload_len = end - payload_off
        return ip_ver, PROTO_UDP, src_port, dst_port, payload_off, payload_len

    return ip_ver, 0, 0, 0, 0, 0


def is_raw_loopback(buf: memoryview, off: int, ip_ver: int) -> bool:
    """
    `inet_ntop()` çağırmadan doğrudan ham IP başlık baytlarından localhost
    (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`) kontrolü yapar.
    """
    if ip_ver == 4:
        return buf[off + 12] == 127 or buf[off + 16] == 127
    if ip_ver == 6:
        src = buf[off + 8 : off + 24]
        dst = buf[off + 24 : off + 40]
        if src == _IPV6_LOOPBACK_BYTES or dst == _IPV6_LOOPBACK_BYTES:
            return True
        if (
            src[:13] == _IPV6_V4MAPPED_LOOPBACK_PREFIX
            or dst[:13] == _IPV6_V4MAPPED_LOOPBACK_PREFIX
        ):
            return True
    return False


def extract_remote_ip_str(
    buf: memoryview,
    off: int,
    ip_ver: int,
    is_outbound: bool,
    ip_cache: dict[bytes, str],
) -> str | None:
    """
    Paketin uzak IP adresini küçük bir iş parçacığı-yerel önbellek üzerinden
    dizeye çevirir; `socket.inet_ntop()` aynı uzak IP için yalnızca bir kez çalışır.
    """
    if ip_ver == 4:
        ip_off = (off + 16) if is_outbound else (off + 12)
        raw_ip = bytes(buf[ip_off : ip_off + 4])
        cached = ip_cache.get(raw_ip)
        if cached is not None:
            return cached
        ip_str = socket.inet_ntop(socket.AF_INET, raw_ip)
    elif ip_ver == 6:
        ip_off = (off + 24) if is_outbound else (off + 8)
        raw_ip = bytes(buf[ip_off : ip_off + 16])
        cached = ip_cache.get(raw_ip)
        if cached is not None:
            return cached
        ip_str = socket.inet_ntop(socket.AF_INET6, raw_ip)
    else:
        return None

    if len(ip_cache) >= 512:
        ip_cache.clear()
    ip_cache[raw_ip] = ip_str
    return ip_str


# ---------------------------------------------------------------------------
# 2. WinDivert 2.2 Toplu Alım/Gönderim Tampon Yöneticisi
# ---------------------------------------------------------------------------
class WinDivertBatchIO:
    """
    Önceden ayrılmış sabit boyutlu C tamponlarıyla `WinDivertRecvEx` ve
    `WinDivertSendEx` çağrılarını sıfır dinamik bellek tahsisli yürütür.

    Not: Bir `WinDivertBatchIO` örneği yalnızca tek bir döngü iş parçacığı
    tarafından (`_recv_loop` veya `_release_loop`) kullanılır.
    """

    def __init__(
        self,
        max_packets: int = BATCH_MAX_PACKETS,
        buf_size: int = BATCH_BUFFER_BYTES,
    ) -> None:
        self.max_packets: int = max(1, min(int(max_packets), 255))
        self.buf_size: int = max(65536, int(buf_size))
        self._max_addr_bytes: int = self.max_packets * ADDR_STRUCT_SIZE

        # Alım tamponları
        self._recv_ba = bytearray(self.buf_size)
        self._recv_mv = memoryview(self._recv_ba)
        self._recv_cbuf = (ctypes.c_char * self.buf_size).from_buffer(self._recv_ba)
        self._recv_addrs = (WinDivertAddress * self.max_packets)()
        self._recv_len = ctypes.c_uint(0)
        self._recv_addr_len = ctypes.c_uint(self._max_addr_bytes)

        # Seçici gönderim tamponları (karma batch'lerde yalnızca PASS paketlerini toplar)
        self._send_ba = bytearray(self.buf_size)
        self._send_mv = memoryview(self._send_ba)
        self._send_cbuf = (ctypes.c_char * self.buf_size).from_buffer(self._send_ba)
        self._send_addrs = (WinDivertAddress * self.max_packets)()
        self._send_len = ctypes.c_uint(0)

    @property
    def recv_view(self) -> memoryview:
        return self._recv_mv

    @property
    def recv_cbuf(self) -> Any:
        return self._recv_cbuf

    @property
    def recv_addrs(self) -> Any:
        return self._recv_addrs

    def recv_batch(self, raw_handle: Any) -> tuple[int, int]:
        """
        Çekirdekten tek sistem çağrısıyla 1..`max_packets` arası paket alır.
        Tek paket hazırsa beklemeden hemen 1 paketle döner (sıfır ek gecikme!).
        Dönüş: `(toplam_bayt, paket_sayısı)`.
        """
        self._recv_len.value = 0
        self._recv_addr_len.value = self._max_addr_bytes
        windivert_dll.WinDivertRecvEx(
            raw_handle,
            self._recv_cbuf,
            self.buf_size,
            ctypes.byref(self._recv_len),
            0,
            self._recv_addrs,
            ctypes.byref(self._recv_addr_len),
            None,
        )
        pkt_count = self._recv_addr_len.value // ADDR_STRUCT_SIZE
        return int(self._recv_len.value), int(pkt_count)

    def send_all_in_place(self, raw_handle: Any, recv_len: int, pkt_count: int) -> bool:
        """
        Batch'teki tüm paketler `PASS` ise tek bayt kopyalamadan doğrudan alım
        tamponunu tek `WinDivertSendEx` çağrısıyla geri enjekte eder (Zero-Copy).
        """
        if recv_len <= 0 or pkt_count <= 0:
            return True
        self._send_len.value = 0
        try:
            windivert_dll.WinDivertSendEx(
                raw_handle,
                self._recv_cbuf,
                recv_len,
                ctypes.byref(self._send_len),
                0,
                self._recv_addrs,
                pkt_count * ADDR_STRUCT_SIZE,
                None,
            )
            return True
        except Exception:
            return False

    def send_selected(
        self,
        raw_handle: Any,
        selected: list[tuple[int, int, int]],
    ) -> bool:
        """
        Karma bir batch içinden yalnızca `selected` (`(idx, off, pkt_len)`)
        paketlerini bitişik gönderim tamponuna kopyalayıp tek `WinDivertSendEx`
        çağrısıyla çekirdeğe enjekte eder.
        """
        if not selected:
            return True
        out_off = 0
        out_count = 0
        recv_mv = self._recv_mv
        send_mv = self._send_mv
        recv_addrs = self._recv_addrs
        send_addrs = self._send_addrs

        for idx, off, pkt_len in selected:
            if out_off + pkt_len > self.buf_size or out_count >= self.max_packets:
                # Tampon dolduysa şimdiye kadarkileri gönderip devam et
                self._send_len.value = 0
                try:
                    windivert_dll.WinDivertSendEx(
                        raw_handle,
                        self._send_cbuf,
                        out_off,
                        ctypes.byref(self._send_len),
                        0,
                        send_addrs,
                        out_count * ADDR_STRUCT_SIZE,
                        None,
                    )
                except Exception:
                    return False
                out_off = 0
                out_count = 0

            send_mv[out_off : out_off + pkt_len] = recv_mv[off : off + pkt_len]
            send_addrs[out_count] = recv_addrs[idx]
            out_off += pkt_len
            out_count += 1

        if out_count > 0:
            self._send_len.value = 0
            try:
                windivert_dll.WinDivertSendEx(
                    raw_handle,
                    self._send_cbuf,
                    out_off,
                    ctypes.byref(self._send_len),
                    0,
                    send_addrs,
                    out_count * ADDR_STRUCT_SIZE,
                    None,
                )
            except Exception:
                return False
        return True

    def materialize_packet(self, idx: int, off: int, pkt_len: int) -> pydivert.Packet:
        """
        Yalnızca gecikme kuyruğuna (`DELAY`) veya `TCP RST` üretimine (`REJECT`)
        gidecek tek bir paket için bağımsız `pydivert.Packet` örneği üretir.
        """
        addr_copy = WinDivertAddress()
        ctypes.memmove(
            ctypes.byref(addr_copy),
            ctypes.byref(self._recv_addrs[idx]),
            ADDR_STRUCT_SIZE,
        )
        raw_copy = bytearray(self._recv_mv[off : off + pkt_len])
        return pydivert.Packet(raw_copy, wd_addr=addr_copy)

    def send_packet_objects_indices(
        self,
        raw_handle: Any,
        packets: list[pydivert.Packet],
    ) -> list[int]:
        """
        Gecikme kuyruğundan (`_release_loop`) çıkan `pydivert.Packet` nesnelerini
        topluca enjekte eder ve gerçekten gönderilen paket indekslerini döndürür
        (tamponu aşan bozuk/dev çerçeveler atlansa bile muhasebe tam doğru kalır).
        """
        if not packets:
            return []
        sent_indices: list[int] = []
        pending_indices: list[int] = []
        out_off = 0
        out_count = 0
        send_mv = self._send_mv
        send_addrs = self._send_addrs

        for idx, pkt in enumerate(packets):
            raw = pkt.raw
            pkt_len = len(raw)
            if pkt_len <= 0 or pkt_len > self.buf_size:
                continue
            if out_off + pkt_len > self.buf_size or out_count >= self.max_packets:
                self._send_len.value = 0
                try:
                    windivert_dll.WinDivertSendEx(
                        raw_handle,
                        self._send_cbuf,
                        out_off,
                        ctypes.byref(self._send_len),
                        0,
                        send_addrs,
                        out_count * ADDR_STRUCT_SIZE,
                        None,
                    )
                    sent_indices.extend(pending_indices)
                except Exception:
                    return sent_indices
                pending_indices.clear()
                out_off = 0
                out_count = 0

            send_mv[out_off : out_off + pkt_len] = raw
            send_addrs[out_count] = pkt.wd_addr
            pending_indices.append(idx)
            out_off += pkt_len
            out_count += 1

        if out_count > 0:
            self._send_len.value = 0
            try:
                windivert_dll.WinDivertSendEx(
                    raw_handle,
                    self._send_cbuf,
                    out_off,
                    ctypes.byref(self._send_len),
                    0,
                    send_addrs,
                    out_count * ADDR_STRUCT_SIZE,
                    None,
                )
                sent_indices.extend(pending_indices)
            except Exception:
                return sent_indices
        return sent_indices

    def send_packet_objects(
        self,
        raw_handle: Any,
        packets: list[pydivert.Packet],
    ) -> int:
        """
        Gecikme kuyruğundan (`_release_loop`) çıkan birden fazla `pydivert.Packet`
        nesnesini tek/az sayıda `WinDivertSendEx` çağrısıyla topluca enjekte eder.
        """
        return len(self.send_packet_objects_indices(raw_handle, packets))


# ---------------------------------------------------------------------------
# 3. Win32 İş Parçacığı Önceliği, Kuyruk Ayarı ve Güvenli Shutdown Yardımcıları
# ---------------------------------------------------------------------------
def boost_current_thread_priority() -> bool:
    """
    Windows'ta aktif iş parçacığını `THREAD_PRIORITY_HIGHEST` (+2) seviyesine
    çıkarır; UI çizimi ve `psutil` taramalarının paket iletimini bekletmesini önler.
    """
    if os.name != "nt":
        return False
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetCurrentThread()
        return bool(kernel32.SetThreadPriority(handle, _THREAD_PRIORITY_HIGHEST))
    except Exception:
        return False


def configure_windivert_queue(handle: Any) -> None:
    """
    WinDivert 2.2 çekirdek kuyruğunu yüksek hız (100+ Mbps) patlamalarında
    paket düşürmeyecek şekilde genişletir (QUEUE_LEN=8192, QUEUE_SIZE=16 MB).
    """
    if not hasattr(handle, "set_param"):
        return
    try:
        handle.set_param(pydivert.Param.QUEUE_LEN, 8192)
        handle.set_param(pydivert.Param.QUEUE_SIZE, 16 * 1024 * 1024)
        handle.set_param(pydivert.Param.QUEUE_TIME, 2000)
    except Exception as exc:
        logger.debug("WinDivert kuyruk parametresi ayarlanamadı (varsayılan kullanılacak): %s", exc)


def shutdown_windivert_handle(handle: Any, how: int = WINDIVERT_SHUTDOWN_RECV) -> None:
    """
    `WinDivertRecv` / `WinDivertRecvEx` üzerinde bloklu bekleyen iş parçacığını
    `WinDivertClose` öncesinde temiz biçimde uyandırır.
    """
    if handle is None:
        return
    if hasattr(handle, "shutdown"):
        try:
            handle.shutdown()
            return
        except Exception:
            pass
    raw_handle = getattr(handle, "_handle", None)
    if raw_handle is not None and os.name == "nt":
        try:
            windivert_dll.WinDivertShutdown(raw_handle, int(how))
        except Exception:
            pass
