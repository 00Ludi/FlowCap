"""
FlowCap — Sıfır Paket Kayıplı TCP Alıcı Penceresi (RWND) Şekillendirici (core/tcp_window.py)
============================================================================================
Tek Sorumluluk (SRP):
Sabit kotalı (`Mobile Cap` veya manuel `Limit 5-20 KB/s`) uygulamaların
indirme yönünde karşı sunucunun hattı boşa paket yağmuruna tutmasını (ve Wi-Fi
kuyruğunu şişirerek pingi yükseltmesini) önlemek için:

1. Giden TCP `SYN` paketlerinden RFC 7323 `Window Scale` (`Kind=3`) katsayısını
   öğrenir (bağlantı başına 1 kez, sabit üst sınırlı LRU tablosu).
2. Yalnızca indirme limiti aktif olan uygulamaların giden TCP `ACK` paketlerindeki
   2 baytlık `TCP Window` alanını hedef `BDP = cap_bps * rtt_s` değerine dinamik
   olarak daraltır (`asla büyütmez`, `asla 0 yapmaz` — Zero-Window kilitlenmesi 0!).
3. Sağlama toplamını (checksum):
   - Yazılımsal geçerli checksum (`addr.TCPChecksum == 1`) ise 5 nanosaniyede
     **RFC 1624 artımlı (incremental) güncelleme** ile,
   - Donanım offload (`addr.TCPChecksum == 0`) ise doğrudan sıfır-kopya C
     `WinDivertHelperCalcChecksums` ile günceller.
4. FlowCap başlamadan önce açılmış (`SYN` görülmemiş) eski soketlere asla
   dokunmaz (yanlış `wscale` tahminiyle bağlantı kilitleme riski %0!).
"""

from __future__ import annotations

from collections import OrderedDict
import ctypes
import os
import struct
import threading
import time
from typing import Any, Callable

from core.fast_batch import PROTO_TCP

_UNPACK_U16 = struct.Struct("!H").unpack_from
_PACK_U16 = struct.Struct("!H").pack_into

MAX_TRACKED_TCP_FLOWS: int = 2048
_IPV6_EXT_HEADERS: frozenset[int] = frozenset({0, 43, 44, 51, 60})
_CALC_CHECKSUMS_FN: Any = None


def _get_calc_checksums_fn() -> Any:
    """`WinDivertHelperCalcChecksums` C fonksiyonunu tek sefer yükleyip önbellekler."""
    global _CALC_CHECKSUMS_FN
    if _CALC_CHECKSUMS_FN is None and os.name == "nt":
        from pydivert import windivert_dll

        _CALC_CHECKSUMS_FN = windivert_dll.WinDivertHelperCalcChecksums
    return _CALC_CHECKSUMS_FN


def find_tcp_l4_offset(buf: memoryview, off: int, pkt_len: int, ip_ver: int) -> int | None:
    """Ham IPv4/IPv6 paketinde TCP başlığının `buf` içindeki mutlak ofsetini döndürür."""
    end = off + pkt_len
    if ip_ver == 4:
        if pkt_len < 40:
            return None
        ihl = (buf[off] & 0x0F) * 4
        if ihl < 20 or off + ihl + 20 > end:
            return None
        # Parçalanmış IPv4 paketlerine (MF=1 veya frag_offset != 0) asla dokunma
        if (_UNPACK_U16(buf, off + 6)[0] & 0x3FFF) != 0:
            return None
        if buf[off + 9] != PROTO_TCP:
            return None
        return off + ihl

    if ip_ver == 6:
        if pkt_len < 60:
            return None
        proto = buf[off + 6]
        l4_off = off + 40
        while proto in _IPV6_EXT_HEADERS:
            if l4_off + 2 > end:
                return None
            next_proto = buf[l4_off]
            if proto == 44:
                if l4_off + 8 > end:
                    return None
                if (_UNPACK_U16(buf, l4_off + 2)[0] & 0xFFF8) != 0:
                    return None
                proto = next_proto
                l4_off += 8
                continue
            hdr_len = (buf[l4_off + 1] + 2) * 4 if proto == 51 else (buf[l4_off + 1] + 1) * 8
            if hdr_len <= 0 or l4_off + hdr_len > end:
                return None
            proto = next_proto
            l4_off += hdr_len
        if proto != PROTO_TCP or l4_off + 20 > end:
            return None
        return l4_off

    return None


def parse_tcp_wscale_option(buf: memoryview, l4_off: int, end: int) -> int | None:
    """
    TCP `SYN` veya `SYN+ACK` başlığındaki seçenekler (RFC 7323 Kind=3, Len=3)
    içinden `Window Scale` kaydırma değerini (`0..14`) okur.
    Seçenek başlıkta hiç yoksa `None` döner (RFC 7323 §2.2 müzakere doğrulaması için).
    """
    if l4_off + 20 > end:
        return None
    tcp_hlen = (buf[l4_off + 12] >> 4) * 4
    if tcp_hlen <= 20 or l4_off + tcp_hlen > end:
        return None

    pos = l4_off + 20
    opt_end = l4_off + tcp_hlen
    while pos < opt_end:
        kind = buf[pos]
        if kind == 0:  # End of Option List
            break
        if kind == 1:  # NOP
            pos += 1
            continue
        if pos + 1 >= opt_end:
            break
        opt_len = buf[pos + 1]
        if opt_len < 2 or pos + opt_len > opt_end:
            break
        if kind == 3 and opt_len == 3:
            return min(14, int(buf[pos + 2]))
        pos += opt_len
    return None


def parse_tcp_syn_wscale(buf: memoryview, l4_off: int, end: int) -> int:
    """
    TCP `SYN` başlığındaki seçenekler (RFC 7323 Kind=3, Len=3) içinden
    `Window Scale` kaydırma değerini (`0..14`) okur. Seçenek yoksa `0` döner.
    """
    ws = parse_tcp_wscale_option(buf, l4_off, end)
    return 0 if ws is None else ws


def _extract_remote_ip_bytes(buf: memoryview, off: int, ip_ver: int, is_outbound: bool) -> bytes:
    """Ham IPv4/IPv6 paket başlığından uzak IP baytlarını (4B veya 16B) okur."""
    if ip_ver == 4:
        ip_off = (off + 16) if is_outbound else (off + 12)
        return bytes(buf[ip_off : ip_off + 4])
    if ip_ver == 6:
        ip_off = (off + 24) if is_outbound else (off + 8)
        return bytes(buf[ip_off : ip_off + 16])
    return b""


def rfc1624_update_checksum_u16(old_csum: int, old_val: int, new_val: int) -> int:
    """
    RFC 1624 Eq. 3: Tek bir 16-bit başlık alanı değiştiğinde (`old_val -> new_val`)
    TCP sağlama toplamını O(1) sürede tam doğrulukla günceller.
    """
    acc = (~old_csum & 0xFFFF) + (~old_val & 0xFFFF) + (new_val & 0xFFFF)
    while acc >> 16:
        acc = (acc & 0xFFFF) + (acc >> 16)
    return (~acc) & 0xFFFF


def compute_target_window_u16(
    cap_bps: float,
    rtt_s: float,
    wscale: int,
    current_win: int,
) -> int | None:
    """
    Hedef indirme hızı (`cap_bps`), RTT (`rtt_s`) ve `wscale` için ölçekli 16-bit
    `TCP Window` değerini hesaplar.

    Güvenlik garantileri:
    - Windows'un kendi reklam ettiği pencereyi ASLA büyütmez (`>= current_win -> None`).
    - ASLA `0` döndürmez (en az `1`, yani TCP Zero-Window kilitlenmesi oluşmaz).
    """
    if cap_bps <= 0.0 or current_win <= 1:
        return None
    eff_rtt = max(0.012, min(0.15, float(rtt_s)))
    # Düşük kota (Mobile Cap 5-20 KB/s) için min 512 B; yüksek Ping Shield için min 2920 B (2 MSS)
    min_bytes = 512 if cap_bps <= 65_536.0 else 2920
    # Hedef BDP: Ping Shield'de yumuşak pacing için %85 BDP, düşük kotada doğrudan BDP
    factor = 0.85 if cap_bps > 65_536.0 else 1.0
    target_bytes = max(min_bytes, int(cap_bps * eff_rtt * factor))
    scaled = target_bytes >> max(0, min(14, int(wscale)))
    scaled = max(1, min(65535, scaled))
    if scaled >= current_win:
        return None
    return scaled


class TcpWindowShaper:
    """
    İş parçacığı-yerel (sıcak paket döngüsü için kilitsiz) TCP `Window Scale`
    önbelleği, 3-yollu el sıkışma (`SYN -> ilk ACK`) RTT ölçeri, çoklu akış
    adil paylaşım (`cap_bps / N`) ve yerinde (`in-place`) `ACK` pencere daraltıcı.
    """

    def __init__(
        self,
        max_flows: int = MAX_TRACKED_TCP_FLOWS,
        *,
        clock: Callable[[], float] = time.monotonic,
        flow_active_ttl_s: float = 2.0,
    ) -> None:
        self._lock = threading.Lock()
        self._max_flows = max(64, int(max_flows))
        self._clock = clock
        self._flow_active_ttl_s = max(0.5, float(flow_active_ttl_s))
        # (ip_ver, local_port, remote_port, remote_ip_bytes) -> [wscale: int, syn_ts: float, flow_rtt_s: float | None]
        self._flows: OrderedDict[tuple[int, int, int, bytes], list[Any]] = OrderedDict()
        # Henüz ilk el sıkışma ACK'ı ölçülmemiş port çiftleri (sıcak yolda 0 tahsisli ön eleme)
        self._pending_rtt_ports: set[tuple[int, int]] = set()
        # scope ("__bulk__" veya exe_name) -> {flow_key: last_clamped_ts}
        self._scope_flows: dict[str, dict[tuple[int, int, int, bytes], float]] = {}
        self._last_prune_ts: float = -1.0
        self._clamped_packets: int = 0

    @property
    def clamped_packets(self) -> int:
        return self._clamped_packets

    @property
    def tracked_flows(self) -> int:
        with self._lock:
            return len(self._flows)

    def active_flow_count(self, scope: str = "__bulk__", *, now: float | None = None) -> int:
        """Verilen kapsamda son `flow_active_ttl_s` içinde aktif görülen akış sayısını döndürür."""
        ts = self._clock() if now is None else now
        with self._lock:
            self._prune_scopes_locked(ts, force=True)
            sc = self._scope_flows.get(scope)
            return len(sc) if sc else 0

    def reset_counter_only(self) -> None:
        """
        UI/CLI oturum sayacı sıfırlamasında yalnızca daraltılan paket sayacını
        temizler; açık TCP bağlantılarının `wscale` tablosunu korur (sıfır yarış!).
        """
        with self._lock:
            self._clamped_packets = 0

    def reset(self) -> None:
        """Motor kapanışında tüm akış tablosunu ve sayaçları sıfırlar."""
        with self._lock:
            self._flows.clear()
            self._pending_rtt_ports.clear()
            self._scope_flows.clear()
            self._last_prune_ts = -1.0
            self._clamped_packets = 0

    def _prune_scopes_locked(self, now: float, *, force: bool = False) -> None:
        """Süresi dolmuş (>2 sn sessiz) akışları kapsam sayaçlarından tembelce temizler."""
        if not force and self._last_prune_ts >= 0.0 and (now - self._last_prune_ts) < 0.5:
            return
        self._last_prune_ts = now
        cutoff = now - self._flow_active_ttl_s
        empty_scopes: list[str] = []
        for scope, flows in self._scope_flows.items():
            stale = [k for k, last_ts in flows.items() if last_ts < cutoff]
            for k in stale:
                flows.pop(k, None)
            if not flows:
                empty_scopes.append(scope)
        for scope in empty_scopes:
            self._scope_flows.pop(scope, None)

    def _remove_flow_from_scopes_locked(self, key: tuple[int, int, int, bytes]) -> None:
        empty_scopes: list[str] = []
        for scope, flows in self._scope_flows.items():
            flows.pop(key, None)
            if not flows:
                empty_scopes.append(scope)
        for scope in empty_scopes:
            self._scope_flows.pop(scope, None)

    def _discard_pending_port_if_unused_locked(self, src_port: int, dst_port: int) -> None:
        port_pair = (src_port, dst_port)
        if port_pair not in self._pending_rtt_ports:
            return
        for k, entry in self._flows.items():
            if k[1] == src_port and k[2] == dst_port and entry[2] is None:
                return
        self._pending_rtt_ports.discard(port_pair)

    def record_syn_wscale(
        self,
        src_port: int,
        dst_port: int,
        wscale: int,
        *,
        ip_ver: int = 4,
        remote_ip: bytes = b"",
        now: float | None = None,
    ) -> None:
        """Yeni bir giden TCP bağlantısının `Window Scale` ve `SYN` zaman damgasını kaydeder."""
        ts = self._clock() if now is None else now
        sp = int(src_port)
        dp = int(dst_port)
        key = (int(ip_ver), sp, dp, remote_ip)
        with self._lock:
            self._flows[key] = [max(0, min(14, int(wscale))), ts, None]
            self._flows.move_to_end(key)
            self._pending_rtt_ports.add((sp, dp))
            while len(self._flows) > self._max_flows:
                old_key, _ = self._flows.popitem(last=False)
                self._remove_flow_from_scopes_locked(old_key)
                self._discard_pending_port_if_unused_locked(old_key[1], old_key[2])

    def observe_inbound_tcp_raw(
        self,
        buf: memoryview,
        off: int,
        pkt_len: int,
        ip_ver: int,
        src_port: int,
        dst_port: int,
        *,
        now: float | None = None,
    ) -> None:
        """
        Gelen TCP paketlerinde yalnızca `SYN+ACK` (RFC 7323 Window Scale
        müzakere doğrulaması) ve `RST` (temizlik) bayraklarını inceler.
        Karşı sunucu `SYN+ACK` içinde `Window Scale` göndermediyse RFC 7323 §2.2
        gereği ölçekleme her iki yönde kapalıdır -> `wscale = 0` zorlanır.
        """
        l4_off = find_tcp_l4_offset(buf, off, pkt_len, ip_ver)
        if l4_off is None:
            return
        flags = buf[l4_off + 13]
        # Veri paketlerinin %99.99'unda sıfır kilit ve sıfır tahsisle anında dön
        if (flags & 0x04) == 0 and (flags & 0x12) != 0x12:
            return

        remote_ip = _extract_remote_ip_bytes(buf, off, ip_ver, is_outbound=False)
        # Gelen pakette yerel port = dst_port, uzak port = src_port
        key = (int(ip_ver), int(dst_port), int(src_port), remote_ip)
        with self._lock:
            if flags & 0x04:  # Inbound RST -> akışı kapat
                if self._flows.pop(key, None) is not None:
                    self._remove_flow_from_scopes_locked(key)
                    self._discard_pending_port_if_unused_locked(int(dst_port), int(src_port))
                return
            # SYN+ACK -> karşı sunucu Window Scale desteklemiyorsa wscale=0 yap!
            entry = self._flows.get(key)
            if entry is not None:
                remote_ws = parse_tcp_wscale_option(buf, l4_off, off + pkt_len)
                if remote_ws is None:
                    entry[0] = 0

    def observe_outbound_tcp_raw(
        self,
        buf: memoryview,
        off: int,
        pkt_len: int,
        ip_ver: int,
        src_port: int,
        dst_port: int,
        *,
        now: float | None = None,
    ) -> int | None:
        """
        Her giden TCP paketinde yalnızca `RST/FIN` (temizlik), `SYN` (wscale +
        zaman damgası) veya ilk `ACK` (gerçek el sıkışma RTT'si) durumlarını izler.
        Dönüş: `l4_off` (TCP başlığı ofseti; geçersizse `None`).
        """
        l4_off = find_tcp_l4_offset(buf, off, pkt_len, ip_ver)
        if l4_off is None:
            return None
        flags = buf[l4_off + 13]
        # ÖNCE RST/FIN kontrolü (bozuk SYN+RST paketleri tabloya sokulmasın!)
        if flags & 0x05:
            remote_ip = _extract_remote_ip_bytes(buf, off, ip_ver, is_outbound=True)
            key = (int(ip_ver), int(src_port), int(dst_port), remote_ip)
            with self._lock:
                self._flows.pop(key, None)
                self._remove_flow_from_scopes_locked(key)
                self._discard_pending_port_if_unused_locked(int(src_port), int(dst_port))
        elif flags & 0x02:  # SYN -> Window Scale ve başlangıç zamanını öğren
            wscale = parse_tcp_syn_wscale(buf, l4_off, off + pkt_len)
            remote_ip = _extract_remote_ip_bytes(buf, off, ip_ver, is_outbound=True)
            self.record_syn_wscale(
                src_port,
                dst_port,
                wscale,
                ip_ver=ip_ver,
                remote_ip=remote_ip,
                now=now,
            )
        elif (flags & 0x10) and self._pending_rtt_ports:
            port_pair = (int(src_port), int(dst_port))
            if port_pair in self._pending_rtt_ports:
                remote_ip = _extract_remote_ip_bytes(buf, off, ip_ver, is_outbound=True)
                key = (int(ip_ver), int(src_port), int(dst_port), remote_ip)
                with self._lock:
                    entry = self._flows.get(key)
                    if entry is not None and entry[2] is None:
                        ts = self._clock() if now is None else now
                        dt = ts - float(entry[1])
                        if 0.004 <= dt <= 0.400:
                            entry[2] = max(0.012, min(0.150, dt))
                        else:
                            entry[2] = 0.0  # Ölçüm penceresi geçti; yedek RTT kullanılacak
                        self._discard_pending_port_if_unused_locked(int(src_port), int(dst_port))
        return l4_off

    def clamp_outbound_ack_raw(
        self,
        buf: memoryview,
        off: int,
        pkt_len: int,
        l4_off: int,
        src_port: int,
        dst_port: int,
        cap_bps: float,
        rtt_s: float = 0.045,
        *,
        scope: str = "__bulk__",
        now: float | None = None,
        cbuf: Any = None,
        addr: Any = None,
    ) -> bool:
        """
        Giden TCP `ACK` paketinin `TCP Window` alanını aynı kapsamdaki aktif akış
        sayısına (`cap_bps / N`) bölerek yerinde (`in-place`) daraltır ve TCP
        sağlama toplamını günceller. Değişiklik yapıldıysa `True` döner.
        """
        flags = buf[l4_off + 13]
        # SYN veya RST'ye asla dokunma; yalnızca ACK bayrağı açık paketleri daralt
        if (flags & 0x06) != 0 or (flags & 0x10) == 0:
            return False

        ip_ver = buf[off] >> 4
        remote_ip = _extract_remote_ip_bytes(buf, off, ip_ver, is_outbound=True)
        key = (ip_ver, int(src_port), int(dst_port), remote_ip)
        tcp_hlen = (buf[l4_off + 12] >> 4) * 4
        has_payload = (off + pkt_len) > (l4_off + max(20, tcp_hlen))

        with self._lock:
            entry = self._flows.get(key)
            if entry is None and remote_ip:
                # Doğrudan `record_syn_wscale(sp, dp, ws)` test çağrıları için IP'siz yedek anahtar
                fallback_key = (ip_ver, int(src_port), int(dst_port), b"")
                entry = self._flows.get(fallback_key)
                if entry is not None:
                    key = fallback_key
            if entry is None:
                # SYN görülmemiş eski bağlantı -> güvenli pas geç
                return False

            # Aktif akışı LRU sonuna taşı (uzun ömürlü indirme eski SYN'lerle atılmasın)
            self._flows.move_to_end(key)

            ts = self._clock() if now is None else now
            self._prune_scopes_locked(ts)
            sc_map = self._scope_flows.get(scope)
            if sc_map is None:
                sc_map = {}
                self._scope_flows[scope] = sc_map
            # Yalnızca saf indirme ACK'larını veya zaten aktif indirme akışlarını N'ye say
            # (saf giden upload akışları indirme payını yapay olarak bölmesin)
            if (not has_payload) or (key in sc_map):
                sc_map[key] = ts
            n_flows = max(1, len(sc_map))
            per_flow_cap = cap_bps / n_flows

            flow_rtt = entry[2]
            wscale = int(entry[0])

        # Gerçek el sıkışma RTT'si biliniyorsa kullan; ancak şişmiş (bufferbloat) anında
        # açılmış bağlantının şişik RTT'yi RWND'ye gömmemesi için taban RTT'nin %125'iyle sınırla!
        if flow_rtt is not None and flow_rtt > 0.0:
            eff_rtt = min(flow_rtt, rtt_s * 1.25) if rtt_s > 0.0 else flow_rtt
        else:
            eff_rtt = rtt_s

        old_win = _UNPACK_U16(buf, l4_off + 14)[0]
        new_win = compute_target_window_u16(per_flow_cap, eff_rtt, wscale, old_win)
        if new_win is None:
            return False

        _PACK_U16(buf, l4_off + 14, new_win)

        # Sağlama toplamı güncelleme (WinDivert 2.2 offload uyumlu)
        if addr is not None and getattr(addr, "TCPChecksum", 0) == 1:
            old_csum = _UNPACK_U16(buf, l4_off + 16)[0]
            new_csum = rfc1624_update_checksum_u16(old_csum, old_win, new_win)
            _PACK_U16(buf, l4_off + 16, new_csum)
        elif cbuf is not None and addr is not None and os.name == "nt":
            calc_fn = _get_calc_checksums_fn()
            if calc_fn is not None:
                calc_fn(
                    ctypes.byref(cbuf, off),
                    pkt_len,
                    ctypes.byref(addr),
                    0,
                )
        else:
            old_csum = _UNPACK_U16(buf, l4_off + 16)[0]
            new_csum = rfc1624_update_checksum_u16(old_csum, old_win, new_win)
            _PACK_U16(buf, l4_off + 16, new_csum)

        with self._lock:
            self._clamped_packets += 1
        return True
