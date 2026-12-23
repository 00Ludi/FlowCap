"""
FlowCap — Tam Sistem Uç-Durum & Denetim Regresyon Testleri (tests/test_edge_case_audit.py)
==========================================================================================
Tam sistem stres ve uç-durum denetiminde tespit edilen tüm kritik (K1-K9), yüksek
(Y1-Y12) ve orta/düşük öncelikli düzeltmeleri kalıcı olarak doğrulayan regresyon
paketi (yönetici izni veya canlı internet gerektirmez).
"""

from __future__ import annotations

import gc
import json
import math
from pathlib import Path
import socket
import struct
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace
import weakref

import psutil
import pytest

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import (
    ConfigStore,
    DOMAIN_ACTION_BLOCK,
    MODE_MOBILE_QUOTA,
    MODE_PING_SHIELD,
    STATE_AUTO,
    STATE_MUTE,
    STATE_THROTTLE,
    STATE_VIP,
    _sanitize_config,
    normalize_domain_target,
)
from core.app import FlowCapApp
from core.classifier import CLASS_BULK, CLASS_NORMAL, TrafficClassifier
from core.event_log import EventLog
from core.fast_batch import WinDivertAddress, WinDivertBatchIO, parse_raw_l3_l4
from core.monitor import ProcessInfo, SystemMonitor, resolve_isolated_svchost_services
from core.packet_engine import DomainRuleTable, PacketEngine, _HotStatsBatcher, _domain_matches_rule
from core.ping_shield import PingShield
from core.presence import extract_app_install_root
from core.safety_filter import PacketMeta, SafetyDecision, SafetyFilter
from core.sni_inspector import (
    DomainCache,
    SilentUploadShield,
    SniInspector,
    parse_dns_response_ips,
    parse_tls_client_hello_sni,
)
from core.tcp_window import TcpWindowShaper, find_tcp_l4_offset
from core.throttler import DIR_DOWN, DIR_UP, PolicyEngine, SessionCounters, TimerManager
from core.trigger import TriggerWatcher


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += float(dt)


def _build_ipv4_tcp(
    src_ip: str = "192.168.1.50",
    dst_ip: str = "104.16.132.229",
    src_port: int = 50001,
    dst_port: int = 443,
    flags: int = 0x10,
    window: int = 1024,
    options: bytes = b"",
    payload: bytes = b"",
    frag_field: int = 0x4000,
    trailing_pad: bytes = b"",
) -> bytearray:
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
        0,
        0,
    ) + opts
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        frag_field,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return bytearray(ip_hdr + tcp_hdr + payload + trailing_pad)


# ---------------------------------------------------------------------------
# 1. ConfigStore & Domain Normalization (Y3, Y4, M7)
# ---------------------------------------------------------------------------
def test_config_sanitization_nan_inf_nondict_wildcard_and_ipv6() -> None:
    cfg = _sanitize_config(
        {
            "quota": None,
            "ping_shield": {
                "brake_cooldown_s": float("nan"),
                "threshold_ms": float("inf"),
                "floor_kbps": float("-inf"),
            },
            "ui": "broken-not-dict",
            "upload_shield": [1, 2, 3],
        }
    )
    assert isinstance(cfg["quota"], dict)
    assert isinstance(cfg["ui"], dict)
    assert isinstance(cfg["upload_shield"], dict)
    assert math.isfinite(cfg["ping_shield"]["brake_cooldown_s"])
    assert cfg["ping_shield"]["threshold_ms"] == 10
    assert cfg["ping_shield"]["floor_kbps"] == 100

    # Wildcard, IPv6 URL, IPv6 zone scope ve bozuk çoklu-colon hedefleri
    assert normalize_domain_target("*.Example.COM.") == "example.com"
    assert normalize_domain_target("*") == ""
    assert normalize_domain_target("https://[2001:0db8::0001]:443/path?a=1#frag") == "2001:db8::1"
    assert normalize_domain_target("fe80::1%eth0") == "fe80::1"
    assert normalize_domain_target("2001:db8::invalid") == ""
    assert normalize_domain_target("example.com/a?b=1#top") == "example.com"
    assert normalize_domain_target("https://bad\x00host.com") == ""
    assert _domain_matches_rule("sub.example.com", "*.example.com") is True


def test_config_locked_file_never_wipes_user_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_path = tmp_path / "config.json"
    original = json.dumps({"schema_version": 2, "app_rules": {"zen.exe": "vip"}})
    cfg_path.write_text(original, encoding="utf-8")

    store = ConfigStore(cfg_path, debounce_seconds=0.0)
    monkeypatch.setattr(
        ConfigStore,
        "_read_text_with_retry",
        lambda self: (_ for _ in ()).throw(PermissionError("AV lock")),
    )
    loaded = store.load()
    assert store.corrupt_recovered is False
    assert loaded["app_rules"] == {}
    # Diskteki kullanıcının orijinal dosyası ASLA ezilmemiş olmalı!
    assert cfg_path.read_text(encoding="utf-8") == original


def test_config_ordered_listener_notifications(tmp_path: Path) -> None:
    store = ConfigStore(tmp_path / "cfg.json", debounce_seconds=0.0)
    store.load()
    seen: list[int] = []
    store.subscribe(lambda snap: seen.append(int(snap["quota"]["limit_mb"])))

    # Eski sürüm manuel olarak geç çağrılsa bile daha yeni sürüm sonrası yoksayılmalı
    store.set("quota.limit_mb", 500)
    store.set("quota.limit_mb", 900)
    stale_snap = store.snapshot()
    stale_snap["quota"]["limit_mb"] = 111
    store._notify_listeners(stale_snap, version=1)
    assert seen == [500, 900]


# ---------------------------------------------------------------------------
# 2. Monitor, SafetyFilter, FastBatch, TcpWindow, Throttler & PacketEngine
# ---------------------------------------------------------------------------
def test_svchost_paused_accessdenied_and_pid_reuse_failsafe() -> None:
    # 1. Paused kardeş servis aynı PID'deyse paylaşımlı svchost izole sayılmaz
    class _FakeSvc:
        def __init__(self, name: str, pid: int | None, status: str, fail: bool = False) -> None:
            self._name = name
            self._pid = pid
            self._status = status
            self._fail = fail

        def as_dict(self):
            if self._fail:
                raise psutil.AccessDenied()
            return {"name": self._name, "pid": self._pid, "status": self._status}

        def status(self):
            if self._fail:
                raise psutil.AccessDenied()
            return self._status

        def pid(self):
            if self._fail:
                raise psutil.AccessDenied()
            return self._pid

        def name(self):
            return self._name

    shared_with_paused = [
        _FakeSvc("dosvc", 5001, "running"),
        _FakeSvc("dnscache", 5001, "paused"),
    ]
    assert resolve_isolated_svchost_services(shared_with_paused) == {}

    # 2. AccessDenied veren servis varsa doğrulanmayan sahte PID izole kabul edilmez (fail-closed)
    with_denied = [
        _FakeSvc("dosvc", 999999, "running"),
        _FakeSvc("secret_ppl", None, "running", fail=True),
    ]
    assert resolve_isolated_svchost_services(with_denied) == {}

    # 3. Temiz izole servis doğru eşlenir
    clean_iso = [_FakeSvc("dosvc", 5002, "running")]
    assert resolve_isolated_svchost_services(clean_iso) == {5002: "svchost:dosvc"}


def test_monitor_multipeer_flow_refcount_and_svchost_pid_eviction() -> None:
    mon = SystemMonitor()
    mon._pid_meta[7777] = ProcessInfo(7777, "chrome.exe", None)
    # Aynı UDP portuna 2 eş bağlansın; 1'i kapanınca port silinmemeli!
    mon.register_flow_port("udp", 55000, 7777)
    mon.register_flow_port("udp", 55000, 7777)
    mon.unregister_flow_port("udp", 55000, 7777)
    assert mon.lookup("udp", 55000) is not None
    assert mon.lookup("udp", 55000).exe_name == "chrome.exe"
    # 2. eş de kapanınca silinmeli
    mon.unregister_flow_port("udp", 55000, 7777)
    assert mon.lookup("udp", 55000) is None


def test_safety_filter_tcp_dhcp_ports_not_exempt() -> None:
    sf = SafetyFilter(self_pid=9999)
    owner = ProcessInfo(1234, "evil.exe", None)
    # UDP 67/68/546/547 hayati (PASS_SAFE)
    udp_dhcp = PacketMeta("udp", "192.168.1.5", "255.255.255.255", 68, 67, True)
    assert sf.classify(udp_dhcp, owner) == SafetyDecision.PASS_SAFE
    # TCP 67/68 hayati DEĞİLDİR (NEEDS_POLICY!)
    tcp_port67 = PacketMeta("tcp", "192.168.1.5", "1.2.3.4", 51000, 67, True)
    assert sf.classify(tcp_port67, owner) == SafetyDecision.NEEDS_POLICY
    assert sf.is_vital_or_protected_fast("192.168.1.5", "1.2.3.4", 51000, 67, False, owner, is_tcp=True) is False
    # TCP 53 (DNS over TCP) hayati kalmaya devam eder
    tcp_dns = PacketMeta("tcp", "192.168.1.5", "1.1.1.1", 51000, 53, True)
    assert sf.classify(tcp_dns, owner) == SafetyDecision.PASS_SAFE


def test_padded_tcp_ack_is_control_packet() -> None:
    padded_ack = _build_ipv4_tcp(flags=0x10, payload=b"", trailing_pad=b"\x00" * 6)
    ip_ver, proto, sp, dp, pay_off, pay_len = parse_raw_l3_l4(memoryview(padded_ack), 0, len(padded_ack))
    assert ip_ver == 4
    assert proto == 6
    assert pay_len == 0


def test_tcp_window_synack_wscale_and_reset_counter_only() -> None:
    clock = _FakeClock()
    shaper = TcpWindowShaper(clock=clock)

    # 1. Giden SYN wscale=8 ister
    syn = _build_ipv4_tcp(src_ip="192.168.1.50", dst_ip="93.184.216.34", src_port=51000, dst_port=443, flags=0x02, options=b"\x03\x03\x08")
    shaper.observe_outbound_tcp_raw(memoryview(syn), 0, len(syn), 4, 51000, 443, now=clock())

    # 2. Gelen SYN+ACK içinde Window Scale seçeneği YOK -> RFC 7323 §2.2 gereği wscale=0 olmalı!
    synack_no_ws = _build_ipv4_tcp(src_ip="93.184.216.34", dst_ip="192.168.1.50", src_port=443, dst_port=51000, flags=0x12, options=b"")
    shaper.observe_inbound_tcp_raw(memoryview(synack_no_ws), 0, len(synack_no_ws), 4, 443, 51000, now=clock())

    ack = _build_ipv4_tcp(src_ip="192.168.1.50", dst_ip="93.184.216.34", src_port=51000, dst_port=443, flags=0x10, window=65535)
    assert shaper.clamp_outbound_ack_raw(memoryview(ack), 0, len(ack), 20, 51000, 443, 10_240.0, 0.045, now=clock()) is True
    # wscale=0 olduğu için pencere 2 bayt yerine 512 bayt olmalı!
    assert struct.unpack_from("!H", ack, 34)[0] == 512

    # 3. reset_counter_only() sayacı sıfırlar ama açık akış tablosunu korur
    assert shaper.clamped_packets == 1
    shaper.reset_counter_only()
    assert shaper.clamped_packets == 0
    assert shaper.tracked_flows == 1

    # 4. Parçalanmış (MF=1) IPv4 paketi reddedilir
    frag_pkt = _build_ipv4_tcp(frag_field=0x2000)
    assert find_tcp_l4_offset(memoryview(frag_pkt), 0, len(frag_pkt), 4) is None


def test_packet_engine_post_send_error_does_not_double_inject() -> None:
    mon = SystemMonitor()
    mon._port_map = {("tcp", 50001): ProcessInfo(1234, "zen.exe", None)}
    pol = PolicyEngine(default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD)
    cnt = SessionCounters()
    eng = PacketEngine(mon, SafetyFilter(9999), pol, cnt)

    pkt = _build_ipv4_tcp(src_port=50001, dst_port=443, flags=0x10, payload=b"hello")
    bio = WinDivertBatchIO(max_packets=8)
    bio.recv_view[: len(pkt)] = pkt
    bio.recv_addrs[0].Outbound = 1

    class _ExplodingStats(_HotStatsBatcher):
        def mark_batch(self, pkt_count: int) -> None:
            raise RuntimeError("post-send accounting boom")

    send_calls = 0

    def _in_place(rlen: int, pcnt: int) -> bool:
        nonlocal send_calls
        send_calls += 1
        return True

    stats = _ExplodingStats(cnt, None, None)
    # _process_batch_buffer içindeki muhasebe hatası dışarı sızıp çift enjeksiyon yaptırmamalı!
    eng._process_batch_buffer(
        None,
        bio,
        len(pkt),
        1,
        stats,
        {},
        in_place_sender=_in_place,
        selected_sender=lambda sel: True,
    )
    assert send_calls == 1


def test_domain_rule_table_diff_avoids_dns_storm(tmp_path: Path) -> None:
    st = ConfigStore(tmp_path / "cfg.json", debounce_seconds=0.0)
    st.load()
    resolve_calls: list[str] = []
    dt = DomainRuleTable(config=st, resolver=lambda h: (resolve_calls.append(h), {"93.184.216.34"})[1])
    st.add_domain_rule("*.example.com", DOMAIN_ACTION_BLOCK, "*")
    dt.wait_pending_resolution(timeout=2.0)
    gen1 = dt._resolve_gen
    calls1 = len(resolve_calls)

    # İlgisiz UI ayarı değişince DNS yeniden tetiklenmemeli!
    st.set("ui.show_all_processes", True)
    assert dt._resolve_gen == gen1
    assert len(resolve_calls) == calls1
    assert dt.lookup_domain("api.example.com") == (DOMAIN_ACTION_BLOCK, "example.com")


def test_throttler_bounded_counters_buckets_and_timer_toctou() -> None:
    clock = _FakeClock()
    pol = PolicyEngine(default_state=STATE_THROTTLE, clock=clock)
    for i in range(620):
        pol.decide(f"short_{i}.exe", DIR_DOWN, 500)
        clock.advance(0.01)
    assert len(pol._buckets) <= pol._max_buckets

    # SessionCounters 512 sınırı aşılsa bile total_directional_bytes() geriye düşmemeli
    cnt = SessionCounters(clock=clock)
    for i in range(600):
        cnt.record_allowed(f"app_{i}.exe", DIR_DOWN, 1000)
        clock.advance(0.001)
    assert len(cnt._per_exe) <= cnt.MAX_PER_EXE_ENTRIES
    assert cnt.total_directional_bytes() == (600_000, 0)

    # TimerManager: durdurulduktan sonra yeni zamanlayıcı kuyruğa girmemeli
    tm = TimerManager(clock=clock)
    fired: list[str] = []
    tm.start_app_timer("a.exe", 5.0, lambda: fired.append("a"))
    tm.stop()
    tm.start_app_timer("b.exe", 1.0, lambda: fired.append("b"))
    clock.advance(10.0)
    assert tm.process_due() == 0
    assert fired == []


# ---------------------------------------------------------------------------
# 3. PingShield, SniInspector, Classifier, Presence, Trigger & FlowCapApp
# ---------------------------------------------------------------------------
def test_ping_shield_reflector_drop_no_fake_spike_and_post_stop_guard() -> None:
    clock = _FakeClock()
    cls = TrafficClassifier(clock=clock)
    pol = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    ps = PingShield(pol, cls, clock=clock)

    for _ in range(3):
        clock.advance(0.4)
        ps.process_rtt_sample(5.0, reflector="1.1.1.1")
        clock.advance(0.4)
        ps.process_rtt_sample(35.0, reflector="8.8.8.8")
        clock.advance(0.4)
        ps.process_rtt_sample(40.0, reflector="9.9.9.9")

    # En yakın sunucu 1 paket düşürse bile 0 tıkanıklıkta sahte +30 ms sıçrama olmamalı!
    clock.advance(0.4)
    ps.process_rtt_sample(None, reflector="1.1.1.1")
    clock.advance(0.4)
    ps.process_rtt_sample(35.0, reflector="8.8.8.8")
    clock.advance(0.4)
    snap = ps.process_rtt_sample(40.0, reflector="9.9.9.9")
    assert (snap["median_rtt_ms"] - snap["baseline_rtt_ms"]) < 2.0

    # stop() sonrası eski run_gen ile gelen geç ölçüm politika limitini yazamamalı!
    old_gen = ps._run_gen
    ps.stop()
    ps.process_rtt_sample(250.0, reflector="1.1.1.1", expected_run_gen=old_gen)
    assert pol.bulk_limit_bps is None
    assert ps.snapshot()["braking"] is False


def test_ping_shield_manual_threshold_and_reflector_change(tmp_path: Path) -> None:
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(
        json.dumps({"schema_version": 2, "ping_shield": {"sensitivity": "strict", "threshold_ms": 22}}),
        encoding="utf-8",
    )
    store = ConfigStore(cfg_path, debounce_seconds=0.0)
    store.load()
    clock = _FakeClock()
    cls = TrafficClassifier(clock=clock)
    pol = PolicyEngine(config=store, classifier=cls, clock=clock)
    ps = PingShield(pol, cls, config=store, clock=clock)
    # Kullanıcının config.json içindeki özel threshold_ms=22 değeri korunmalı!
    assert ps._threshold_ms == 22.0

    ps.process_rtt_sample(15.0, reflector="1.1.1.1")
    assert len(ps._reflector_baselines) == 1
    # Yansıtıcı listesi değişince eski taban temizlenmeli
    store.set("ping_shield.reflectors", ["8.8.8.8", "9.9.9.9"])
    assert ps._reflector_baselines == {}


def test_sni_cname_order_and_upload_shield_sleep_clamp() -> None:
    # 1. DNS CNAME -> A paketinde okunaklı sorgulanan domain DomainCache'te kazanmalı
    qname = b"\x03www\x07youtube\x03com\x00"
    cname_rdata = b"\x07cdn-raw\x06google\x03com\x00"
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
    question = qname + struct.pack("!HH", 1, 1)
    rr_cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(cname_rdata)) + cname_rdata
    rr_a = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton("142.250.74.14")
    pkt = header + question + rr_cname + rr_a

    mappings = parse_dns_response_ips(pkt)
    assert mappings[-1][0] == "www.youtube.com"

    # 2. SilentUploadShield: 1000 sn uyku sıçraması tek turda 4 sn sustain'i doldurmamalı
    clock = _FakeClock()
    cls = TrafficClassifier(clock=clock)
    pol = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    cache = DomainCache(clock=clock)
    shield = SilentUploadShield(pol, cls, cache, threshold_kbps=100, sustain_seconds=4.0, foreground_provider=lambda: None, clock=clock)
    shield.record_upload("bg.exe", "1.2.3.4", 200 * 1024 * 1024)
    clock.advance(1000.0)
    assert shield.evaluate_window() == []
    assert pol.has_upload_brake("bg.exe") is False

    # 3. DomainCache.lookup() IPv6 bölge ekini (%eth0) normalize etmeli
    cache.record("fe80::1%eth0", "local.test", ttl_seconds=300)
    assert cache.lookup("fe80::1%eth0") == "local.test"


def test_classifier_fast_track_protects_udp_video_calls() -> None:
    clock = _FakeClock()
    cls = TrafficClassifier(clock=clock)
    # Zoom/Discord benzeri yüksek bit hızlı UDP görüntülü arama -> 500 ms'de Bulk olmamalı!
    for _ in range(800):
        cls.record("zoom.exe", DIR_DOWN, 1200, is_udp=True)
    promoted = cls.fast_track_burst_exes()
    assert "zoom.exe" not in promoted
    assert cls.get_class("zoom.exe") == CLASS_NORMAL

    # Saf TCP büyük arka plan indirmesi -> 500 ms'de Bulk'a terfi etmeli!
    for _ in range(800):
        cls.record("curl.exe", DIR_DOWN, 1400, is_udp=False)
    promoted2 = cls.fast_track_burst_exes()
    assert "curl.exe" in promoted2
    assert cls.get_class("curl.exe") == CLASS_BULK


def test_presence_steam_game_isolated_from_steam_launcher() -> None:
    steam_root = extract_app_install_root(r"C:\Program Files (x86)\Steam\steam.exe")
    cs2_root = extract_app_install_root(r"C:\Program Files (x86)\Steam\steamapps\common\Counter-Strike 2\game\bin\cs2.exe")
    dota_root = extract_app_install_root(r"C:\Program Files (x86)\Steam\steamapps\common\dota 2 beta\dota2.exe")
    assert steam_root is None
    assert cs2_root is not None and cs2_root.endswith("counter-strike 2")
    assert dota_root is not None and dota_root != cs2_root


def test_app_sleep_startup_no_ping_shield_and_temp_config_preserves_autostart(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reconcile_calls: list[bool] = []
    monkeypatch.setattr("core.app.reconcile_autostart", lambda en, _p: reconcile_calls.append(en))

    store = ConfigStore(tmp_path / "temp_cfg.json", debounce_seconds=0.0)
    store.load()
    app = FlowCapApp(store)
    try:
        app.start(start_sleeping=True)
        # Özel/geçici --config kullanırken gerçek OS Task Scheduler görevi ASLA dokunulmaz!
        assert reconcile_calls == []
        # Uyku başlangıcında PingShield ASLA çalışmamalı!
        assert app.is_sleeping is True
        assert app.ping_shield.is_running is False
        # Geçersiz inf/nan süreler reddedilmeli
        assert app.start_app_timer("zen.exe", float("inf")) is False
        assert app.start_app_timer("zen.exe", float("nan")) is False
    finally:
        app.shutdown()


# ---------------------------------------------------------------------------
# 4. UI Tema, Bellek, Scroll, Düzen, Hassasiyet Eşitleme & NaN Grafik Koruması
# ---------------------------------------------------------------------------
def test_ui_theme_memory_scroll_layout_and_settings_sync(tmp_path: Path) -> None:
    from ui.dashboard import DashboardWindow
    from ui.theme import apply_stitch_theme

    store = ConfigStore(tmp_path / "ui_cfg.json", debounce_seconds=0.0)
    store.load()
    app = FlowCapApp(store)
    root = tk.Tk()
    root.withdraw()
    try:
        apply_stitch_theme(root)
        style = ttk.Style(root)
        layout_str = str(style.layout("Stitch.Vertical.TScrollbar")).lower()
        assert "uparrow" not in layout_str and "downarrow" not in layout_str

        # 3 kez kapat/aç -> 0 sızan pencere + tek MouseWheel bağı
        wrefs: list[weakref.ref[DashboardWindow]] = []
        for _ in range(3):
            win = DashboardWindow(
                root,
                app,
                on_closed=lambda: None,
                on_request_exit=lambda: None,
                on_tray_sync=lambda: None,
            )
            win._switch_view("rules")
            win._switch_view("settings")
            win._switch_view("live")
            win.update_idletasks()
            wrefs.append(weakref.ref(win))
            win.close_window()
            del win
        gc.collect()
        assert sum(1 for r in wrefs if r() is not None) == 0
        wheel_lines = [ln for ln in (root.bind_all("<MouseWheel>") or "").splitlines() if ln.strip()]
        assert len(wheel_lines) == 1

        # Dar 1020x620 pencerede Temp düğmesi kırpılmamalı + NaN grafik çökmemeli + Live->Settings hassasiyet eşleşmeli
        win2 = DashboardWindow(
            root,
            app,
            on_closed=lambda: None,
            on_request_exit=lambda: None,
            on_tray_sync=lambda: None,
        )
        win2.geometry("1020x620")
        win2._switch_view("settings")
        sv = win2._views["settings"]
        sv._quota_en_var.set(False)
        sv._quota_mb_var.set("invalid-text")
        sv._on_save()
        assert "Settings saved" in sv._feedback_lbl.cget("text")

        win2._switch_view("live")
        lv = win2._views["live"]
        lv._on_select_sensitivity("competitive")
        assert sv._sens_sel.get() == "competitive"

        snap = app.snapshot()
        snap["ping_shield"]["history_ms"] = [20.0, float("nan"), float("inf"), 30.0]
        snap["apps"] = [
            {
                "exe": "zen.exe",
                "display_name": "Zen Browser Very Long Application Name",
                "publisher": "Zen Team",
                "hint": "Browser",
                "recent_domains": [],
                "pids": [1234],
                "port_count": 3,
                "exe_path": None,
                "state": "auto",
                "action_label": "Auto·Open",
                "protected": False,
                "traffic_class": "normal",
                "traffic_label": "Normal",
                "pps": 0.0,
                "avg_bytes": 0.0,
                "udp_ratio": 0.0,
                "down_bps": 120_000.0,
                "up_bps": 5_000.0,
                "used_bytes": 5_000_000,
                "blocked_bytes": 0,
                "disk_write_bps": 0.0,
                "disk_session_bytes": 0,
                "timer_remaining_s": 899.0,
            }
        ]
        lv.refresh(snap)
        win2.update_idletasks()
        slot = lv._row_pool[0]
        assert slot._timer_btn.winfo_width() >= slot._timer_btn.winfo_reqwidth() - 2
        assert slot._timer_tag.winfo_width() >= slot._timer_tag.winfo_reqwidth() - 2
        win2.close_window()
    finally:
        root.destroy()


def test_ping_baseline_p15_robust_and_chart_colors_calm() -> None:
    from ui.ping_chart import _ping_severity_thresholds

    clock = _FakeClock()
    cls = TrafficClassifier(clock=clock)
    pol = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    ps = PingShield(pol, cls, clock=clock)

    # 12 adet 34-36 ms sakin Wi-Fi ölçümü + 1 adet şanslı 24 ms aykırı paket
    samples = [35.0, 34.0, 24.0, 35.0, 36.0, 34.0, 35.0, 34.0, 36.0, 35.0, 34.0, 35.0]
    snap = {}
    for v in samples:
        clock.advance(0.5)
        snap = ps.process_rtt_sample(v)

    # Tek şanslı 24 ms paket tabanı 24 ms'ye çekmemeli (>= 34 ms kalmalı!)
    assert snap["baseline_rtt_ms"] is not None
    assert snap["baseline_rtt_ms"] >= 34.0

    # Grafik renk eşikleri: normal +7 ms titreme yeşil kalır, gerçek >+28 ms lag kırmızı olur
    warn_ms, sev_ms = _ping_severity_thresholds(34.0, 7.0)
    assert 38.0 < warn_ms  # 38 ms sakin Wi-Fi yeşil kalır
    assert sev_ms >= 62.0  # gerçek lag sıçraması kırmızı olur
