"""
FlowCap — Sistem Denetimi Kritik Hata & Gerileme Testleri (tests/test_audit_fixes.py)
=====================================================================================
Faz 1 – Faz 4 arasında tespit edilip giderilen kritik ağ, çekirdek, motor, yaşam
döngüsü ve arayüz hatalarının bir daha asla geri dönmemesini doğrular.
"""

from __future__ import annotations

import socket
import struct
import sys
import tkinter as tk
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import (  # noqa: E402
    ConfigStore,
    DOMAIN_ACTION_BLOCK,
    DOMAIN_ACTION_THROTTLE,
    MODE_MOBILE_QUOTA,
    MODE_PING_SHIELD,
    STATE_AUTO,
    STATE_VIP,
)
from core.app import FlowCapApp  # noqa: E402
from core.classifier import CLASS_BULK, CLASS_REALTIME, TrafficClassifier  # noqa: E402
from core.domain_info import describe_domain, is_auto_telemetry_domain  # noqa: E402
from core.event_log import CAT_PING, EventLog  # noqa: E402
from core.monitor import ProcessInfo, SystemMonitor  # noqa: E402
from core.packet_engine import (  # noqa: E402
    DomainRuleTable,
    PacketEngine,
    build_remote_tcp_rst_packet,
)
from core.ping_shield import PingShield  # noqa: E402
from core.safety_filter import SafetyFilter  # noqa: E402
from core.sni_inspector import DomainCache, SilentUploadShield, SniInspector, parse_tls_client_hello_sni  # noqa: E402
from core.throttler import (  # noqa: E402
    ActionType,
    DIR_DOWN,
    DIR_UP,
    PolicyEngine,
    SessionCounters,
    TokenBucket,
)
from core.trigger import TriggerWatcher  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------------------------------------------------------------------
# 1. Faz 1: TokenBucket, PolicyEngine, SessionCounters & ConfigStore
# ---------------------------------------------------------------------------
def test_token_bucket_preserves_debt_on_ack_scales_rate_and_passes_lso() -> None:
    clock = FakeClock()
    bucket = TokenBucket(10_240.0, clock=clock, max_burst_s=0.5)

    # Kova doluyken 10 KB paket -> borca girsin (kapasite 5 KB, kalan ≈ -5 KB)
    wait1 = bucket.consume(10_240, max_wait_s=0.6)
    assert wait1 is not None and wait1 > 0.3
    debt_before_ack = bucket._tokens
    assert debt_before_ack < 0.0

    # Kritik Düzeltme: TCP ACK (60 B) geldiğinde negatif borç ASLA 0.0'a silinmemeli!
    bucket.consume_without_delay(60)
    assert bucket._tokens == debt_before_ack

    # Hız düşürüldüğünde mevcut borç yeni hızla orantılı daralmalı (4 sn kilitlenme yok)
    bucket.set_rate(2_048.0)
    assert bucket._tokens >= -2_048.0 * 0.5 - 1.0

    # Windows LSO/RSC: kova doluyken 32 KB birleşik segment sonsuz DROP (None) yerine en fazla max_wait_s ile geçebilmeli
    clock.advance(2.0)
    lso_wait = bucket.consume(32_768, max_wait_s=0.5)
    assert lso_wait is not None and 0.0 <= lso_wait <= 0.5


def test_policy_domain_throttle_on_vip_and_first_window_rate() -> None:
    clock = FakeClock()
    policy = PolicyEngine(default_state=STATE_AUTO, throttle_rate_kbps=10, clock=clock)
    policy.set_rule("zen.exe", STATE_VIP)

    # Normal trafikte VIP serbesttir
    assert policy.decide("zen.exe", DIR_DOWN, 1400, is_tcp=True).action == ActionType.PASS
    # Açık alan adı Limit kuralı (`force_throttle=True`) VIP uygulamada da çalışmalıdır!
    forced = policy.decide("zen.exe", DIR_DOWN, 1400, is_tcp=True, force_throttle=True)
    assert forced.action == ActionType.PASS
    # 10 KB'dan fazla çekince geciktirmeli
    for _ in range(8):
        d = policy.decide("zen.exe", DIR_DOWN, 1400, is_tcp=True, force_throttle=True)
    assert d.action in (ActionType.DELAY, ActionType.DROP)

    # IPv6 TCP kontrol paketi (100 B, <= 120 B) asla geciktirilmemeli
    policy.set_rule("app.exe", "throttle")
    ctrl = policy.decide("app.exe", DIR_UP, 100, is_tcp=True, is_tcp_control=True)
    assert ctrl.action == ActionType.PASS

    # SessionCounters ilk örneklemede 0.0 yerine gerçek hız döndürmeli
    counters = SessionCounters(clock=clock)
    clock.advance(1.0)
    counters.record_allowed("zen.exe", DIR_DOWN, 20_480)
    rates = counters.sample_rates()
    assert rates["zen.exe"]["down_bps"] == 20_480.0


def test_config_store_atomic_batch_update_and_malformed_domain_safety(tmp_path: Path) -> None:
    store = ConfigStore(tmp_path / "config.json")
    store.load()
    calls: list[int] = []
    store.subscribe(lambda _snap: calls.append(1))

    # Toplu güncelleme tek seferde tüm aboneleri yalnızca 1 kez uyarmalı
    store.update(
        {
            "throttle_rate_kbps": 20,
            "quota.enabled": True,
            "quota.limit_mb": 2048,
            "mobile_strict_mute": True,
        }
    )
    assert len(calls) == 1
    assert store.get("throttle_rate_kbps") == 20
    assert store.get("quota.limit_mb") == 2048
    assert store.get("mobile_strict_mute") is True

    # Bozuk IPv6 URL'de çökmemeli
    assert store.add_domain_rule("http://[bad-ipv6", DOMAIN_ACTION_BLOCK) is False
    store.flush()


# ---------------------------------------------------------------------------
# 2. Faz 1: SystemMonitor FLOW_DELETED, PQ-TLS 2048B SNI, Bidirectional RST & Backfill
# ---------------------------------------------------------------------------
def test_monitor_flow_priority_and_flow_deleted_cleanup() -> None:
    mon = SystemMonitor()
    # Eski port_map 1111 PID'i gösteriyor
    mon._port_map = {("tcp", 55000): ProcessInfo(1111, "old.exe", None)}
    mon._pid_meta[1111] = ProcessInfo(1111, "old.exe", None)
    mon._pid_meta[2222] = ProcessInfo(2222, "new.exe", None)

    # 0 ms FLOW olayı yeni 2222 PID'ini kaydetti -> lookup önce _flow_ports'a bakmalı!
    mon.register_flow_port("tcp", 55000, 2222)
    res1 = mon.lookup("tcp", 55000)
    assert res1 is not None and res1.pid == 2222 and res1.exe_name == "new.exe"

    # Yanlış PID ile unregister silmemeli
    mon.unregister_flow_port("tcp", 55000, 9999)
    res2 = mon.lookup("tcp", 55000)
    assert res2 is not None and res2.pid == 2222

    # Doğru PID ile FLOW_DELETED temizlemeli
    mon.unregister_flow_port("tcp", 55000, 2222)
    res3 = mon.lookup("tcp", 55000)
    assert res3 is not None and res3.pid == 1111 and res3.exe_name == "old.exe"


def _build_pq_tls_client_hello(hostname: str, padding_ext_len: int = 1200) -> bytes:
    """Post-Quantum X25519MLKEM768 key_share uzantısını taklit eden ~1350 baytlık ClientHello üretir."""
    host_b = hostname.encode("ascii")
    sni_list = b"\x00" + struct.pack("!H", len(host_b)) + host_b
    sni_body = struct.pack("!H", len(sni_list)) + sni_list
    sni_ext = struct.pack("!HH", 0x0000, len(sni_body)) + sni_body
    # SNI'dan ÖNCE 1200 baytlık key_share (0x0033) uzantısı koy (512 bayt sınırı bunu kaçırırdı!)
    ks_ext = struct.pack("!HH", 0x0033, padding_ext_len) + (b"\xAB" * padding_ext_len)
    exts = ks_ext + sni_ext

    hello_body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!H", 2)
        + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = b"\x01" + len(hello_body).to_bytes(3, "big") + hello_body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def test_pq_tls_2048b_sni_parsing_and_domain_backfill(tmp_path: Path) -> None:
    pq_hello = _build_pq_tls_client_hello("mobile.events.data.microsoft.com", padding_ext_len=1220)
    assert len(pq_hello) > 1250
    assert parse_tls_client_hello_sni(pq_hello) == "mobile.events.data.microsoft.com"

    # DomainRuleTable backfill: kural eklendiğinde önbellekteki eski IP anında eşlenmeli
    store = ConfigStore(tmp_path / "config.json")
    store.load()
    table = DomainRuleTable(config=store)
    cache = DomainCache()
    cache.record("20.50.1.99", "sub.ads.example.com")

    store.add_domain_rule("ads.example.com", DOMAIN_ACTION_BLOCK, exe="*")
    added = table.backfill_from_cache(cache.recent_entries(limit=100))
    assert added >= 1
    assert table.lookup_ip("20.50.1.99", "zen.exe") == (DOMAIN_ACTION_BLOCK, "ads.example.com")
    store.flush()


def test_telemetry_domain_narrowing_protects_dashboards_and_mixed_roots() -> None:
    # Sadece ingest/API telemetri alt alanları otomatik engellenir; web panelleri korunur!
    assert is_auto_telemetry_domain("ingest.sentry.io") is True
    assert is_auto_telemetry_domain("o123.ingest.sentry.io") is True
    assert is_auto_telemetry_domain("sentry.io") is False
    assert is_auto_telemetry_domain("mixpanel.com") is False
    assert is_auto_telemetry_domain("api.mixpanel.com") is True

    # Karma microsoft.com kökünde (güncelleme + telemetri bir arada) körlemesine Telemetry dememeli
    mixed = describe_domain("microsoft.com", ["officecdn.microsoft.com", "mobile.events.data.microsoft.com"])
    assert mixed["category"] != "Telemetry"


def test_build_remote_tcp_rst_and_upload_shield_mobile_skip() -> None:
    import pydivert

    class _FakeTcp:
        src_port = 51000
        dst_port = 443
        seq_num = 100
        ack_num = 200
        syn = False
        ack = True
        rst = False
        fin = False
        payload = b"hello"

    class _FakePkt:
        is_outbound = True
        is_loopback = False
        ipv4 = object()
        ipv6 = None
        src_addr = "192.168.1.10"
        dst_addr = "1.2.3.4"
        src_port = 51000
        dst_port = 443
        tcp = _FakeTcp()
        interface = (1, 0)

    rem = build_remote_tcp_rst_packet(_FakePkt())
    assert rem is not None
    assert rem.direction == pydivert.Direction.OUTBOUND
    assert rem.src_addr == "192.168.1.10"
    assert rem.dst_addr == "1.2.3.4"
    assert rem.src_port == 51000
    assert rem.dst_port == 443
    assert rem.tcp is not None and rem.tcp.rst is True and rem.tcp.ack is True

    # SilentUploadShield Mobile Cap modunda upload freni açmamalı
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock)
    pol = PolicyEngine(classifier=cls, protection_mode=MODE_MOBILE_QUOTA, clock=clock)
    shield = SilentUploadShield(pol, cls, DomainCache(), clock=clock, threshold_kbps=100.0)
    for _ in range(10):
        shield.record_upload("onedrive.exe", "10.0.0.1", 400_000)
        shield.evaluate_window()
        clock.advance(1.0)
    assert pol.has_upload_brake("onedrive.exe") is False


# ---------------------------------------------------------------------------
# 3. Faz 2: Classifier, PingShield Consensus & Safe Ceiling, EventLog, App & Trigger
# ---------------------------------------------------------------------------
def test_classifier_utp_not_realtime_and_slice_boundary_accuracy() -> None:
    clock = FakeClock(start=100.0)
    cls = TrafficClassifier(clock=clock, window_s=2.0)

    # BitTorrent uTP (yüksek bant genişliği + 1200 B paketler) ASLA Real-Time (Auto-VIP) olmamalı!
    for _ in range(8):
        clock.advance(0.25)
        for _ in range(250):
            cls.record("qbittorrent.exe", DIR_DOWN, 1200, is_udp=True)
            cls.record("qbittorrent.exe", DIR_UP, 1100, is_udp=True)
    cls.evaluate_window()
    assert cls.get_class("qbittorrent.exe") != CLASS_REALTIME

    # Dilim sınırında (yeni boş s0 dilimi açıldığı anda) %25 hız düşüşü olmamalı
    clock2 = FakeClock(start=200.0)
    cls2 = TrafficClassifier(clock=clock2, window_s=2.0)
    for _ in range(4):
        for _ in range(400):
            cls2.record("steam.exe", DIR_DOWN, 1400, is_udp=False)
        clock2.advance(0.25)
    cls2.evaluate_window()
    assert cls2.get_class("steam.exe") == CLASS_BULK
    # clock2.now tam yeni boş dilimin başında (201.00): s0 == 0 ama s1..s4 = 2_240_000 B!
    down_bps, _ = cls2.bulk_throughput_last_second()
    assert down_bps == 2_240_000.0


def test_ping_shield_heterogeneous_reflector_consensus_and_fast_recovery() -> None:
    clock = FakeClock(start=100.0)
    cls = TrafficClassifier(clock=clock, window_s=2.0)
    pol = PolicyEngine(classifier=cls, protection_mode=MODE_PING_SHIELD, clock=clock)
    shield = PingShield(pol, cls, EventLog(clock=clock), clock=clock)

    # Heterojen sunucular: 1.1.1.1 = 10ms, 8.8.8.8 = 35ms, 9.9.9.9 = 40ms
    # 1.1.1.1 anlık 150ms'ye zıplasa bile 8.8.8.8 (excess=0ms) sayesinde sahte bufferbloat olmamalı!
    for _ in range(4):
        shield.process_rtt_sample(10.0, reflector="1.1.1.1")
        shield.process_rtt_sample(35.0, reflector="8.8.8.8")
        shield.process_rtt_sample(40.0, reflector="9.9.9.9")
        clock.advance(0.3)

    # 1.1.1.1 tek başına 150ms zıplıyor; 8.8.8.8 35ms (excess 0) -> konsensüs 10ms kalmalı!
    snap_spike = shield.process_rtt_sample(150.0, reflector="1.1.1.1")
    assert snap_spike["latest_rtt_ms"] is not None and snap_spike["latest_rtt_ms"] <= 11.0

    # 2/3 yansıtıcı (1.1.1.1 ve 8.8.8.8) birlikte +40ms sıçrarsa 9.9.9.9 bayat 0ms olsa bile medyan yakalamalı!
    snap_real = shield.process_rtt_sample(75.0, reflector="8.8.8.8")
    assert snap_real["latest_rtt_ms"] is not None and snap_real["latest_rtt_ms"] >= 45.0

    # Zaman aşımına uğrayan (None) sunucu haritadan çıkarılmalı
    shield.process_rtt_sample(None, reflector="1.1.1.1")
    assert "1.1.1.1" not in shield._reflector_rtts


def test_event_log_clear_clears_dedup_and_app_background_health_quota(tmp_path: Path) -> None:
    clock = FakeClock()
    ev_log = EventLog(clock=clock)
    assert ev_log.add(CAT_PING, "First", dedup_key="k1", cooldown_s=60.0) is not None
    assert ev_log.add(CAT_PING, "Suppressed", dedup_key="k1", cooldown_s=60.0) is None
    ev_log.clear(category=CAT_PING)
    assert ev_log.add(CAT_PING, "Allowed after clear", dedup_key="k1", cooldown_s=60.0) is not None

    # FlowCapApp: UI snapshot() çağrılmasa bile _health_tick() kota uyarısı üretmeli!
    alerts: list[tuple[str, str]] = []
    store = ConfigStore(tmp_path / "config.json")
    store.load()
    store.update({"quota.enabled": True, "quota.limit_mb": 1})
    app = FlowCapApp(store, on_critical_alert=lambda k, m: alerts.append((k, m)))
    app.counters.record_allowed("zen.exe", DIR_DOWN, 900 * 1024)  # ~88% > 80%
    app._health_tick()
    assert any(k == "quota" and "80%" in m for k, m in alerts)

    # Reset sonrası kota eşikleri yeniden tetiklenebilir olmalı
    app.reset_session_counters()
    alerts.clear()
    app.counters.record_allowed("zen.exe", DIR_DOWN, 900 * 1024)
    app._health_tick()
    assert any(k == "quota" and "80%" in m for k, m in alerts)

    # shutdown() sonrası wake() sessizce yoksayılmalı (WinDivert tekrar açılmaz!)
    app._started = False
    app._sleeping = True
    app.wake(reason="late trigger")
    assert app.engine.is_open is False
    store.flush()


def test_trigger_watcher_configure_refreshes_baseline_no_false_wake() -> None:
    fired: list[str] = []
    running = {"steam.exe", "zen.exe"}
    watcher = TriggerWatcher(
        on_trigger=fired.append,
        target_exes=[],
        adapter_provider=lambda: set(),
        ssid_provider=lambda: None,
        exe_provider=lambda: set(running),
    )
    # İlk uyku tabanı kuruldu (target_exes boştu)
    assert watcher.check_once() is None
    # Uyku sırasında zaten açık olan steam.exe hedef listesine eklendi
    watcher.configure([], [], ["steam.exe"])
    # Yeni taban kurulmalı -> halihazırda çalışan steam.exe yanlış uyandırmamalı!
    assert watcher.check_once() is None
    assert fired == []
    # Yeni açılan valorant.exe değil, steam kapanıp tekrar açılırsa veya yeni hedef açılırsa uyanmalı
    watcher.configure([], [], ["steam.exe", "valorant.exe"])
    assert watcher.check_once() is None
    running.add("valorant.exe")
    assert watcher.check_once() is not None
    assert len(fired) == 1


# ---------------------------------------------------------------------------
# 4. Faz 3 & 4: RulesView Global Koruma, PlaceholderEntry & SettingsView
# ---------------------------------------------------------------------------
def test_ui_rules_global_protection_placeholder_and_settings_dirty_save(tmp_path: Path) -> None:
    from ui.theme import PlaceholderEntry, apply_stitch_theme
    from ui.view_rules import RulesView
    from ui.view_settings import SettingsView

    store = ConfigStore(tmp_path / "config.json")
    store.load()
    app = FlowCapApp(store)

    root = tk.Tk()
    root.withdraw()
    try:
        apply_stitch_theme(root)

        # 1. RulesView: This App modunda Global (*) kuralı üzerine tıklandığında Global kural SİLİNMEMELİ!
        app.add_domain_rule("example.com", DOMAIN_ACTION_BLOCK, exe="*")
        app.sni_inspector.cache.record("20.50.2.10", "ads.example.com")
        app.sni_inspector.record_upload("zen.exe", "20.50.2.10", 2048)

        rv = RulesView(root, app, on_rules_changed=lambda: None)
        assert rv._scope_mode == "app"
        rv.refresh()
        assert len(rv._disc_pool) >= 1
        slot = rv._disc_pool[0]
        assert slot._rule_is_exact is False  # Global (*) kuralından miras alındı!

        # This App modunda Blocked'a basmak Global (*) kuralı silmek yerine zen.exe kuralı ekler
        slot._click_block()
        rules_after = app.get_domain_rules()
        assert any(r["domain"] == "example.com" and r["exe"] == "*" for r in rules_after)
        assert any(r["domain"] == "example.com" and r["exe"] == "zen.exe" for r in rules_after)

        # 2. PlaceholderEntry: odak altındayken set_value("") yer tutucu metni içine yazmamalı
        pe = PlaceholderEntry(root, placeholder="Type here...")
        pe.pack()
        pe.set_value("hello")
        assert pe.value() == "hello"
        pe._on_focus_in()
        pe.set_value("")
        assert pe.value() == ""

        # 3. SettingsView: dirty takibi + atomik kayıt + target_exes '.exe' tamamlama
        sv = SettingsView(root, app, on_settings_saved=lambda: None)
        sv._exe_entry.set_value("valorant, zoom.exe")
        sv._mark_dirty()
        assert sv._dirty is True
        # Sekme değişiminde reload_if_clean kaydedilmemiş değişikliği silmemeli!
        sv.reload_if_clean()
        assert sv._exe_entry.value() == "valorant, zoom.exe"

        sv._quota_mb_var.set("2048")
        sv._on_save()
        assert sv._dirty is False
        assert store.get("quota.limit_mb") == 2048
        assert store.get("trigger.target_exes") == ["valorant.exe", "zoom.exe"]
    finally:
        store.flush()
        root.destroy()


def test_app_icon_and_admin_shortcut_creation(tmp_path: Path) -> None:
    """Çoklu çözünürlüklü `.ico` üretimini ve `RunAsUser` bayraklı `.lnk` kısayolunu doğrular."""
    from core.winsys import create_windows_shortcut
    from ui.theme import ensure_flowcap_ico

    ico = ensure_flowcap_ico(tmp_path / "flowcap.ico")
    assert ico is not None and ico.exists() and ico.stat().st_size > 1024

    lnk = tmp_path / "FlowCap.lnk"
    ok, msg = create_windows_shortcut(
        lnk,
        _FLOWCAP_DIR / "main.py",
        icon_path=ico,
        run_as_admin=True,
    )
    assert ok is True, msg
    raw = lnk.read_bytes()
    assert len(raw) > 0x4C
    assert bool(raw[0x15] & 0x20) is True  # MS-SHLLINK SLDF_RUNAS_USER (Run as Administrator)


def test_ping_shield_smoothing_mobile_cap_delay_and_stop_dedup(caplog) -> None:
    """48 KB ortak Yığın pacing, 0.80 tavan yumuşatma, 0.70s Mobile Cap kuyruğu ve sessiz stop()."""
    import logging

    now = [100.0]
    clock = lambda: now[0]
    cls = TrafficClassifier(clock=clock)
    policy = PolicyEngine(
        classifier=cls,
        default_state=STATE_AUTO,
        protection_mode=MODE_PING_SHIELD,
        throttle_rate_kbps=10,
        clock=clock,
    )

    # 1. Ortak Yığın kovası maks. 128 KB (131_072 B) burst tavanı (pürüzsüz pacing)
    policy.set_bulk_limits(6_000_000.0, None)
    assert policy._bulk_bucket_down is not None
    assert policy._bulk_bucket_down._capacity == 131_072.0

    # 2. PingShield varsayılan tavan yumuşatma oranı 0.85 ve durmuşken tekrarlı stop() log atmaz
    shield = PingShield(policy, cls, clock=clock)
    assert shield._ceiling_near_ratio == 0.85
    with caplog.at_level(logging.INFO, logger="flowcap.ping_shield"):
        caplog.clear()
        shield.stop()
        shield.stop()
    assert not any("PingShield durduruldu." in rec.message for rec in caplog.records)

    # 3. Mobile Cap'te 0.70 sn üzeri kuyruk hemen DROP dönerek TCP'yi hızlı yavaşlatır
    policy.set_protection_mode(MODE_MOBILE_QUOTA)
    # 10 KB/s kovasını boşalt + 0.8 sn borca sok -> sonraki paket 0.70s üstü olduğu için DROP almalı
    d1 = policy.decide("bg.exe", DIR_DOWN, 10_240, normalized=True)
    assert d1.action == ActionType.PASS
    d2 = policy.decide("bg.exe", DIR_DOWN, 8_000, normalized=True)  # 0.78s > 0.70s -> DROP!
    assert d2.action == ActionType.DROP


def test_fast_track_burst_promotion_and_ping_saves_counter() -> None:
    """
    500 ms hızlı Yığın terfisi (`fast_track_burst_exes`) ve PingShield `brake_count`
    sayacı doğrulaması:
    - Ani >1.2 MB/s büyük paketli indirme 2 sn penceresini beklemeden `CLASS_BULK` olur.
    - Aktif `CLASS_REALTIME` (oyun/toplantı) ASLA düşürülmez.
    - Küçük paketli trafik (DNS/VoIP) yanlış terfi almaz.
    - PingShield fren uygulayınca `brake_count` artar ve `reset_counters()` ile sıfırlanır.
    """
    from core.classifier import CLASS_BULK, CLASS_NORMAL, CLASS_REALTIME

    clock = FakeClock(start=100.0)
    cls = TrafficClassifier(clock=clock)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    shield = PingShield(policy, cls, clock=clock)

    # Önce oyun sürecini CLASS_REALTIME olarak onayla (2 pencere)
    for _ in range(2):
        clock.advance(2.0)
        for _ in range(80):
            cls.record("valorant.exe", DIR_DOWN, 120, is_udp=True)
            cls.record("valorant.exe", DIR_UP, 90, is_udp=True)
        cls.evaluate_window()
    assert cls.get_class("valorant.exe") == CLASS_REALTIME

    # Küçük paketli ama yüksek hızlı trafik -> fast_track terfisi ALMAMALI
    clock.advance(0.25)
    for _ in range(2000):
        cls.record("tiny.exe", DIR_DOWN, 400, is_udp=False)
    # Ani >1.2 MB/s büyük MTU (1450B) indirme -> 500 ms içinde evaluate_window() olmadan terfi etmeli!
    for _ in range(500):
        cls.record("steam.exe", DIR_DOWN, 1450, is_udp=False)
    # Oyun sürecinde ani büyük harita paketi gelse bile CLASS_REALTIME korunmalı
    for _ in range(500):
        cls.record("valorant.exe", DIR_DOWN, 1450, is_udp=False)

    assert cls.get_class("steam.exe") == CLASS_NORMAL
    promoted = cls.fast_track_burst_exes()
    assert "steam.exe" in promoted
    assert "tiny.exe" not in promoted
    assert "valorant.exe" not in promoted
    assert cls.get_class("steam.exe") == CLASS_BULK
    assert cls.get_class("valorant.exe") == CLASS_REALTIME

    # PingShield taban RTT oturt + ani sıçrama gönder -> brake_count >= 1
    for _ in range(4):
        clock.advance(0.4)
        shield.process_rtt_sample(20.0)
    assert shield.estimated_rtt_ms == 20.0
    assert shield.brake_count == 0

    # steam.exe hâlâ 1 sn halka tamponunda yüksek hızda -> 2 sıçrama örneğiyle fren tetiklenir
    for _ in range(2):
        clock.advance(0.4)
        for _ in range(300):
            cls.record("steam.exe", DIR_DOWN, 1450, is_udp=False)
        shield.process_rtt_sample(70.0)

    assert shield.brake_count >= 1
    assert shield.snapshot()["brake_count"] == shield.brake_count
    shield.reset_counters()
    assert shield.brake_count == 0


def test_live_telemetry_clarity_event_clear_and_dark_titlebar(tmp_path: Path) -> None:
    """
    Sadeleştirilmiş `Live Telemetry` (4 kutu + Saved Rules), `EventLogCard` Clear
    düğmesi ve Windows yerel koyu başlık çubuğu (`apply_dark_titlebar`) doğrulaması.
    """
    from ui.theme import apply_dark_titlebar, apply_stitch_theme
    from ui.view_live import LiveView

    store = ConfigStore(tmp_path / "config.json")
    store.load()
    app = FlowCapApp(store)
    app.event_log.add(CAT_PING, "Mode switched to Ping Shield — manual")

    root = tk.Tk()
    root.withdraw()
    try:
        apply_stitch_theme(root)
        # Windows'ta gerçek DwmSetWindowAttribute çağrısı hatasız True dönmeli
        res = apply_dark_titlebar(root)
        assert isinstance(res, bool)
        if sys.platform == "win32":
            assert res is True

        lv = LiveView(root, app, on_action_applied=lambda: None)
        snap = app.snapshot()
        snap["ping_saves_count"] = 4
        snap["telemetry_blocked_count"] = 3
        snap["rst_sent_count"] = 12
        lv.refresh(snap)

        assert lv._tile_caps.cget("text") == "4 ping saves"
        assert lv._tile_sni.cget("text") == "3"
        assert "domains seen" in lv._tile_sni_sub.cget("text")
        assert lv._tile_blocked_sub.cget("text") == "12 connections cut"

        # Event Log Clear düğmesi aktif sekmedeki olayları anında temizlemeli
        assert len(app.event_log.recent(CAT_PING)) == 1
        lv._event_log_card._on_clear_tab()
        assert len(app.event_log.recent(CAT_PING)) == 0
    finally:
        store.flush()
        root.destroy()


def test_ping_shield_sensitivity_presets_vector_icons_and_chart(tmp_path: Path) -> None:
    """
    Ping Shield hassasiyet profilleri (`Balanced / Strict / Competitive`), sol
    menü vektör ikonları (`draw_nav_icon`) ve PingChartCard canlı hız + Trigger
    etiketi doğrulaması.
    """
    from config import SENSITIVITY_BALANCED, SENSITIVITY_COMPETITIVE, SENSITIVITY_STRICT, STATE_MUTE
    from ui.theme import apply_stitch_theme, draw_nav_icon
    from ui.view_live import LiveView
    from ui.view_settings import SettingsView

    store = ConfigStore(tmp_path / "config.json")
    store.load()
    app = FlowCapApp(store)

    # Varsayılan hassasiyet Strict (+10 ms / x0.80) olmalı
    ps_snap = app.ping_shield.snapshot()
    assert ps_snap["sensitivity"] == SENSITIVITY_STRICT
    assert ps_snap["threshold_ms"] == 10.0
    assert app.ping_shield._mild_factor == 0.80

    root = tk.Tk()
    root.withdraw()
    try:
        apply_stitch_theme(root)

        # 1. Vektör ikon çizici tüm 4 ikon tipinde öğe üretmeli
        cv = tk.Canvas(root, width=20, height=20)
        for kind in ("live", "rules", "settings", "exit"):
            draw_nav_icon(cv, kind, "#10B981", size=20)
            assert len(cv.find_all()) >= 1

        # 2. SettingsView hassasiyet değişimini kaydedip PingShield'a canlı aktarmalı
        sv = SettingsView(root, app, on_settings_saved=lambda: None)
        assert sv._sens_sel.get() == SENSITIVITY_STRICT
        sv._sens_sel.set(SENSITIVITY_COMPETITIVE, notify=True)
        sv._on_save()
        assert store.get("ping_shield.sensitivity") == SENSITIVITY_COMPETITIVE
        assert app.ping_shield.snapshot()["threshold_ms"] == 7.0
        assert app.ping_shield._mild_factor == 0.75

        sv._sens_sel.set(SENSITIVITY_BALANCED, notify=True)
        sv._on_save()
        assert app.ping_shield.snapshot()["threshold_ms"] == 15.0
        assert app.ping_shield._mild_factor == 0.85

        # 3. PingChartCard hassasiyet hapını, canlı toplam hızı ve tıklanabilir hassasiyet değişimini desteklemeli
        lv = LiveView(root, app, on_action_applied=lambda: None)
        snap = app.snapshot()
        snap["total_down_bps"] = 6_250_000.0  # 50.0 Mbps
        snap["total_up_bps"] = 50_000.0
        lv.refresh(snap)
        assert lv._ping_chart._target_pill.cget("text") == "Balanced · +15 ms ▾"
        assert "50.0 Mbps" in lv._ping_chart._speed_lbl.cget("text")
        assert lv._ping_chart._bulk_pill.cget("text") == "Line Calm · Full Speed"

        # Ana ekrandan tek tıkla Competitive profiline geçiş
        lv._on_select_sensitivity(SENSITIVITY_COMPETITIVE)
        assert app.ping_shield.snapshot()["sensitivity"] == SENSITIVITY_COMPETITIVE
        assert app.ping_shield.snapshot()["threshold_ms"] == 7.0

        # 4. Hızlı filtreler (All / Active / Rules) satırları doğru süzmeli
        app.set_app_state("steam.exe", STATE_MUTE)
        snap_f = app.snapshot()
        snap_f["apps"] = [
            {
                "exe": "zen.exe", "display_name": "Zen", "publisher": "", "hint": "",
                "recent_domains": [], "pids": [1], "port_count": 2, "exe_path": None,
                "state": STATE_AUTO, "action_label": "Auto·Open", "protected": False,
                "traffic_class": "normal", "traffic_label": "Normal", "pps": 0.0,
                "avg_bytes": 0.0, "udp_ratio": 0.0, "down_bps": 120_000.0, "up_bps": 1_000.0,
                "used_bytes": 500_000, "blocked_bytes": 0, "disk_write_bps": 0.0,
                "disk_session_bytes": 0, "timer_remaining_s": None,
            },
            {
                "exe": "steam.exe", "display_name": "Steam", "publisher": "", "hint": "",
                "recent_domains": [], "pids": [2], "port_count": 0, "exe_path": None,
                "state": STATE_MUTE, "action_label": "Mute", "protected": False,
                "traffic_class": "normal", "traffic_label": "Normal", "pps": 0.0,
                "avg_bytes": 0.0, "udp_ratio": 0.0, "down_bps": 0.0, "up_bps": 0.0,
                "used_bytes": 0, "blocked_bytes": 0, "disk_write_bps": 0.0,
                "disk_session_bytes": 0, "timer_remaining_s": None,
            },
        ]
        lv.refresh(snap_f)
        assert set(lv._displayed_order) == {"zen.exe", "steam.exe"}
        lv._set_app_filter("active")
        assert lv._displayed_order == ["zen.exe"]
        lv._set_app_filter("rules")
        assert lv._displayed_order == ["steam.exe"]
    finally:
        store.flush()
        root.destroy()



