"""
FlowCap — Faz C Oransal Sweet-Spot Ping Kalkanı & Bağlantı Modu Testleri
=========================================================================
Sahte saat (`FakeClock`) ve sahte ağ/RTT sağlayıcılarıyla tüm 4 teknik şartı
ve tespit edilen kenar durumlarını deterministik olarak doğrular:
1. Fren bekleme süresi (Cooldown >= 1.2 sn) — çarpan yığılması engeli,
2. Sınırsızdan ilk frene geçiş — son 1 sn gerçek Yığın hızı × oransal çarpan,
3. `safe_ceiling` %90 üstü yumuşatma (5 sn / +%2), 15 dk boşta sıfırlama ve
   ağ arayüzü değişiminde hem tavan hem taban RTT sıfırlaması,
4. Ortak Yığın Kovası (Shared Bulk Bucket) + Manuel VIP muafiyeti,
5. ICMP 3 hata -> TCP:443 otomatik yedeği + Nedensel Suçlu Tespiti günlüğü,
6. `ConnectionModeDetector` (USB RNDIS, kayıtlı SSID, Android/iPhone ağ geçidi).
"""

from __future__ import annotations

import sys
from pathlib import Path

_FLOWCAP_DIR = Path(__file__).resolve().parent.parent
if str(_FLOWCAP_DIR) not in sys.path:
    sys.path.insert(0, str(_FLOWCAP_DIR))

from config import MODE_MOBILE_QUOTA, MODE_PING_SHIELD, STATE_AUTO, STATE_VIP  # noqa: E402
from core.classifier import CLASS_BULK, TrafficClassifier  # noqa: E402
from core.event_log import CAT_PING, EventLog  # noqa: E402
from core.ping_shield import PingShield  # noqa: E402
from core.throttler import ActionType, DIR_DOWN, DIR_UP, PolicyEngine  # noqa: E402
from core.trigger import ConnectionModeDetector  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _feed_1s_bulk(cls: TrafficClassifier, clock: FakeClock, exe: str, total_bps: float, direction: str = DIR_DOWN) -> None:
    """Son 1.0 saniyeye (4 x 250 ms) dağıtılmış büyük paketli Yığın trafiği besler."""
    per_slice = int(total_bps / 4.0)
    pkt_size = 1400
    pkts_per_slice = max(1, per_slice // pkt_size)
    for _ in range(4):
        clock.advance(0.25)
        for _ in range(pkts_per_slice):
            cls.record(exe, direction, pkt_size, is_udp=False)


def test_unlimited_first_brake_proportional_and_cooldown() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    ev_log = EventLog(clock=clock)
    shield = PingShield(policy, cls, ev_log, clock=clock)

    # 1. Taban pingi öğret (20 ms x 4 ölçüm)
    for _ in range(4):
        shield.process_rtt_sample(20.0)
        clock.advance(0.3)

    # 2. steam.exe 50 Mbps (~6.25 MB/s) indirme yapıyor -> Yığın etiketlensin
    target_bps = 6_250_000.0
    _feed_1s_bulk(cls, clock, "steam.exe", target_bps)
    cls.evaluate_window()
    assert cls.get_class("steam.exe") == CLASS_BULK

    # Son 1 sn halka tamponu taze 6.25 MB/s doluyken hafif ping artışı (+20 ms -> 40 ms)
    _feed_1s_bulk(cls, clock, "steam.exe", target_bps)
    shield.process_rtt_sample(40.0)
    shield.process_rtt_sample(40.0)
    snap = shield.process_rtt_sample(40.0)

    # Şart #2: 6.25 MB/s * 0.85 ≈ 5.31 MB/s (yarıya 3.1 MB/s'ye düşmemeli!)
    lim1 = snap["bulk_limit_down_bps"]
    assert lim1 is not None
    assert 5_000_000.0 <= lim1 <= 5_550_000.0
    # Yükleme yönünde Yığın trafik yok -> yükleme sınırsız kalmalı!
    assert snap["bulk_limit_up_bps"] is None

    # Şart #1 (Cooldown >= 1.2 sn): 0.3s, 0.6s, 0.9s sonra indirme sürerken ve
    # ping hâlâ yüksekken bile limit düşmemeli!
    for _ in range(3):
        clock.advance(0.3)
        for _ in range(1000):
            cls.record("steam.exe", DIR_DOWN, 1400, is_udp=False)
        snap_cd = shield.process_rtt_sample(45.0)
        assert snap_cd["bulk_limit_down_bps"] == lim1

    # 1.2 sn dolduktan sonra (+45 ms = orta tıkanıklık -> x 0.75) ikinci fren uygulanmalı!
    # Yeni gerçek dünya kuralı: base = min(limit, ölçülen_hız), böylece frenlenen limit
    # asla ölçülen hızın üstünde kalmaz (1000 x 1400 = 1.4 MB/s -> x 0.75 = 1.05 MB/s).
    clock.advance(0.4)  # toplam 1.3 sn geçti (> 1.2 sn cooldown)
    for _ in range(1000):
        cls.record("steam.exe", DIR_DOWN, 1400, is_udp=False)
    shield.process_rtt_sample(65.0)
    # Son 3 ölçümün medyanı 65 ms olunca (+45 ms -> x 0.75) ikinci fren!
    clock.advance(1.3)
    for _ in range(1000):
        cls.record("steam.exe", DIR_DOWN, 1400, is_udp=False)
    snap2 = shield.process_rtt_sample(65.0)
    assert snap2["bulk_limit_down_bps"] is not None
    assert snap2["bulk_limit_down_bps"] < lim1
    assert abs(snap2["bulk_limit_down_bps"] - (1_400_000.0 * 0.75)) < 1.0


def test_safe_ceiling_smoothing_idle_release_and_network_reset() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    shield = PingShield(policy, cls, clock=clock)

    for _ in range(4):
        shield.process_rtt_sample(20.0)
        clock.advance(0.3)

    # 4 MB/s indirme ile ilk fren -> safe_ceiling ≈ 3.4 MB/s
    _feed_1s_bulk(cls, clock, "steam.exe", 4_000_000.0)
    cls.evaluate_window()
    _feed_1s_bulk(cls, clock, "steam.exe", 4_000_000.0)
    shield.process_rtt_sample(40.0)
    shield.process_rtt_sample(40.0)
    snap = shield.process_rtt_sample(40.0)
    lim_start = snap["bulk_limit_down_bps"]
    assert lim_start is not None
    assert snap["safe_ceiling_down_bps"] == lim_start

    # Şart #3 (Yumuşatma): limit == %100 safe_ceiling (>= %90) olduğu için
    # 2.5 sn sakin pingde ARTMA YAPMAMALI, 5.0 sn sakin pingde +%2 artmalı!
    for _ in range(3):
        shield.process_rtt_sample(21.0)
        clock.advance(0.1)

    # 3 saniye boyunca limite dayalı sakin trafik -> henüz 5 sn dolmadı -> artmamalı
    for _ in range(3):
        _feed_1s_bulk(cls, clock, "steam.exe", lim_start * 0.95)
        clock.advance(0.25)
        snap_mid = shield.process_rtt_sample(21.0)
    assert snap_mid["bulk_limit_down_bps"] == lim_start

    # 3 saniye daha (toplam > 5 sn sakin) -> +%2 yumuşak artış olmalı!
    for _ in range(3):
        _feed_1s_bulk(cls, clock, "steam.exe", lim_start * 0.95)
        clock.advance(0.25)
        snap_after = shield.process_rtt_sample(21.0)
    assert snap_after["bulk_limit_down_bps"] is not None
    assert snap_after["bulk_limit_down_bps"] > lim_start
    assert snap_after["bulk_limit_down_bps"] < lim_start * 1.05  # +%5 değil ~+%2!

    # 12 sn boyunca Yığın trafik yok -> aktif limit kalkar (None), safe_ceiling korunur
    clock.advance(12.0)
    snap_idle = shield.process_rtt_sample(21.0)
    assert snap_idle["bulk_limit_down_bps"] is None
    assert snap_idle["safe_ceiling_down_bps"] is not None

    # Şart #3: 15 dk (900 sn) boyunca Yığın trafik yok -> safe_ceiling sıfırlanır!
    clock.advance(905.0)
    snap_15m = shield.process_rtt_sample(21.0)
    assert snap_15m["safe_ceiling_down_bps"] is None

    # Ağ değişimi sıfırlaması: yeni ağa geçince taban RTT geçmişi ve tavan sıfırlanır
    shield.reset_for_network_change("yeni Wi-Fi")
    snap_reset = shield.snapshot()
    assert snap_reset["baseline_rtt_ms"] is None
    assert snap_reset["safe_ceiling_down_bps"] is None


def test_shared_bulk_bucket_and_manual_vip_exemption() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    shield = PingShield(policy, cls, clock=clock)

    # zen.exe manuel VIP, steam.exe ve epic.exe AUTO + Yığın
    policy.set_rule("zen.exe", STATE_VIP)
    for exe in ("zen.exe", "steam.exe", "epic.exe"):
        _feed_1s_bulk(cls, clock, exe, 2_000_000.0)
    cls.evaluate_window()

    # Şart #4: Ortak Yığın Kovası 100 KB/s (50 ms burst ≈ 6 KB) koyulduğunda
    # steam.exe ve epic.exe AYNI kovayı tüketir; zen.exe (VIP) hiç etkilenmez!
    policy.set_bulk_limits(100 * 1024, None)
    # steam.exe ortak kovanın 6 KB burst'ünü tüketir
    for _ in range(5):
        policy.decide("steam.exe", DIR_DOWN, 1400)
    # epic.exe'nin ilk paketi bile aynı ortak kovadan dolayı DELAY almalı!
    dec_epic = policy.decide("epic.exe", DIR_DOWN, 1400)
    assert dec_epic.action in (ActionType.DELAY, ActionType.DROP)
    # Manuel VIP zen.exe her zaman PASS!
    for _ in range(20):
        assert policy.decide("zen.exe", DIR_DOWN, 1400).action == ActionType.PASS

    # Yalnızca manuel VIP trafik varken (AUTO Yığın = 0) ping sıçrasa bile sahte fren yapılmamalı
    policy.set_bulk_limits(None, None)
    policy.set_rule("steam.exe", STATE_VIP)
    policy.set_rule("epic.exe", STATE_VIP)
    for _ in range(4):
        shield.process_rtt_sample(20.0)
        clock.advance(0.3)
    _feed_1s_bulk(cls, clock, "zen.exe", 5_000_000.0)
    for _ in range(3):
        snap = shield.process_rtt_sample(80.0)
    assert snap["bulk_limit_down_bps"] is None


def test_icmp_to_tcp_fallback_and_causal_attribution_log() -> None:
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    ev_log = EventLog(clock=clock)

    # ICMP ve UDP:53 her zaman None döner (katı güvenlik duvarı), TCP 443 22 ms döner
    shield = PingShield(
        policy,
        cls,
        ev_log,
        clock=clock,
        icmp_probe=lambda host, timeout: None,
        udp_probe=lambda host, port, timeout: None,
        tcp_probe=lambda host, port, timeout: 22.0,
    )

    assert shield._probe_once() is None  # 1. ICMP hata
    assert shield._probe_once() is None  # 2. ICMP hata
    val = shield._probe_once()           # 3. ICMP hata -> otomatik TCP:443 yedeği!
    assert val == 22.0
    assert shield.snapshot()["probe_method"] == "tcp"

    # Suçlu tespiti günlük kaydı (2 sn sonra stabilize ping ile yazılmalı)
    for _ in range(4):
        shield.process_rtt_sample(22.0)
        clock.advance(0.3)

    _feed_1s_bulk(cls, clock, "steam.exe", 3_000_000.0)
    cls.evaluate_window()
    _feed_1s_bulk(cls, clock, "steam.exe", 3_000_000.0)
    shield.process_rtt_sample(50.0)
    shield.process_rtt_sample(50.0)
    shield.process_rtt_sample(50.0)

    # 2.1 sn sonra ping 26 ms'ye düştü -> EventLog(CAT_PING) içine suçlu yazılmalı!
    clock.advance(2.1)
    shield.process_rtt_sample(26.0)
    shield.process_rtt_sample(26.0)
    shield.process_rtt_sample(26.0)

    events = ev_log.recent(CAT_PING)
    # 1. En yeni olay: nedensel suçlu frenleme kaydı; 2. önceki olay: Baseline kalibrasyonu
    assert len(events) == 2
    assert events[0].exe == "steam.exe"
    assert "steam.exe" in events[0].message
    assert "26 ms" in events[0].message
    assert "Baseline RTT calibrated" in events[1].message


def test_connection_mode_detector_switches_on_hotspot_and_notifies_network_change() -> None:
    state = {"ip": "192.168.1.25", "adapter": "Wi-Fi", "gw": "192.168.1.1", "ssid": "EvWiFi"}
    modes: list[str] = []
    net_changes: list[dict] = []

    det = ConnectionModeDetector(
        on_mode_detected=lambda m, r: modes.append(m),
        on_network_changed=lambda info: net_changes.append(info),
        hotspot_ssids=["MyHotspot"],
        gateway_heuristic=True,
        local_ip_provider=lambda: state["ip"],
        adapter_resolver=lambda ip: state["adapter"],
        gateway_provider=lambda: state["gw"],
        ssid_provider=lambda: state["ssid"],
    )

    # 1. Ev Wi-Fi -> Dinamik Ping Kalkanı
    info1 = det.check_once(force_ssid=True)
    assert info1["detected_mode"] == MODE_PING_SHIELD
    assert len(net_changes) == 0

    # 2. Android Hotspot (kayıtlı olmayan SSID ama Android ağ geçidi 192.168.43.1) -> Mobil Kota!
    state.update({"ip": "192.168.43.88", "gw": "192.168.43.1", "ssid": "RedmiNote"})
    info2 = det.check_once()
    assert info2["detected_mode"] == MODE_MOBILE_QUOTA
    assert len(net_changes) == 1

    # 3. Normal Wi-Fi'a dönüş -> Ping Kalkanı + ağ değişimi bildirimi
    state.update({"ip": "10.0.0.5", "gw": "10.0.0.1", "ssid": "OfisWiFi"})
    info3 = det.check_once()
    assert info3["detected_mode"] == MODE_PING_SHIELD
    assert len(net_changes) == 2

    # 4. USB Tethering (RNDIS adaptör) -> Mobil Kota!
    state.update({"ip": "192.168.42.50", "adapter": "Remote NDIS USB", "gw": "192.168.42.129", "ssid": None})
    info4 = det.check_once()
    assert info4["detected_mode"] == MODE_MOBILE_QUOTA


def test_ping_shield_foreground_video_exempt_unless_game_or_call_active() -> None:
    """
    Ön Plan Önceliği Testi:
    1. Oyun/toplantı yokken ön planda YouTube izlenen `zen.exe` ASLA frenlenmez (`Auto·Focus`).
    2. Aynı anda arka planda `steam.exe` indiriyorsa yalnızca `steam.exe` frenlenir!
    3. Bir `Game/Call` (`discord.exe`) aktifleştiğinde oyun/toplantı pingini korumak
       için ön plandaki `zen.exe` de Yığın kovasına girer.
    """
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    shield = PingShield(
        policy,
        cls,
        clock=clock,
        foreground_provider=lambda: "zen.exe",
    )

    # Taban ping 20 ms
    for _ in range(4):
        shield.process_rtt_sample(20.0)
        clock.advance(0.3)

    # Senaryo 1: Sadece ön plandaki zen.exe (AUTO + Yığın) video izliyor -> ping sıçrasa bile fren YOK!
    _feed_1s_bulk(cls, clock, "zen.exe", 4_000_000.0)
    cls.evaluate_window()
    _feed_1s_bulk(cls, clock, "zen.exe", 4_000_000.0)
    for _ in range(3):
        snap = shield.process_rtt_sample(50.0)
    assert snap["bulk_limit_down_bps"] is None
    assert policy.effective_action_label("zen.exe") == "Auto·Focus"

    # Senaryo 2: Arka planda steam.exe indirme başlattı -> sadece arka plan steam.exe frenlenir, zen.exe serbest!
    _feed_1s_bulk(cls, clock, "steam.exe", 3_000_000.0)
    cls.evaluate_window()
    _feed_1s_bulk(cls, clock, "steam.exe", 3_000_000.0)
    snap2 = shield.process_rtt_sample(55.0)
    assert snap2["bulk_limit_down_bps"] is not None
    # zen.exe (Auto·Focus) her zaman PASS, steam.exe (Auto·Brake) ortak kovaya girer
    assert policy.effective_action_label("zen.exe") == "Auto·Focus"
    assert policy.effective_action_label("steam.exe") == "Auto·Brake"
    for _ in range(40):
        assert policy.decide("zen.exe", DIR_DOWN, 1400).action == ActionType.PASS

    # Senaryo 3: discord.exe sesli araması (Game/Call) açıldı -> artık ön plan muafiyeti kalkar!
    for _ in range(2):
        for _ in range(70):
            cls.record("discord.exe", DIR_DOWN, 130, is_udp=True)
            cls.record("discord.exe", DIR_UP, 130, is_udp=True)
        clock.advance(2.0)
        cls.evaluate_window()

    shield.process_rtt_sample(55.0)
    assert policy.bulk_foreground_exempt is None
    assert policy.effective_action_label("discord.exe") == "Auto·VIP"


def test_ping_shield_monitor_only_mode_records_rtt_without_braking() -> None:
    """Mobile Cap'te UI açıkken monitor_only modu RTT ölçer ama AIMD freni uygulamaz."""
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)
    shield = PingShield(policy=policy, classifier=cls, clock=clock, foreground_provider=lambda: None)

    shield._monitor_only = True
    shield._interval_override_s = 1.5

    for _ in range(4):
        shield.process_rtt_sample(28.0)
        clock.advance(1.5)

    _feed_1s_bulk(cls, clock, "steam.exe", 3_000_000.0)
    cls.evaluate_window()
    snap = shield.process_rtt_sample(85.0)

    assert snap["monitor_only"] is True
    assert snap["interval_ms"] == 1500
    assert snap["baseline_rtt_ms"] == 28.0
    assert snap["latest_rtt_ms"] == 85.0
    assert len(snap["history_ms"]) == 5
    # Salt-izleme modunda AIMD ortak kovası asla devreye girmez
    assert snap["bulk_limit_down_bps"] is None
    assert policy.bulk_limits_bps == (None, None)


def test_icmp_to_udp_dns_fallback_and_multi_reflector_consensus() -> None:
    """
    Ping Kalkanı v2 doğrulaması:
    1. Kampüs/eduroam ağında ICMP 3 kez engellenince önce durumsuz `UDP:53` (DNS)
       yedeğine geçer (TCP SYN tarpitine düşmez!).
    2. Çoklu yansıtıcı konsensüsü (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`): tek bir sunucu
       537 ms'ye fırlarken diğerleri 45 ms dönüyorsa sahte ping sıçraması yaratmaz!
    3. Gerçek bufferbloat olduğunda (tüm sunucular birlikte 105+ ms'ye çıktığında)
       konsensüs bunu doğru şekilde 105 ms olarak yakalar.
    4. Uyarlanabilir ölçüm hızı: boşta 1000 ms, aktif Yığın trafikte 400 ms.
    """
    clock = FakeClock()
    cls = TrafficClassifier(clock=clock, window_s=2.0)
    policy = PolicyEngine(classifier=cls, default_state=STATE_AUTO, protection_mode=MODE_PING_SHIELD, clock=clock)

    udp_rtts = {"1.1.1.1": 45.0, "8.8.8.8": 46.0, "9.9.9.9": 47.0}
    tcp_called = {"count": 0}

    shield = PingShield(
        policy,
        cls,
        clock=clock,
        icmp_probe=lambda host, timeout: None,
        udp_probe=lambda host, port, timeout: udp_rtts[host],
        tcp_probe=lambda host, port, timeout: (tcp_called.__setitem__("count", tcp_called["count"] + 1) or 99.0),
    )

    # 1. ICMP 3 hata -> otomatik UDP:53'e geçer, TCP hiç çağrılmaz!
    assert shield._probe_once() is None
    assert shield._probe_once() is None
    rtt3 = shield._probe_once()
    assert rtt3 is not None
    assert shield.snapshot()["probe_method"] == "udp"
    assert tcp_called["count"] == 0

    # Boşta ölçüm hızı 1000 ms (firewall dostu)
    assert shield._effective_probe_interval_s() == 1.0

    # 2. Çoklu yansıtıcı konsensüsü: 3 sunucu sakin (45/46/47 ms)
    for host in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
        shield.process_rtt_sample(udp_rtts[host], reflector=host)
        clock.advance(1.0)

    # Şimdi 1.1.1.1 tek başına 537 ms'ye fırlasın ama 8.8.8.8 ve 9.9.9.9 hâlâ ~46 ms!
    snap_spike_one = shield.process_rtt_sample(537.0, reflector="1.1.1.1")
    assert snap_spike_one["latest_rtt_ms"] == 46.0  # Sahte 537 ms tamamen elendi!

    # 3. Gerçek hat tıkanıklığı: 3 sunucunun TAMAMI 105-115 ms'ye zıplıyor
    clock.advance(1.0)
    shield.process_rtt_sample(105.0, reflector="1.1.1.1")
    clock.advance(1.0)
    shield.process_rtt_sample(110.0, reflector="8.8.8.8")
    clock.advance(1.0)
    snap_real = shield.process_rtt_sample(115.0, reflector="9.9.9.9")
    assert 105.0 <= snap_real["latest_rtt_ms"] <= 115.0

    # 4. Aktif Yığın trafik varken ölçüm hızı 400 ms'ye yükselir
    cls.evaluate_window()  # Önceki boş pencereyi kapat
    _feed_1s_bulk(cls, clock, "steam.exe", 3_000_000.0)
    cls.evaluate_window()
    assert cls.get_class("steam.exe") == CLASS_BULK
    _feed_1s_bulk(cls, clock, "steam.exe", 3_000_000.0)
    shield.process_rtt_sample(46.0, reflector="8.8.8.8")
    assert shield._effective_probe_interval_s() == 0.4


